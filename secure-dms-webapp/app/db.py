"""SQLite access, schema and the write-transaction helper."""
import json
import os
import sqlite3
from contextlib import contextmanager

from . import config, crypto
from .errors import ServiceError

SCHEMA = """
CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    id              TEXT PRIMARY KEY,
    username        TEXT NOT NULL UNIQUE,
    role            TEXT NOT NULL CHECK (role IN ('admin','user')),
    pw_salt         BLOB NOT NULL,
    pw_hash         BLOB NOT NULL,          -- PBKDF2-HMAC-SHA256 verifier
    kek_salt        BLOB NOT NULL,          -- independent salt for the key-encryption key
    iterations      INTEGER NOT NULL,
    rsa_pub         BLOB NOT NULL,
    rsa_priv_enc    BLOB NOT NULL,          -- AES-GCM(KEK, private key)
    dsa_pub         BLOB NOT NULL,
    dsa_priv_enc    BLOB NOT NULL,
    active          INTEGER NOT NULL DEFAULT 1,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until    REAL    NOT NULL DEFAULT 0,
    created_at      REAL    NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,            -- SHA-256 of the bearer token (token itself never stored)
    user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at REAL NOT NULL,
    expires_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS documents (
    id         TEXT PRIMARY KEY,            -- random UUIDv4 (also the blob file name)
    owner_id   TEXT NOT NULL REFERENCES users(id),
    name_enc   BLOB NOT NULL,               -- filename, AES-GCM under the DEK
    size       INTEGER NOT NULL,            -- ciphertext size in bytes
    version    INTEGER NOT NULL,
    ct_sha256  TEXT NOT NULL,               -- SHA-256 of the stored ciphertext blob
    signature  BLOB NOT NULL,               -- DSA over "id|version|ct_sha256"
    signer_id  TEXT NOT NULL REFERENCES users(id),
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS document_keys (
    doc_id      TEXT NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
    user_id     TEXT NOT NULL REFERENCES users(id),
    wrapped_dek BLOB NOT NULL,              -- RSA-OAEP(user public key, DEK)
    role        TEXT NOT NULL CHECK (role IN ('owner','editor','viewer')),
    granted_by  TEXT NOT NULL,
    granted_at  REAL NOT NULL,
    expires_at  REAL,
    PRIMARY KEY (doc_id, user_id)
);

CREATE TABLE IF NOT EXISTS audit_log (
    seq        INTEGER PRIMARY KEY AUTOINCREMENT,
    ts         TEXT NOT NULL,
    actor_id   TEXT,
    actor      TEXT,
    action     TEXT NOT NULL,
    target     TEXT,
    outcome    TEXT NOT NULL,
    ip         TEXT,
    details    TEXT NOT NULL,               -- canonical JSON, never secrets or content
    prev_hash  TEXT NOT NULL,
    entry_hash TEXT NOT NULL,               -- SHA-256(prev_hash || canonical entry)
    signature  TEXT NOT NULL                -- DSA(server key) over entry_hash, hex
);

CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
"""


def connect() -> sqlite3.Connection:
    conn = sqlite3.connect(str(config.DB_PATH), timeout=30, isolation_level=None,
                           check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn


def init_db() -> None:
    for d in (config.DATA_DIR, config.BLOB_DIR, config.SERVER_KEY_PATH.parent):
        d.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(d, 0o700)
        except OSError:
            pass
    conn = connect()
    try:
        conn.executescript(SCHEMA)
        row = conn.execute("SELECT value FROM settings WHERE key='dsa_params'").fetchone()
        if row is None:
            conn.execute("INSERT INTO settings(key,value) VALUES('dsa_params', ?)",
                         (json.dumps(crypto.dsa_new_parameters()),))
    finally:
        conn.close()


@contextmanager
def write_tx(conn):
    """BEGIN IMMEDIATE .. COMMIT. Serialises writers so the audit hash chain cannot fork.

    A ServiceError with commit=True commits (used so denials are still audited);
    any other exception rolls back.
    """
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield
    except ServiceError as exc:
        conn.execute("COMMIT" if exc.commit else "ROLLBACK")
        raise
    except BaseException:
        conn.execute("ROLLBACK")
        raise
    else:
        conn.execute("COMMIT")
