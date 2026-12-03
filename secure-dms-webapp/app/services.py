"""Framework-independent business logic. Every security decision lives here,
so the HTTP layer cannot accidentally skip an authorisation check.

Rules enforced on EVERY document operation (see _authorize):
  1. server-side lookup of the caller's grant for that document id
  2. grant must exist and not be expired
  3. the grant's role must contain the requested permission
Unknown id / no grant / expired grant all return the same 404 (no existence oracle);
a role that lacks the permission returns 403. Every denial is audited.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import threading
import time
import uuid
from dataclasses import dataclass
from typing import Optional

from . import audit, config, crypto, db
from .errors import ServiceError

PERMISSIONS = {
    "viewer": {"read"},
    "editor": {"read", "update"},
    "owner": {"read", "update", "share", "revoke", "list_grants", "delete"},
}
_USERNAME_RE = re.compile(r"^[a-z0-9_.-]{3,32}$")
_WEAK = {"password123", "1234567890", "qwertyuiop", "password12", "0123456789", "letmein123"}
_DUMMY_SALT = b"\x00" * 16


# ------------------------------------------------------------------ sessions
@dataclass
class Session:
    user_id: str
    username: str
    role: str
    token_hash: str
    rsa_priv: object          # unwrapped at login, lives only in server memory
    dsa_priv: object
    created: float
    last_seen: float
    expires: float


_SESSIONS: dict[str, Session] = {}
_SLOCK = threading.Lock()


def reset_sessions(conn=None):
    """Private keys are memory-only, so every restart invalidates all sessions."""
    with _SLOCK:
        _SESSIONS.clear()
    if conn is not None:
        conn.execute("DELETE FROM sessions")


def _drop_user_sessions(conn, user_id):
    with _SLOCK:
        for th in [k for k, s in _SESSIONS.items() if s.user_id == user_id]:
            del _SESSIONS[th]
    conn.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))


# ------------------------------------------------------------------ helpers
def _log(conn, actor_id, actor, action, target=None, outcome="success", ip=None, **details):
    audit.log(conn, actor_id=actor_id, actor=actor, action=action, target=target,
              outcome=outcome, ip=ip, details=details)


def _deny(conn, sess, operation, target, status, message, ip, reason):
    _log(conn, sess.user_id if sess else None, sess.username if sess else None,
         "authz.denied", target, "denied", ip, operation=operation, reason=reason)
    raise ServiceError(status, message, commit=True)


def _valid_uuid(value) -> bool:
    try:
        return str(uuid.UUID(str(value))) == str(value).lower()
    except (ValueError, AttributeError, TypeError):
        return False


def _clean_filename(name) -> str:
    name = (name or "unnamed").replace("\\", "/").split("/")[-1]
    name = re.sub(r"[\x00-\x1f\x7f]", "", name).strip()
    return (name or "unnamed")[:255]


def _dsa_params(conn):
    row = conn.execute("SELECT value FROM settings WHERE key='dsa_params'").fetchone()
    return crypto.dsa_load_parameters(json.loads(row["value"]))


def _aad_content(doc_id, version) -> bytes:
    return f"doc:{doc_id}:v{version}".encode()


def _aad_name(doc_id) -> bytes:
    return f"name:{doc_id}".encode()


def _blob_path(doc_id):
    assert _valid_uuid(doc_id)          # blob names are server-generated UUIDs only
    return config.BLOB_DIR / f"{doc_id}.bin"


def _write_blob(doc_id, data: bytes):
    path = _blob_path(doc_id)
    tmp = path.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def _sig_message(doc_id, version, ct_sha256) -> bytes:
    return f"{doc_id}|{version}|{ct_sha256}".encode()


# ------------------------------------------------------------------ identity
def _validate_credentials(username, password):
    uname = (username or "").strip().lower()
    if not _USERNAME_RE.match(uname):
        raise ServiceError(400, "Username must be 3-32 chars: letters, digits, . _ -")
    if (len(password or "") < config.MIN_PASSWORD_LENGTH or len(password) > 256
            or password.lower() in _WEAK or len(set(password)) < 4):
        raise ServiceError(400, f"Password must be at least {config.MIN_PASSWORD_LENGTH} characters and not trivial")
    return uname


def register(conn, username, password, ip=None, role="user"):
    uname = _validate_credentials(username, password)
    if role not in ("user", "admin"):
        raise ServiceError(400, "Invalid role")
    it = config.PBKDF2_ITERATIONS
    pw_salt, kek_salt = os.urandom(16), os.urandom(16)
    pw_hash = crypto.pbkdf2(password, pw_salt, it)
    kek = crypto.pbkdf2(password, kek_salt, it)
    rsa_priv, rsa_pub = crypto.rsa_generate()
    uid = str(uuid.uuid4())
    with db.write_tx(conn):
        dsa_priv, dsa_pub = crypto.dsa_generate_keypair(_dsa_params(conn))
        if conn.execute("SELECT 1 FROM users WHERE username=?", (uname,)).fetchone():
            _log(conn, None, uname, "user.register", uname, "failure", ip, reason="username_taken")
            raise ServiceError(409, "Username already taken", commit=True)
        conn.execute(
            "INSERT INTO users(id,username,role,pw_salt,pw_hash,kek_salt,iterations,rsa_pub,rsa_priv_enc,"
            "dsa_pub,dsa_priv_enc,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (uid, uname, role, pw_salt, pw_hash, kek_salt, it, crypto.pub_to_der(rsa_pub),
             crypto.wrap_private_key(kek, rsa_priv, f"rsa:{uid}"), crypto.pub_to_der(dsa_pub),
             crypto.wrap_private_key(kek, dsa_priv, f"dsa:{uid}"), time.time()))
        _log(conn, uid, uname, "user.register", uid, ip=ip, role=role)
    return {"id": uid, "username": uname, "role": role}


def login(conn, username, password, ip=None):
    uname = (username or "").strip().lower()
    password = password or ""
    row = conn.execute("SELECT * FROM users WHERE username=?", (uname,)).fetchone()
    now = time.time()
    if row is None:                                   # equalise timing for unknown users
        crypto.pbkdf2(password, _DUMMY_SALT, config.PBKDF2_ITERATIONS)
        with db.write_tx(conn):
            _log(conn, None, uname, "auth.login", uname, "failure", ip, reason="unknown_user")
            raise ServiceError(401, "Invalid username or password", commit=True)
    if row["locked_until"] > now:
        with db.write_tx(conn):
            _log(conn, row["id"], uname, "auth.login", uname, "denied", ip, reason="account_locked")
            raise ServiceError(429, "Too many failed attempts; try again later", commit=True)
    if not row["active"]:
        with db.write_tx(conn):
            _log(conn, row["id"], uname, "auth.login", uname, "denied", ip, reason="account_disabled")
            raise ServiceError(401, "Invalid username or password", commit=True)

    cand = crypto.pbkdf2(password, row["pw_salt"], row["iterations"])
    if not crypto.ct_equal(cand, row["pw_hash"]):
        with db.write_tx(conn):
            attempts = row["failed_attempts"] + 1
            locked = now + config.LOCKOUT_SECONDS if attempts >= config.MAX_FAILED_LOGINS else 0
            conn.execute("UPDATE users SET failed_attempts=?, locked_until=? WHERE id=?",
                         (0 if locked else attempts, locked, row["id"]))
            _log(conn, row["id"], uname, "auth.login", uname, "failure", ip,
                 reason="bad_password", attempts=attempts, locked=bool(locked))
            raise ServiceError(401, "Invalid username or password", commit=True)

    kek = crypto.pbkdf2(password, row["kek_salt"], row["iterations"])
    rsa_priv = crypto.unwrap_private_key(kek, row["rsa_priv_enc"], f"rsa:{row['id']}")
    dsa_priv = crypto.unwrap_private_key(kek, row["dsa_priv_enc"], f"dsa:{row['id']}")
    token = secrets.token_urlsafe(32)
    th = crypto.sha256_hex(token.encode())
    with db.write_tx(conn):
        conn.execute("UPDATE users SET failed_attempts=0, locked_until=0 WHERE id=?", (row["id"],))
        conn.execute("DELETE FROM sessions WHERE expires_at < ?", (now,))
        conn.execute("INSERT INTO sessions(token_hash,user_id,created_at,expires_at) VALUES (?,?,?,?)",
                     (th, row["id"], now, now + config.SESSION_ABSOLUTE_SECONDS))
        _log(conn, row["id"], uname, "auth.login", uname, ip=ip)
    with _SLOCK:
        _SESSIONS[th] = Session(row["id"], uname, row["role"], th, rsa_priv, dsa_priv,
                                now, now, now + config.SESSION_ABSOLUTE_SECONDS)
    return {"access_token": token, "token_type": "bearer",
            "expires_in": config.SESSION_IDLE_SECONDS, "username": uname, "role": row["role"]}


def authenticate(conn, token) -> Session:
    th = crypto.sha256_hex((token or "").encode())
    now = time.time()
    with _SLOCK:
        s = _SESSIONS.get(th)
    if s is None:
        raise ServiceError(401, "Invalid or expired session")
    if now > s.expires or now - s.last_seen > config.SESSION_IDLE_SECONDS:
        with _SLOCK:
            _SESSIONS.pop(th, None)
        conn.execute("DELETE FROM sessions WHERE token_hash=?", (th,))
        raise ServiceError(401, "Session expired")
    ok = conn.execute("SELECT 1 FROM sessions s JOIN users u ON u.id=s.user_id "
                      "WHERE s.token_hash=? AND u.active=1", (th,)).fetchone()
    if not ok:                                         # logged out elsewhere / user disabled
        with _SLOCK:
            _SESSIONS.pop(th, None)
        raise ServiceError(401, "Invalid or expired session")
    s.last_seen = now
    return s


def logout(conn, sess, ip=None):
    with db.write_tx(conn):
        conn.execute("DELETE FROM sessions WHERE token_hash=?", (sess.token_hash,))
        _log(conn, sess.user_id, sess.username, "auth.logout", ip=ip)
    with _SLOCK:
        _SESSIONS.pop(sess.token_hash, None)


def change_password(conn, sess, old_password, new_password, ip=None):
    _validate_credentials(sess.username, new_password)
    row = conn.execute("SELECT * FROM users WHERE id=?", (sess.user_id,)).fetchone()
    if not crypto.ct_equal(crypto.pbkdf2(old_password or "", row["pw_salt"], row["iterations"]), row["pw_hash"]):
        with db.write_tx(conn):
            _deny(conn, sess, "auth.change_password", sess.user_id, 401, "Old password incorrect", ip, "bad_old_password")
    it = config.PBKDF2_ITERATIONS
    pw_salt, kek_salt = os.urandom(16), os.urandom(16)
    pw_hash = crypto.pbkdf2(new_password, pw_salt, it)
    kek = crypto.pbkdf2(new_password, kek_salt, it)
    with db.write_tx(conn):
        conn.execute("UPDATE users SET pw_salt=?,pw_hash=?,kek_salt=?,iterations=?,rsa_priv_enc=?,dsa_priv_enc=? WHERE id=?",
                     (pw_salt, pw_hash, kek_salt, it, crypto.wrap_private_key(kek, sess.rsa_priv, f"rsa:{sess.user_id}"),
                      crypto.wrap_private_key(kek, sess.dsa_priv, f"dsa:{sess.user_id}"), sess.user_id))
        # kill every other session of this user (a stolen session must not survive a password change)
        with _SLOCK:
            for th in [k for k, s in _SESSIONS.items() if s.user_id == sess.user_id and k != sess.token_hash]:
                del _SESSIONS[th]
        conn.execute("DELETE FROM sessions WHERE user_id=? AND token_hash<>?", (sess.user_id, sess.token_hash))
        _log(conn, sess.user_id, sess.username, "auth.change_password", sess.user_id, ip=ip)
    return {"status": "password changed; other sessions revoked"}


# ------------------------------------------------------------------ authorisation
def _authorize(conn, sess, doc_id, action, ip):
    """Central server-side check used by every document operation."""
    if not _valid_uuid(doc_id):
        _deny(conn, sess, action, str(doc_id)[:64], 404, "Document not found", ip, "malformed_id")
    doc_id = str(doc_id).lower()
    doc = conn.execute("SELECT * FROM documents WHERE id=?", (doc_id,)).fetchone()
    grant = conn.execute("SELECT * FROM document_keys WHERE doc_id=? AND user_id=?",
                         (doc_id, sess.user_id)).fetchone()
    reason = None
    if doc is None:
        reason = "no_such_document"
    elif grant is None:
        reason = "no_grant"
    elif grant["expires_at"] is not None and grant["expires_at"] < time.time():
        reason = "grant_expired"
    if reason:
        _deny(conn, sess, action, doc_id, 404, "Document not found", ip, reason)
    if action not in PERMISSIONS[grant["role"]]:
        _deny(conn, sess, action, doc_id, 403, "Insufficient permission for this operation", ip,
              f"role_{grant['role']}_lacks_{action}")
    return doc, grant


def _require_admin(conn, sess, operation, ip):
    if sess.role != "admin":
        _deny(conn, sess, operation, None, 403, "Administrator privileges required", ip, "not_admin")


def _integrity_violation(conn, sess, doc_id, ip, reason):
    _log(conn, sess.user_id, sess.username, "doc.integrity_violation", doc_id, "failure", ip, reason=reason)
    raise ServiceError(409, "Integrity check failed: the stored document was modified or is corrupt", commit=True)


def _verified_plaintext(conn, sess, doc, dek, ip):
    """Three independent checks: SHA-256 of ciphertext, DSA signature, AES-GCM tag (+AAD)."""
    doc_id = doc["id"]
    path = _blob_path(doc_id)
    if not path.exists():
        _integrity_violation(conn, sess, doc_id, ip, "blob_missing")
    blob = path.read_bytes()
    if not crypto.ct_equal(crypto.sha256_hex(blob).encode(), doc["ct_sha256"].encode()):
        _integrity_violation(conn, sess, doc_id, ip, "ciphertext_hash_mismatch")
    signer = conn.execute("SELECT dsa_pub FROM users WHERE id=?", (doc["signer_id"],)).fetchone()
    if signer is None or not crypto.dsa_verify(crypto.load_pub(signer["dsa_pub"]), doc["signature"],
                                               _sig_message(doc_id, doc["version"], doc["ct_sha256"])):
        _integrity_violation(conn, sess, doc_id, ip, "signature_invalid")
    try:
        return crypto.aes_decrypt(dek, blob, _aad_content(doc_id, doc["version"]))
    except crypto.CryptoError:
        _integrity_violation(conn, sess, doc_id, ip, "gcm_authentication_failed")


# ------------------------------------------------------------------ documents
def upload(conn, sess, filename, data: bytes, ip=None):
    if not data:
        raise ServiceError(400, "Empty file")
    if len(data) > config.MAX_UPLOAD_BYTES:
        raise ServiceError(413, "File too large")
    name = _clean_filename(filename)
    doc_id, version = str(uuid.uuid4()), 1
    dek = crypto.random_key()
    blob = crypto.aes_encrypt(dek, data, _aad_content(doc_id, version))
    ct_hash = crypto.sha256_hex(blob)
    sig = crypto.dsa_sign(sess.dsa_priv, _sig_message(doc_id, version, ct_hash))
    name_enc = crypto.aes_encrypt(dek, name.encode(), _aad_name(doc_id))
    me = conn.execute("SELECT rsa_pub FROM users WHERE id=?", (sess.user_id,)).fetchone()
    wrapped = crypto.rsa_wrap(crypto.load_pub(me["rsa_pub"]), dek)
    now = time.time()
    with db.write_tx(conn):
        _write_blob(doc_id, blob)
        conn.execute("INSERT INTO documents(id,owner_id,name_enc,size,version,ct_sha256,signature,signer_id,created_at,updated_at)"
                     " VALUES (?,?,?,?,?,?,?,?,?,?)",
                     (doc_id, sess.user_id, name_enc, len(blob), version, ct_hash, sig, sess.user_id, now, now))
        conn.execute("INSERT INTO document_keys(doc_id,user_id,wrapped_dek,role,granted_by,granted_at) VALUES (?,?,?,?,?,?)",
                     (doc_id, sess.user_id, wrapped, "owner", sess.user_id, now))
        _log(conn, sess.user_id, sess.username, "doc.upload", doc_id, ip=ip, bytes=len(data))
    return {"id": doc_id, "name": name, "version": version, "ciphertext_sha256": ct_hash}


def list_documents(conn, sess):
    rows = conn.execute(
        "SELECT d.*, k.role, k.wrapped_dek, k.expires_at, u.username AS owner FROM document_keys k "
        "JOIN documents d ON d.id=k.doc_id JOIN users u ON u.id=d.owner_id WHERE k.user_id=? "
        "ORDER BY d.updated_at DESC", (sess.user_id,)).fetchall()
    out = []
    for r in rows:
        if r["expires_at"] is not None and r["expires_at"] < time.time():
            continue
        try:
            dek = crypto.rsa_unwrap(sess.rsa_priv, r["wrapped_dek"])
            name = crypto.aes_decrypt(dek, r["name_enc"], _aad_name(r["id"])).decode()
        except crypto.CryptoError:
            name = "<unreadable>"
        out.append({"id": r["id"], "name": name, "role": r["role"], "owner": r["owner"],
                    "version": r["version"], "size_encrypted": r["size"], "updated_at": r["updated_at"],
                    "grant_expires_at": r["expires_at"]})
    return out


def download(conn, sess, doc_id, ip=None):
    with db.write_tx(conn):
        doc, grant = _authorize(conn, sess, doc_id, "read", ip)
        dek = crypto.rsa_unwrap(sess.rsa_priv, grant["wrapped_dek"])
        plaintext = _verified_plaintext(conn, sess, doc, dek, ip)
        name = crypto.aes_decrypt(dek, doc["name_enc"], _aad_name(doc["id"])).decode()
        signer = conn.execute("SELECT username FROM users WHERE id=?", (doc["signer_id"],)).fetchone()
        _log(conn, sess.user_id, sess.username, "doc.download", doc["id"], ip=ip, version=doc["version"])
    return {"name": name, "data": plaintext, "version": doc["version"],
            "sha256": crypto.sha256_hex(plaintext), "signed_by": signer["username"]}


def update(conn, sess, doc_id, data: bytes, ip=None):
    if not data:
        raise ServiceError(400, "Empty file")
    if len(data) > config.MAX_UPLOAD_BYTES:
        raise ServiceError(413, "File too large")
    with db.write_tx(conn):
        doc, grant = _authorize(conn, sess, doc_id, "update", ip)
        dek = crypto.rsa_unwrap(sess.rsa_priv, grant["wrapped_dek"])
        version = doc["version"] + 1
        blob = crypto.aes_encrypt(dek, data, _aad_content(doc["id"], version))   # fresh nonce
        ct_hash = crypto.sha256_hex(blob)
        sig = crypto.dsa_sign(sess.dsa_priv, _sig_message(doc["id"], version, ct_hash))
        _write_blob(doc["id"], blob)
        conn.execute("UPDATE documents SET version=?, size=?, ct_sha256=?, signature=?, signer_id=?, updated_at=? WHERE id=?",
                     (version, len(blob), ct_hash, sig, sess.user_id, time.time(), doc["id"]))
        _log(conn, sess.user_id, sess.username, "doc.update", doc["id"], ip=ip, version=version)
    return {"id": doc["id"], "version": version, "ciphertext_sha256": ct_hash}


def delete(conn, sess, doc_id, ip=None):
    with db.write_tx(conn):
        doc, _ = _authorize(conn, sess, doc_id, "delete", ip)
        _remove_document(conn, doc["id"])
        _log(conn, sess.user_id, sess.username, "doc.delete", doc["id"], ip=ip)
    return {"status": "deleted"}


def _remove_document(conn, doc_id):
    conn.execute("DELETE FROM documents WHERE id=?", (doc_id,))     # cascades to document_keys
    path = _blob_path(doc_id)
    if path.exists():                    # crypto-erase already happened (all wrapped keys gone)
        path.unlink()


def verify_document(conn, sess, doc_id, ip=None):
    """Non-throwing integrity report for a document the caller may read."""
    with db.write_tx(conn):
        doc, grant = _authorize(conn, sess, doc_id, "read", ip)
        report = {"id": doc["id"], "version": doc["version"], "ciphertext_hash_ok": False,
                  "signature_ok": False, "gcm_tag_ok": False}
        path = _blob_path(doc["id"])
        if path.exists():
            blob = path.read_bytes()
            report["ciphertext_hash_ok"] = crypto.sha256_hex(blob) == doc["ct_sha256"]
            signer = conn.execute("SELECT username,dsa_pub FROM users WHERE id=?", (doc["signer_id"],)).fetchone()
            if signer:
                report["signed_by"] = signer["username"]
                report["signature_ok"] = crypto.dsa_verify(
                    crypto.load_pub(signer["dsa_pub"]), doc["signature"],
                    _sig_message(doc["id"], doc["version"], doc["ct_sha256"]))
            try:
                dek = crypto.rsa_unwrap(sess.rsa_priv, grant["wrapped_dek"])
                crypto.aes_decrypt(dek, blob, _aad_content(doc["id"], doc["version"]))
                report["gcm_tag_ok"] = True
            except crypto.CryptoError:
                pass
        report["intact"] = all((report["ciphertext_hash_ok"], report["signature_ok"], report["gcm_tag_ok"]))
        _log(conn, sess.user_id, sess.username, "doc.verify", doc["id"],
             "success" if report["intact"] else "failure", ip, intact=report["intact"])
    return report


# ------------------------------------------------------------------ sharing
def share(conn, sess, doc_id, target_username, role="viewer", expires_in_hours=None, ip=None):
    if role not in ("viewer", "editor"):
        raise ServiceError(400, "role must be 'viewer' or 'editor' (ownership cannot be granted)")
    with db.write_tx(conn):
        doc, grant = _authorize(conn, sess, doc_id, "share", ip)
        target = conn.execute("SELECT id,username,rsa_pub,active FROM users WHERE username=?",
                              ((target_username or "").strip().lower(),)).fetchone()
        if target is None or not target["active"]:
            raise ServiceError(404, "User not found")
        if target["id"] == sess.user_id:
            raise ServiceError(400, "You already own this document")
        dek = crypto.rsa_unwrap(sess.rsa_priv, grant["wrapped_dek"])
        wrapped = crypto.rsa_wrap(crypto.load_pub(target["rsa_pub"]), dek)
        now = time.time()
        expires = now + float(expires_in_hours) * 3600 if expires_in_hours else None
        conn.execute("INSERT INTO document_keys(doc_id,user_id,wrapped_dek,role,granted_by,granted_at,expires_at) "
                     "VALUES (?,?,?,?,?,?,?) ON CONFLICT(doc_id,user_id) DO UPDATE SET wrapped_dek=excluded.wrapped_dek, "
                     "role=excluded.role, granted_by=excluded.granted_by, granted_at=excluded.granted_at, expires_at=excluded.expires_at",
                     (doc["id"], target["id"], wrapped, role, sess.user_id, now, expires))
        _log(conn, sess.user_id, sess.username, "share.grant", doc["id"], ip=ip,
             grantee=target["username"], role=role, expires_at=expires)
    return {"doc_id": doc["id"], "grantee": target["username"], "role": role, "expires_at": expires}


def revoke(conn, sess, doc_id, target_username, rotate_key=True, ip=None):
    """Remove a grant. With rotate_key (default) the file is re-encrypted under a NEW key that the
    revoked user never held, so any wrapped key / ciphertext copy they kept no longer opens the live file."""
    with db.write_tx(conn):
        doc, grant = _authorize(conn, sess, doc_id, "revoke", ip)
        target = conn.execute("SELECT id,username FROM users WHERE username=?",
                              ((target_username or "").strip().lower(),)).fetchone()
        if target is None or target["id"] == doc["owner_id"]:
            raise ServiceError(400, "Cannot revoke the owner or an unknown user")
        if not conn.execute("SELECT 1 FROM document_keys WHERE doc_id=? AND user_id=?",
                            (doc["id"], target["id"])).fetchone():
            raise ServiceError(404, "That user has no access to this document")
        old_dek = plaintext = None
        if rotate_key:      # verify integrity BEFORE changing anything
            old_dek = crypto.rsa_unwrap(sess.rsa_priv, grant["wrapped_dek"])
            plaintext = _verified_plaintext(conn, sess, doc, old_dek, ip)
        conn.execute("DELETE FROM document_keys WHERE doc_id=? AND user_id=?", (doc["id"], target["id"]))
        if rotate_key:
            _rotate_key(conn, sess, doc, old_dek, plaintext)
        _log(conn, sess.user_id, sess.username, "share.revoke", doc["id"], ip=ip,
             revoked=target["username"], key_rotated=bool(rotate_key))
    return {"doc_id": doc["id"], "revoked": target["username"], "key_rotated": bool(rotate_key)}


def _rotate_key(conn, sess, doc, old_dek, plaintext):
    filename = crypto.aes_decrypt(old_dek, doc["name_enc"], _aad_name(doc["id"]))
    new_dek = crypto.random_key()
    blob = crypto.aes_encrypt(new_dek, plaintext, _aad_content(doc["id"], doc["version"]))
    ct_hash = crypto.sha256_hex(blob)
    sig = crypto.dsa_sign(sess.dsa_priv, _sig_message(doc["id"], doc["version"], ct_hash))
    for g in conn.execute("SELECT k.user_id, u.rsa_pub FROM document_keys k JOIN users u ON u.id=k.user_id "
                          "WHERE k.doc_id=?", (doc["id"],)).fetchall():
        conn.execute("UPDATE document_keys SET wrapped_dek=? WHERE doc_id=? AND user_id=?",
                     (crypto.rsa_wrap(crypto.load_pub(g["rsa_pub"]), new_dek), doc["id"], g["user_id"]))
    conn.execute("UPDATE documents SET name_enc=?, size=?, ct_sha256=?, signature=?, signer_id=?, updated_at=? WHERE id=?",
                 (crypto.aes_encrypt(new_dek, filename, _aad_name(doc["id"])), len(blob), ct_hash, sig,
                  sess.user_id, time.time(), doc["id"]))
    _write_blob(doc["id"], blob)


def list_grants(conn, sess, doc_id, ip=None):
    with db.write_tx(conn):
        doc, _ = _authorize(conn, sess, doc_id, "list_grants", ip)
        rows = conn.execute("SELECT u.username, k.role, k.granted_at, k.expires_at FROM document_keys k "
                            "JOIN users u ON u.id=k.user_id WHERE k.doc_id=?", (doc["id"],)).fetchall()
    return [dict(r) for r in rows]


# ------------------------------------------------------------------ audit / admin
def my_audit(conn, sess, limit=100):
    rows = conn.execute("SELECT seq,ts,action,target,outcome,ip,details FROM audit_log WHERE actor_id=? "
                        "ORDER BY seq DESC LIMIT ?", (sess.user_id, min(int(limit), 500))).fetchall()
    return [dict(r) for r in rows]


def admin_audit(conn, sess, limit=100, action=None, actor=None, outcome=None, ip=None):
    with db.write_tx(conn):
        _require_admin(conn, sess, "admin.audit.view", ip)
        sql, args = "SELECT seq,ts,actor,action,target,outcome,ip,details FROM audit_log WHERE 1=1", []
        for col, val in (("action", action), ("actor", actor), ("outcome", outcome)):
            if val:
                sql += f" AND {col}=?"
                args.append(val)
        rows = conn.execute(sql + " ORDER BY seq DESC LIMIT ?", (*args, min(int(limit), 1000))).fetchall()
        _log(conn, sess.user_id, sess.username, "admin.audit.view", ip=ip)
    return [dict(r) for r in rows]


def admin_verify_audit(conn, sess, ip=None):
    with db.write_tx(conn):
        _require_admin(conn, sess, "admin.audit.verify", ip)
    result = audit.verify_chain(conn)
    with db.write_tx(conn):
        _log(conn, sess.user_id, sess.username, "admin.audit.verify", ip=ip,
             outcome="success" if result["ok"] else "failure", ok=result["ok"])
    return result


def admin_users(conn, sess, ip=None):
    with db.write_tx(conn):
        _require_admin(conn, sess, "admin.users.list", ip)
        rows = conn.execute("SELECT id,username,role,active,failed_attempts,locked_until,created_at FROM users").fetchall()
    return [dict(r) for r in rows]


def admin_set_active(conn, sess, user_id, active: bool, ip=None):
    with db.write_tx(conn):
        _require_admin(conn, sess, "admin.users.set_active", ip)
        if user_id == sess.user_id:
            raise ServiceError(400, "Administrators cannot disable themselves")
        if not conn.execute("UPDATE users SET active=? WHERE id=?", (1 if active else 0, user_id)).rowcount:
            raise ServiceError(404, "User not found")
        if not active:
            _drop_user_sessions(conn, user_id)
        _log(conn, sess.user_id, sess.username, "admin.user.enable" if active else "admin.user.disable",
             user_id, ip=ip)
    return {"user_id": user_id, "active": active}


def admin_documents(conn, sess, ip=None):
    """Metadata only: filenames are encrypted and admins hold no document keys."""
    with db.write_tx(conn):
        _require_admin(conn, sess, "admin.documents.list", ip)
        rows = conn.execute(
            "SELECT d.id, u.username AS owner, d.size, d.version, d.created_at, d.updated_at, "
            "(SELECT COUNT(*) FROM document_keys k WHERE k.doc_id=d.id) AS grants "
            "FROM documents d JOIN users u ON u.id=d.owner_id ORDER BY d.updated_at DESC").fetchall()
    return [dict(r) for r in rows]


def admin_delete_document(conn, sess, doc_id, ip=None):
    with db.write_tx(conn):
        _require_admin(conn, sess, "admin.documents.delete", ip)
        if not _valid_uuid(doc_id) or not conn.execute("SELECT 1 FROM documents WHERE id=?", (doc_id,)).fetchone():
            raise ServiceError(404, "Document not found")
        _remove_document(conn, doc_id)
        _log(conn, sess.user_id, sess.username, "admin.document.delete", doc_id, ip=ip)
    return {"status": "deleted"}


def admin_integrity_scan(conn, sess, ip=None):
    """Key-less integrity scan: recompute SHA-256 of every stored ciphertext blob."""
    with db.write_tx(conn):
        _require_admin(conn, sess, "admin.integrity_scan", ip)
        findings, total = [], 0
        for d in conn.execute("SELECT id, ct_sha256 FROM documents").fetchall():
            total += 1
            path = _blob_path(d["id"])
            if not path.exists():
                findings.append({"doc_id": d["id"], "problem": "blob missing"})
            elif crypto.sha256_hex(path.read_bytes()) != d["ct_sha256"]:
                findings.append({"doc_id": d["id"], "problem": "ciphertext hash mismatch"})
        _log(conn, sess.user_id, sess.username, "admin.integrity_scan", ip=ip,
             outcome="success" if not findings else "failure", scanned=total, findings=len(findings))
    return {"scanned": total, "ok": not findings, "findings": findings}
