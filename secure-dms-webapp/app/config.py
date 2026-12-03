"""Central configuration.

Paths and cost parameters are set by init() so tests can use temp directories
and cheaper parameters. Production defaults are the strong values.
"""
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

DATA_DIR: Path = ROOT / "data"
DB_PATH: Path = DATA_DIR / "dms.sqlite3"
BLOB_DIR: Path = DATA_DIR / "blobs"            # ciphertext only - separate from the DB
SERVER_KEY_PATH: Path = DATA_DIR / "keys" / "audit_signing_dsa.pem"
ANCHOR_PATH: Path = DATA_DIR / "keys" / "audit_anchor.json"

PBKDF2_ITERATIONS = 600_000      # OWASP 2023 guidance for PBKDF2-HMAC-SHA256
RSA_BITS = 3072
DSA_BITS = 2048
MAX_UPLOAD_BYTES = 25 * 1024 * 1024

SESSION_IDLE_SECONDS = 30 * 60
SESSION_ABSOLUTE_SECONDS = 8 * 3600
MAX_FAILED_LOGINS = 5
LOCKOUT_SECONDS = 300
MIN_PASSWORD_LENGTH = 10


def init(data_dir=None, pbkdf2_iterations=None, rsa_bits=None):
    global DATA_DIR, DB_PATH, BLOB_DIR, SERVER_KEY_PATH, ANCHOR_PATH
    global PBKDF2_ITERATIONS, RSA_BITS, MAX_UPLOAD_BYTES
    DATA_DIR = Path(data_dir or os.environ.get("DMS_DATA_DIR") or (ROOT / "data")).resolve()
    DB_PATH = DATA_DIR / "dms.sqlite3"
    BLOB_DIR = DATA_DIR / "blobs"
    SERVER_KEY_PATH = DATA_DIR / "keys" / "audit_signing_dsa.pem"
    ANCHOR_PATH = DATA_DIR / "keys" / "audit_anchor.json"
    PBKDF2_ITERATIONS = int(pbkdf2_iterations or os.environ.get("DMS_PBKDF2_ITERS") or 600_000)
    RSA_BITS = int(rsa_bits or os.environ.get("DMS_RSA_BITS") or 3072)
    MAX_UPLOAD_BYTES = int(os.environ.get("DMS_MAX_UPLOAD_MB", "25")) * 1024 * 1024
