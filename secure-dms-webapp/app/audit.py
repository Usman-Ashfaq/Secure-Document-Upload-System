"""Tamper-evident audit log.

Every entry:  entry_hash = SHA-256(prev_hash || canonical(entry))  (hash chain)
              signature  = DSA(server audit key, entry_hash)
After each append a signed "anchor" {seq, last_hash} is written to a separate
file so that deleting the *tail* of the log is also detectable.
Passwords, tokens, keys and document contents are never logged.
"""
import json
import os
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import dsa

from . import config, crypto

GENESIS = "0" * 64
_FORBIDDEN = {"password", "token", "key", "dek", "secret", "content", "plaintext"}
_server_key = None


def _passphrase():
    p = os.environ.get("DMS_SERVER_KEY_PASSPHRASE")
    return p.encode() if p else None


def server_key():
    """Load (or create) the DSA key that signs audit entries."""
    global _server_key
    if _server_key is not None and _server_key[0] == config.SERVER_KEY_PATH:
        return _server_key[1]
    path: Path = config.SERVER_KEY_PATH
    if path.exists():
        key = serialization.load_pem_private_key(path.read_bytes(), password=_passphrase())
    else:
        key = dsa.generate_private_key(key_size=config.DSA_BITS)
        enc = (serialization.BestAvailableEncryption(_passphrase())
               if _passphrase() else serialization.NoEncryption())
        pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, enc)
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(pem)
    _server_key = (config.SERVER_KEY_PATH, key)
    return key


def _canonical(ts, actor_id, actor, action, target, outcome, ip, details: str) -> str:
    return json.dumps({"ts": ts, "actor_id": actor_id, "actor": actor, "action": action,
                       "target": target, "outcome": outcome, "ip": ip, "details": details},
                      sort_keys=True, separators=(",", ":"))


def _scrub(details):
    out = {}
    for k, v in (details or {}).items():
        if any(w in k.lower() for w in _FORBIDDEN):
            continue
        out[k] = v if isinstance(v, (int, float, bool)) or v is None else str(v)[:300]
    return json.dumps(out, sort_keys=True, separators=(",", ":"))


def _write_anchor(seq: int, entry_hash: str):
    sig = crypto.dsa_sign(server_key(), f"{seq}|{entry_hash}".encode()).hex()
    tmp = config.ANCHOR_PATH.with_suffix(".tmp")
    tmp.write_text(json.dumps({"seq": seq, "last_hash": entry_hash, "sig": sig}))
    os.replace(tmp, config.ANCHOR_PATH)


def log(conn, *, actor_id, actor, action, target=None, outcome="success", ip=None, details=None):
    """Append one entry. MUST be called inside db.write_tx (serialised writers)."""
    row = conn.execute("SELECT entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
    prev = row["entry_hash"] if row else GENESIS
    ts = datetime.now(timezone.utc).isoformat(timespec="microseconds")
    det = _scrub(details)
    entry_hash = crypto.sha256_hex((prev + _canonical(ts, actor_id, actor, action, target,
                                                      outcome, ip, det)).encode())
    sig = crypto.dsa_sign(server_key(), entry_hash.encode()).hex()
    cur = conn.execute(
        "INSERT INTO audit_log(ts,actor_id,actor,action,target,outcome,ip,details,prev_hash,entry_hash,signature)"
        " VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        (ts, actor_id, actor, action, target, outcome, ip, det, prev, entry_hash, sig))
    _write_anchor(cur.lastrowid, entry_hash)


def verify_chain(conn, anchor_path=None):
    """Re-derive every hash and signature. Returns {'ok': bool, 'entries': n, 'problems': [...]}."""
    anchor_path = Path(anchor_path or config.ANCHOR_PATH)
    pub = server_key().public_key()
    problems, prev, last, n, last_seq = [], GENESIS, None, 0, 0
    for r in conn.execute("SELECT * FROM audit_log ORDER BY seq ASC"):
        n += 1
        if last_seq and r["seq"] != last_seq + 1:
            problems.append({"seq": r["seq"], "problem": f"sequence gap after {last_seq} (entries deleted)"})
        last_seq = r["seq"]
        if r["prev_hash"] != prev:
            problems.append({"seq": r["seq"], "problem": "prev_hash does not match previous entry (chain broken)"})
        expect = crypto.sha256_hex((r["prev_hash"] + _canonical(
            r["ts"], r["actor_id"], r["actor"], r["action"], r["target"], r["outcome"],
            r["ip"], r["details"])).encode())
        if expect != r["entry_hash"]:
            problems.append({"seq": r["seq"], "problem": "entry content does not match its hash (entry modified)"})
        try:
            sig_ok = crypto.dsa_verify(pub, bytes.fromhex(r["signature"]), r["entry_hash"].encode())
        except ValueError:
            sig_ok = False
        if not sig_ok:
            problems.append({"seq": r["seq"], "problem": "invalid server signature (entry forged or re-hashed)"})
        prev, last = r["entry_hash"], r
        if len(problems) >= 20:
            break
    try:
        anchor = json.loads(anchor_path.read_text())
        a_ok = crypto.dsa_verify(pub, bytes.fromhex(anchor["sig"]),
                                 f"{anchor['seq']}|{anchor['last_hash']}".encode())
        if not a_ok:
            problems.append({"seq": None, "problem": "anchor signature invalid"})
        elif last is None or last["seq"] != anchor["seq"] or last["entry_hash"] != anchor["last_hash"]:
            problems.append({"seq": None, "problem": "log head does not match signed anchor (tail truncated or replaced)"})
    except FileNotFoundError:
        if n:
            problems.append({"seq": None, "problem": "anchor file missing"})
    return {"ok": not problems, "entries": n, "problems": problems}
