"""Part 3 - security testing & adversarial demonstration.

Each scenario runs against OUR OWN application, controlled test accounts and
controlled test data in a throw-away data directory. They call the service layer
directly (the same code the FastAPI routes call), so they run with only the
standard library + `cryptography`.

Run:  python scripts/run_scenarios.py      (writes evidence/SECURITY_TEST_REPORT.md)
"""
from __future__ import annotations

import os
import shutil
import sqlite3
import sys
import tempfile
import uuid
from dataclasses import dataclass, field
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import audit, config, crypto, db, services  # noqa: E402
from app.errors import ServiceError  # noqa: E402

PW = "Correct-Horse-9!"
MARKER = b"TOP-SECRET-MARKER-7f3a9c"
DOC_NAME = "secret_plan.txt"
DOC_BODY = b"Project Falcon launch plan. " + MARKER + b" Budget: 1,000,000."


@dataclass
class Result:
    name: str
    threat: str
    asset: str
    steps: list = field(default_factory=list)
    expected: str = ""
    actual: str = ""
    passed: bool = False
    evidence: list = field(default_factory=list)
    limitation: str = ""


class Env:
    def __init__(self, tmp=None, pbkdf2_iterations=None, rsa_bits=None):
        self.tmp = Path(tmp or tempfile.mkdtemp(prefix="dms-test-"))
        config.init(self.tmp, pbkdf2_iterations=pbkdf2_iterations, rsa_bits=rsa_bits)
        audit._server_key = None
        db.init_db()
        self.conn = db.connect()
        services.reset_sessions(self.conn)
        self.s = {}
        services.register(self.conn, "admin", PW, role="admin")
        for u in ("alice", "bob", "mallory"):
            services.register(self.conn, u, PW)
        for u in ("admin", "alice", "bob", "mallory"):
            self.s[u] = self.login(u)
        self.doc = services.upload(self.conn, self.s["alice"], DOC_NAME, DOC_BODY, ip="10.0.0.1")["id"]

    def login(self, user):
        tok = services.login(self.conn, user, PW, ip="10.0.0.9")["access_token"]
        return services.authenticate(self.conn, tok)

    def blob(self, doc_id=None):
        return config.BLOB_DIR / f"{doc_id or self.doc}.bin"

    def audit_rows(self, **flt):
        sql, args = "SELECT * FROM audit_log WHERE 1=1", []
        for k, v in flt.items():
            sql += f" AND {k}=?"
            args.append(v)
        return self.conn.execute(sql + " ORDER BY seq", args).fetchall()

    def close(self):
        self.conn.close()


def attempt(fn, *a, **kw):
    """Returns (status, detail) for a call that should fail, or (200, result) if it succeeded."""
    try:
        return 200, fn(*a, **kw)
    except ServiceError as e:
        return e.status, e.detail


# ============================================================== scenario 1
def s1_unauthorized_access(env: Env) -> Result:
    r = Result("1. Unauthorized document access",
               "A valid but unauthorised user (mallory) tries to read, modify, delete or share alice's confidential document.",
               "Confidential document (ciphertext + its key) owned by alice")
    r.steps = ["mallory logs in with her own valid account.",
               "mallory requests download / update / delete / share / verify for alice's document id.",
               "mallory lists her documents.",
               "admin reads the audit log for denied events by mallory."]
    r.expected = "Every attempt is rejected with 404 (no existence oracle); mallory's list is empty; each attempt is audited as authz.denied."
    m, d = env.s["mallory"], env.doc
    calls = {"download": lambda: services.download(env.conn, m, d, ip="10.6.6.6"),
             "update": lambda: services.update(env.conn, m, d, b"overwrite", ip="10.6.6.6"),
             "delete": lambda: services.delete(env.conn, m, d, ip="10.6.6.6"),
             "share": lambda: services.share(env.conn, m, d, "mallory", "viewer", ip="10.6.6.6"),
             "verify": lambda: services.verify_document(env.conn, m, d, ip="10.6.6.6")}
    results = {k: attempt(f) for k, f in calls.items()}
    for k, (st, det) in results.items():
        r.evidence.append(f"mallory {k:<8} -> HTTP {st} '{det}'")
    listing = services.list_documents(env.conn, m)
    r.evidence.append(f"mallory document list -> {listing}")
    denied = [x for x in services.admin_audit(env.conn, env.s["admin"], limit=50, action="authz.denied", actor="mallory")]
    for x in denied[:5]:
        r.evidence.append(f"audit #{x['seq']} {x['action']} outcome={x['outcome']} ip={x['ip']} details={x['details']}")
    still = services.download(env.conn, env.s["alice"], d)["data"] == DOC_BODY
    r.evidence.append(f"alice can still read her document unchanged: {still}")
    r.passed = all(st == 404 for st, _ in results.values()) and listing == [] and len(denied) >= 5 and still
    r.actual = "All five operations returned 404, list empty, %d denied events audited, document unchanged." % len(denied)
    r.limitation = ("Rejected requests reveal nothing, but an attacker can still hammer the API; the system only has per-account login "
                    "lock-out. Production would add IP/user rate limiting and alert on bursts of authz.denied.")
    return r


# ============================================================== scenario 2
def s2_identifier_manipulation(env: Env) -> Result:
    r = Result("2. Identifier manipulation (IDOR)",
               "mallory edits the document identifier in requests (guessing, tweaking, sequential ids, traversal strings, case changes).",
               "Other users' documents addressed by id")
    r.steps = ["Take alice's real id and flip its last hex digit; use all-zero/sequential ids; a random UUID; '../../etc/passwd'; "
               "the real id in UPPER case; SQL-injection style strings.",
               "Send each as mallory to download.",
               "Compare the response for an existing-but-forbidden id with a non-existent id.",
               "mallory uploads a file named '../../evil.txt' and we inspect the blob directory."]
    r.expected = "All return the identical 404; no id leaks existence; unguessable UUIDv4 ids; filenames never reach the file system."
    real = env.doc
    flipped = real[:-1] + ("0" if real[-1] != "0" else "1")
    tests = [("real id (forbidden)", real), ("last digit flipped", flipped),
             ("sequential id", "00000000-0000-0000-0000-000000000001"),
             ("random uuid", str(uuid.uuid4())), ("path traversal", "../../etc/passwd"),
             ("upper-case real id", real.upper()), ("sql-style", "1' OR '1'='1"), ("integer id", "1")]
    out = []
    for label, ident in tests:
        st, det = attempt(services.download, env.conn, env.s["mallory"], ident, ip="10.6.6.6")
        out.append((st, det))
        r.evidence.append(f"{label:<22} id={ident[:40]!r:<44} -> HTTP {st} '{det}'")
    up = services.upload(env.conn, env.s["mallory"], "../../evil.txt", b"x", ip="10.6.6.6")
    files = sorted(p.name for p in config.BLOB_DIR.iterdir())
    r.evidence.append(f"blob directory contains only server-generated names: {files}")
    reasons = [x["details"] for x in env.audit_rows(action="authz.denied", actor="mallory")]
    r.evidence.append("audit reasons recorded: " + ", ".join(sorted({__import__('json').loads(x)['reason'] for x in reasons})))
    uniform = len({o for o in out}) == 1
    names_ok = all(f.endswith(".bin") and services._valid_uuid(f[:-4]) for f in files)
    r.passed = uniform and out[0][0] == 404 and names_ok and up["name"] == "evil.txt"
    r.actual = "Every manipulated identifier produced the same 404 body; the file name was reduced to 'evil.txt' and stored only under a UUID."
    r.limitation = ("Existence of a *user* is revealed by 'username taken' and by sharing (needed for usability). "
                    "Mitigation: rate-limit and, if required, use opaque invitation codes.")
    return r


# ============================================================== scenario 3
def s3_storage_exposure(env: Env) -> Result:
    r = Result("3. Storage exposure",
               "An attacker (or a curious DB/storage administrator) copies the database file and the blob directory.",
               "Confidentiality of document contents, filenames and keys at rest")
    r.steps = ["Checkpoint SQLite and read the raw bytes of dms.sqlite3 and every blob.",
               "Search all stolen bytes for the plaintext marker, the filename and the test password.",
               "Try to decrypt the blob with a random key; unwrap the DEK with mallory's private key; decrypt alice's private key with a wrong password.",
               "The (insider) admin tries to download alice's document."]
    r.expected = "No plaintext, filename or password in the stolen data; decryption attempts fail; only metadata is visible."
    env.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    raw_db = Path(config.DB_PATH).read_bytes()
    blobs = {p.name: p.read_bytes() for p in config.BLOB_DIR.iterdir()}
    stolen = raw_db + b"".join(blobs.values())
    checks = {"plaintext marker": MARKER, "document body": DOC_BODY[:20], "filename": DOC_NAME.encode(),
              "test password": PW.encode()}
    leaked = {k: (v in stolen) for k, v in checks.items()}
    for k, v in leaked.items():
        r.evidence.append(f"stolen bytes contain {k}: {v}")
    blob = env.blob().read_bytes()
    r.evidence.append(f"blob = 12-byte nonce + ciphertext + 16-byte tag; first 24 bytes: {blob[:24].hex()}")
    try:
        crypto.aes_decrypt(os.urandom(32), blob, services._aad_content(env.doc, 1))
        rand_ok = True
    except crypto.CryptoError:
        rand_ok = False
    row = env.conn.execute("SELECT wrapped_dek FROM document_keys WHERE doc_id=? AND user_id=(SELECT id FROM users WHERE username='alice')", (env.doc,)).fetchone()
    try:
        crypto.rsa_unwrap(env.s["mallory"].rsa_priv, row["wrapped_dek"])
        unwrap_ok = True
    except crypto.CryptoError:
        unwrap_ok = False
    u = env.conn.execute("SELECT * FROM users WHERE username='alice'").fetchone()
    try:
        kek = crypto.pbkdf2("wrong-password-guess", u["kek_salt"], u["iterations"])
        crypto.unwrap_private_key(kek, u["rsa_priv_enc"], f"rsa:{u['id']}")
        pk_ok = True
    except crypto.CryptoError:
        pk_ok = False
    st, det = attempt(services.download, env.conn, env.s["admin"], env.doc)
    r.evidence += [f"decrypt with random key succeeded: {rand_ok}", f"unwrap alice's DEK with mallory's private key succeeded: {unwrap_ok}",
                   f"decrypt alice's private key with a wrong password succeeded: {pk_ok}",
                   f"admin download attempt -> HTTP {st} '{det}'"]
    d = env.conn.execute("SELECT id,owner_id,size,version,ct_sha256,created_at FROM documents WHERE id=?", (env.doc,)).fetchone()
    r.evidence.append("WHAT IS visible to the attacker (metadata): " + str(dict(d)))
    r.evidence.append(f"plaintext length {len(DOC_BODY)} B vs stored blob {len(blob)} B (size leaks length +28 B overhead)")
    r.passed = (not any(leaked.values())) and not rand_ok and not unwrap_ok and not pk_ok and st == 404
    r.actual = "No secret material recoverable; attacker learns who owns which document, sizes, timestamps, version and the sharing graph."
    r.limitation = ("Metadata (owner, size, times, who-shares-with-whom, usernames) is not encrypted. Passwords with low entropy can be attacked "
                    "offline against the PBKDF2-protected private keys. Mitigations: padding sizes, stronger KDF (Argon2id), password policy.")
    return r


# ============================================================== scenario 4
def s4_document_modification(env: Env) -> Result:
    r = Result("4. Document modification outside the application",
               "An attacker with file-system / database write access modifies, swaps or rolls back stored data.",
               "Integrity of stored documents")
    r.steps = ["(a) flip one byte of the ciphertext blob; alice downloads; admin runs key-less integrity scan; restore.",
               "(b) alice saves v2; attacker puts the old v1 blob back; alice downloads.",
               "(c) attacker also rewrites ct_sha256 in the DB to match the v1 blob.",
               "(d) attacker swaps in another document's valid blob and fixes the hash in the DB.",
               "(e) informational: complete consistent rollback of blob+all DB columns to v1."]
    r.expected = "(a)-(d) detected (HTTP 409 + audit 'doc.integrity_violation'); (e) documented limitation."
    a, d, p = env.s["alice"], env.doc, env.blob()
    orig = p.read_bytes()
    ok = []

    # (a) bit flip
    tampered = bytearray(orig)
    tampered[20] ^= 0x01
    p.write_bytes(bytes(tampered))
    st, det = attempt(services.download, env.conn, a, d)
    rep = services.verify_document(env.conn, a, d)
    scan = services.admin_integrity_scan(env.conn, env.s["admin"])
    r.evidence += [f"(a) alice download after 1-bit flip -> HTTP {st} '{det}'",
                   f"(a) verify report: {rep}", f"(a) admin key-less scan: {scan}"]
    ok.append(st == 409 and not rep["intact"] and not scan["ok"])
    p.write_bytes(orig)
    ok.append(services.download(env.conn, a, d)["data"] == DOC_BODY)
    r.evidence.append("(a) after restoring the original blob download works again: %s" % ok[-1])

    # (b) rollback to old version
    v1_blob = orig
    services.update(env.conn, a, d, DOC_BODY + b" [v2 edit]")
    p.write_bytes(v1_blob)
    st, det = attempt(services.download, env.conn, a, d)
    r.evidence.append(f"(b) old v1 blob put back over v2 -> HTTP {st} '{det}'")
    ok.append(st == 409)

    # (c) attacker also fixes hash in DB
    env.conn.execute("UPDATE documents SET ct_sha256=? WHERE id=?", (crypto.sha256_hex(v1_blob), d))
    st, det = attempt(services.download, env.conn, a, d)
    ev = env.audit_rows(action="doc.integrity_violation")
    r.evidence.append(f"(c) + DB hash rewritten -> HTTP {st} '{det}' ; reasons logged: {[x['details'] for x in ev][-2:]}")
    ok.append(st == 409)

    # (d) swap in a different valid blob (bob's own doc) and fix hash
    other = services.upload(env.conn, env.s["bob"], "bobs.txt", b"bob private data")["id"]
    p.write_bytes(env.blob(other).read_bytes())
    env.conn.execute("UPDATE documents SET ct_sha256=? WHERE id=?", (crypto.sha256_hex(p.read_bytes()), d))
    st, det = attempt(services.download, env.conn, a, d)
    r.evidence.append(f"(d) another document's blob swapped in + hash fixed -> HTTP {st} '{det}'")
    ok.append(st == 409)

    # (e) full consistent rollback (informational)
    cur = env.conn.execute("SELECT * FROM documents WHERE id=?", (d,)).fetchone()
    r.evidence.append("(e) NOT-detected case: if an attacker with full write access restored blob AND version/hash/signature to a "
                      "previous *validly signed* state, the document checks alone cannot tell. The audit log still contains the "
                      f"'doc.update' v2 record: {[x['details'] for x in env.audit_rows(action='doc.update', target=d)]}")
    r.passed = all(ok)
    r.actual = "Bit flip, rollback, hash-rewrite and blob-swap were all detected; the app refused to return data and wrote integrity_violation audit entries."
    r.limitation = ("Whole-state rollback to an older, validly signed version is not detectable from the document alone. "
                    "Fix: store a monotonic version counter / latest hash in the signed audit chain (or external store) and compare on read.")
    return r


# ============================================================== scenario 5
def s5_privilege_misuse(env: Env) -> Result:
    r = Result("5. Privilege misuse",
               "Users attempt operations beyond their role: viewer editing/sharing, normal user using admin functions, admin reading content.",
               "Role boundaries (admin / owner / editor / viewer)")
    r.steps = ["alice shares the document with bob as VIEWER; bob tries update, share, revoke, delete, list_grants.",
               "alice upgrades bob to EDITOR; bob updates (allowed) but tries delete/share (denied).",
               "alice tries to grant role 'owner'.",
               "mallory (normal user) calls every admin operation.",
               "admin (no document key) tries to read alice's document."]
    r.expected = "Viewer/editor limits enforced with 403; owner role cannot be granted; non-admins get 403 on admin ops; admin cannot read content."
    a, b, m, adm, d = env.s["alice"], env.s["bob"], env.s["mallory"], env.s["admin"], env.doc
    services.share(env.conn, a, d, "bob", "viewer")
    res = {"viewer update": attempt(services.update, env.conn, b, d, b"x"),
           "viewer share": attempt(services.share, env.conn, b, d, "mallory", "viewer"),
           "viewer revoke": attempt(services.revoke, env.conn, b, d, "alice"),
           "viewer delete": attempt(services.delete, env.conn, b, d),
           "viewer list_grants": attempt(services.list_grants, env.conn, b, d)}
    services.share(env.conn, a, d, "bob", "editor")
    edit_ok = attempt(services.update, env.conn, b, d, DOC_BODY + b" [bob edit]")[0] == 200
    res["editor delete"] = attempt(services.delete, env.conn, b, d)
    res["editor share"] = attempt(services.share, env.conn, b, d, "mallory", "viewer")
    res["grant owner role"] = attempt(services.share, env.conn, a, d, "bob", "owner")
    res["user -> admin_users"] = attempt(services.admin_users, env.conn, m)
    res["user -> admin_audit"] = attempt(services.admin_audit, env.conn, m)
    res["user -> verify_audit"] = attempt(services.admin_verify_audit, env.conn, m)
    res["user -> integrity_scan"] = attempt(services.admin_integrity_scan, env.conn, m)
    res["user -> admin_delete"] = attempt(services.admin_delete_document, env.conn, m, d)
    res["user -> disable user"] = attempt(services.admin_set_active, env.conn, m, "x", False)
    res["admin download content"] = attempt(services.download, env.conn, adm, d)
    for k, (st, det) in res.items():
        r.evidence.append(f"{k:<24} -> HTTP {st} '{det}'")
    r.evidence.append(f"editor update (allowed): {edit_ok}")
    reasons = sorted({__import__('json').loads(x['details'])['reason'] for x in env.audit_rows(action='authz.denied')})
    r.evidence.append("audit reasons: " + ", ".join(reasons))
    expected_codes = {"grant owner role": 400, "admin download content": 404}
    good = all(st == expected_codes.get(k, 403) for k, (st, _) in res.items()) and edit_ok
    r.passed = good
    r.actual = "Every out-of-role operation was refused (403; 400 for owner grant; 404 for admin content read) and audited."
    r.limitation = ("Roles are coarse (owner/editor/viewer). No attribute-based rules (time, IP, device) and no two-person approval for "
                    "destructive admin actions such as admin_delete_document.")
    return r


# ============================================================== scenario 6
def s6_revocation(env: Env) -> Result:
    r = Result("6. Permission revocation",
               "A user whose access was revoked (or expired) tries to keep reading; also what a malicious ex-recipient may have kept.",
               "Continued access after revocation")
    r.steps = ["alice shares a document with bob (viewer). bob downloads it and keeps (i) plaintext, (ii) his wrapped key, (iii) a ciphertext copy.",
               "alice revokes bob with key rotation. bob tries to download / list.",
               "bob tries his retained key on the NEW ciphertext, and on his old ciphertext copy.",
               "Control: revocation WITHOUT rotation on a second document - does the retained key still open the live file?",
               "Expiry: share with expires_in_hours, force expiry, bob tries again."]
    r.expected = "bob is denied immediately (404) and cannot open the new ciphertext; copies he already holds remain readable (documented limit)."
    a, b, d = env.s["alice"], env.s["bob"], env.doc
    services.share(env.conn, a, d, "bob", "viewer")
    got = services.download(env.conn, b, d)
    old_wrapped = env.conn.execute("SELECT wrapped_dek FROM document_keys WHERE doc_id=? AND user_id=?", (d, b.user_id)).fetchone()["wrapped_dek"]
    old_blob = env.blob().read_bytes()
    r.evidence.append(f"bob downloaded before revoke: {got['data'] == DOC_BODY}")
    rv = services.revoke(env.conn, a, d, "bob", rotate_key=True)
    r.evidence.append(f"revoke result: {rv}")
    st, det = attempt(services.download, env.conn, b, d)
    lst = services.list_documents(env.conn, b)
    r.evidence += [f"bob download after revoke -> HTTP {st} '{det}'", f"bob document list: {[x['name'] for x in lst]}"]
    old_dek = crypto.rsa_unwrap(b.rsa_priv, old_wrapped)
    try:
        crypto.aes_decrypt(old_dek, env.blob().read_bytes(), services._aad_content(d, 1))
        new_open = True
    except crypto.CryptoError:
        new_open = False
    try:
        copy_open = crypto.aes_decrypt(old_dek, old_blob, services._aad_content(d, 1)) == DOC_BODY
    except crypto.CryptoError:
        copy_open = False
    r.evidence += [f"bob's retained key opens the NEW live ciphertext: {new_open}",
                   f"bob's retained key opens his OLD ciphertext copy / plaintext he already saved: {copy_open}"]
    alice_ok = services.download(env.conn, a, d)["data"] == DOC_BODY
    r.evidence.append(f"alice still reads her document after rotation: {alice_ok}")

    d2 = services.upload(env.conn, a, "second.txt", b"second document body")["id"]
    services.share(env.conn, a, d2, "bob", "viewer")
    w2 = env.conn.execute("SELECT wrapped_dek FROM document_keys WHERE doc_id=? AND user_id=?", (d2, b.user_id)).fetchone()["wrapped_dek"]
    services.revoke(env.conn, a, d2, "bob", rotate_key=False)
    try:
        still = crypto.aes_decrypt(crypto.rsa_unwrap(b.rsa_priv, w2), env.blob(d2).read_bytes(), services._aad_content(d2, 1)) == b"second document body"
    except crypto.CryptoError:
        still = False
    r.evidence.append(f"CONTROL (no rotation): retained key opens live file: {still}  -> why rotation is the default")

    services.share(env.conn, a, d, "bob", "viewer", expires_in_hours=1)
    env.conn.execute("UPDATE document_keys SET expires_at=? WHERE doc_id=? AND user_id=?", (1.0, d, b.user_id))
    st2, det2 = attempt(services.download, env.conn, b, d)
    why = __import__('json').loads(env.audit_rows(action="authz.denied", actor="bob")[-1]["details"])["reason"]
    r.evidence.append(f"expired grant -> HTTP {st2} '{det2}' (audit reason: {why})")
    r.passed = (st == 404 and lst == [] and not new_open and copy_open and alice_ok and still and st2 == 404 and why == "grant_expired")
    r.actual = "Access ended immediately; the live file is re-encrypted under a key bob never saw. Copies he already holds still open."
    r.limitation = ("Cryptography cannot un-read data: a downloaded plaintext or an old ciphertext copy plus the old key stay readable. "
                    "Mitigations: short expiry, watermarking, view-only (no download) mode, and the audit trail of who downloaded what.")
    return r


# ============================================================== scenario 7
def s7_audit_tampering(env: Env) -> Result:
    r = Result("7. Audit tampering",
               "Someone alters or removes audit records to hide actions.",
               "Integrity and completeness of the audit trail")
    r.steps = ["Generate activity, then verify the untouched chain (baseline).",
               "Try UPDATE and DELETE on audit_log through the application's DB connection.",
               "Attacker with file access copies the DB, DROPs the trigger and: (a) edits an entry, (b) deletes a middle entry, "
               "(c) truncates the last entries, (d) edits an entry and recomputes every hash (without the signing key).",
               "Run admin audit verification on each tampered copy."]
    r.expected = "App-level tampering is blocked by triggers; file-level tampering is always detected by hash chain, DSA signatures or the signed anchor."
    services.download(env.conn, env.s["alice"], env.doc)
    attempt(services.download, env.conn, env.s["mallory"], env.doc)
    base = services.admin_verify_audit(env.conn, env.s["admin"])
    r.evidence.append(f"baseline verification: {base}")
    blocked = {}
    for label, sql in (("UPDATE", "UPDATE audit_log SET outcome='success' WHERE outcome='denied'"),
                       ("DELETE", "DELETE FROM audit_log WHERE actor='mallory'")):
        try:
            env.conn.execute(sql)
            blocked[label] = False
        except sqlite3.DatabaseError as e:
            blocked[label] = True
            r.evidence.append(f"app-level {label} blocked: {e}")
    env.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    results = {}

    def tampered_copy(name, action):
        copy = env.tmp / f"tamper_{name}.sqlite3"
        shutil.copy(config.DB_PATH, copy)
        shutil.copy(config.ANCHOR_PATH, env.tmp / f"tamper_{name}.anchor.json")
        c = sqlite3.connect(copy, isolation_level=None)
        c.row_factory = sqlite3.Row
        c.execute("DROP TRIGGER audit_no_update")
        c.execute("DROP TRIGGER audit_no_delete")
        action(c)
        res = audit.verify_chain(c, anchor_path=env.tmp / f"tamper_{name}.anchor.json")
        c.close()
        results[name] = res
        r.evidence.append(f"({name}) detected={not res['ok']} problems={res['problems'][:2]}")

    mid = env.conn.execute("SELECT seq FROM audit_log WHERE outcome='denied' ORDER BY seq LIMIT 1").fetchone()["seq"]
    tampered_copy("a_edit_entry", lambda c: c.execute("UPDATE audit_log SET outcome='success' WHERE seq=?", (mid,)))
    tampered_copy("b_delete_middle", lambda c: c.execute("DELETE FROM audit_log WHERE seq=?", (mid,)))
    tampered_copy("c_truncate_tail", lambda c: c.execute("DELETE FROM audit_log WHERE seq > (SELECT MAX(seq)-3 FROM audit_log)"))

    def rehash(c):
        c.execute("UPDATE audit_log SET outcome='success' WHERE seq=?", (mid,))
        prev = audit.GENESIS
        for row in c.execute("SELECT * FROM audit_log ORDER BY seq").fetchall():
            h = crypto.sha256_hex((prev + audit._canonical(row["ts"], row["actor_id"], row["actor"], row["action"],
                                                           row["target"], row["outcome"], row["ip"], row["details"])).encode())
            c.execute("UPDATE audit_log SET prev_hash=?, entry_hash=? WHERE seq=?", (prev, h, row["seq"]))
            prev = h
    tampered_copy("d_edit_and_rehash", rehash)
    r.passed = base["ok"] and all(blocked.values()) and all(not v["ok"] for v in results.values())
    r.actual = "Triggers refused app-level edits; every file-level tamper (edit, delete, truncate, re-hash) was detected by verification."
    r.limitation = ("An attacker who steals BOTH the database and the server's audit-signing key can forge a consistent log. "
                    "Mitigations: protect the key with a passphrase/HSM (DMS_SERVER_KEY_PASSPHRASE), stream entries to a remote write-once log, "
                    "publish the anchor periodically.")
    return r


# ============================================================== functional checks
def functional_checks(env: Env) -> Result:
    r = Result("Appendix. Functional & authentication checks",
               "Regression checks for the baseline features (not one of the seven required scenarios).",
               "Authentication, sessions, upload/download/delete")
    r.steps = ["Round-trip upload/download; update creates v2; list shows decrypted filename.",
               "5 wrong passwords lock the account; correct password is then refused while locked.",
               "Password change keeps access to existing documents (private keys re-wrapped) and kills other sessions.",
               "Disabled user's session stops working immediately; delete removes blob and keys."]
    r.expected = "All succeed."
    a = env.s["alice"]
    ok = []
    got = services.download(env.conn, a, env.doc)
    ok.append(got["data"] == DOC_BODY and got["name"] == DOC_NAME and got["signed_by"] == "alice")
    up = services.update(env.conn, a, env.doc, b"v2 body")
    ok.append(up["version"] == 2 and services.download(env.conn, a, env.doc)["data"] == b"v2 body")
    ok.append(services.list_documents(env.conn, a)[0]["name"] == DOC_NAME)
    r.evidence.append(f"round trip / versioning / list: {ok}")
    codes = [attempt(services.login, env.conn, "bob", "wrong-password-x")[0] for _ in range(config.MAX_FAILED_LOGINS)]
    locked = attempt(services.login, env.conn, "bob", PW)[0]
    r.evidence.append(f"failed logins -> {codes}; correct password while locked -> {locked}")
    ok.append(codes[-1] == 401 and locked == 429)
    env.conn.execute("UPDATE users SET locked_until=0 WHERE username='bob'")
    old_tok = services.login(env.conn, "alice", PW)["access_token"]
    services.change_password(env.conn, a, PW, "A-Brand-New-Passw0rd!")
    st_old = attempt(services.authenticate, env.conn, old_tok)[0]
    tok = services.login(env.conn, "alice", "A-Brand-New-Passw0rd!")["access_token"]
    s2 = services.authenticate(env.conn, tok)
    ok.append(st_old == 401 and services.download(env.conn, s2, env.doc)["data"] == b"v2 body")
    r.evidence.append(f"other session killed after password change: {st_old == 401}; alice still decrypts with new password: {ok[-1]}")
    mal_tok = services.login(env.conn, "mallory", PW)["access_token"]
    mal = services.authenticate(env.conn, mal_tok)
    services.admin_set_active(env.conn, env.s["admin"], mal.user_id, False)
    st_dis = attempt(services.authenticate, env.conn, mal_tok)[0]
    st_login = attempt(services.login, env.conn, "mallory", PW)[0]
    r.evidence.append(f"disabled user: existing token -> {st_dis}, new login -> {st_login}")
    ok.append(st_dis == 401 and st_login == 401)
    services.delete(env.conn, s2, env.doc)
    ok.append(not env.blob().exists())
    r.evidence.append(f"blob removed after delete: {not env.blob().exists()}")
    r.passed = all(ok)
    r.actual = "All functional checks passed." if r.passed else f"failures: {ok}"
    return r


SCENARIOS = [s1_unauthorized_access, s2_identifier_manipulation, s3_storage_exposure, s4_document_modification,
             s5_privilege_misuse, s6_revocation, s7_audit_tampering, functional_checks]


def run_all(pbkdf2_iterations=None, rsa_bits=None):
    results = []
    for fn in SCENARIOS:                 # fresh, isolated environment per scenario
        env = Env(pbkdf2_iterations=pbkdf2_iterations, rsa_bits=rsa_bits)
        try:
            results.append(fn(env))
        finally:
            env.close()
            shutil.rmtree(env.tmp, ignore_errors=True)
    return results


def render_markdown(results) -> str:
    out = ["# Security Testing Report (auto-generated)\n",
           "All tests ran against this application only, with controlled accounts (admin, alice, bob, mallory) and test data in a "
           "throw-away data directory. Production cryptographic parameters were used "
           f"(PBKDF2 iterations = {config.PBKDF2_ITERATIONS}, RSA-{config.RSA_BITS}, DSA-{config.DSA_BITS}, AES-256-GCM).\n",
           "| # | Scenario | Result |", "|---|---|---|"]
    for x in results:
        out.append(f"| | {x.name} | {'PASS' if x.passed else 'FAIL'} |")
    for x in results:
        out += [f"\n## {x.name}  - {'PASS' if x.passed else 'FAIL'}\n", f"**Threat:** {x.threat}\n", f"**Asset:** {x.asset}\n",
                "**Steps (controlled test):**"] + [f"{i}. {s}" for i, s in enumerate(x.steps, 1)]
        out += [f"\n**Expected behaviour:** {x.expected}\n", f"**Actual behaviour:** {x.actual}\n", "**Evidence (test output):**", "```"]
        out += x.evidence + ["```", f"\n**Limitation / improvement:** {x.limitation}" if x.limitation else ""]
    return "\n".join(out)
