# Security Testing Report (auto-generated)

All tests ran against this application only, with controlled accounts (admin, alice, bob, mallory) and test data in a throw-away data directory. Production cryptographic parameters were used (PBKDF2 iterations = 600000, RSA-3072, DSA-2048, AES-256-GCM).

| # | Scenario | Result |
|---|---|---|
| | 1. Unauthorized document access | PASS |
| | 2. Identifier manipulation (IDOR) | PASS |
| | 3. Storage exposure | PASS |
| | 4. Document modification outside the application | PASS |
| | 5. Privilege misuse | PASS |
| | 6. Permission revocation | PASS |
| | 7. Audit tampering | PASS |
| | Appendix. Functional & authentication checks | PASS |

## 1. Unauthorized document access  - PASS

**Threat:** A valid but unauthorised user (mallory) tries to read, modify, delete or share alice's confidential document.

**Asset:** Confidential document (ciphertext + its key) owned by alice

**Steps (controlled test):**
1. mallory logs in with her own valid account.
2. mallory requests download / update / delete / share / verify for alice's document id.
3. mallory lists her documents.
4. admin reads the audit log for denied events by mallory.

**Expected behaviour:** Every attempt is rejected with 404 (no existence oracle); mallory's list is empty; each attempt is audited as authz.denied.

**Actual behaviour:** All five operations returned 404, list empty, 5 denied events audited, document unchanged.

**Evidence (test output):**
```
mallory download -> HTTP 404 'Document not found'
mallory update   -> HTTP 404 'Document not found'
mallory delete   -> HTTP 404 'Document not found'
mallory share    -> HTTP 404 'Document not found'
mallory verify   -> HTTP 404 'Document not found'
mallory document list -> []
audit #14 authz.denied outcome=denied ip=10.6.6.6 details={"operation":"read","reason":"no_grant"}
audit #13 authz.denied outcome=denied ip=10.6.6.6 details={"operation":"share","reason":"no_grant"}
audit #12 authz.denied outcome=denied ip=10.6.6.6 details={"operation":"delete","reason":"no_grant"}
audit #11 authz.denied outcome=denied ip=10.6.6.6 details={"operation":"update","reason":"no_grant"}
audit #10 authz.denied outcome=denied ip=10.6.6.6 details={"operation":"read","reason":"no_grant"}
alice can still read her document unchanged: True
```

**Limitation / improvement:** Rejected requests reveal nothing, but an attacker can still hammer the API; the system only has per-account login lock-out. Production would add IP/user rate limiting and alert on bursts of authz.denied.

## 2. Identifier manipulation (IDOR)  - PASS

**Threat:** mallory edits the document identifier in requests (guessing, tweaking, sequential ids, traversal strings, case changes).

**Asset:** Other users' documents addressed by id

**Steps (controlled test):**
1. Take alice's real id and flip its last hex digit; use all-zero/sequential ids; a random UUID; '../../etc/passwd'; the real id in UPPER case; SQL-injection style strings.
2. Send each as mallory to download.
3. Compare the response for an existing-but-forbidden id with a non-existent id.
4. mallory uploads a file named '../../evil.txt' and we inspect the blob directory.

**Expected behaviour:** All return the identical 404; no id leaks existence; unguessable UUIDv4 ids; filenames never reach the file system.

**Actual behaviour:** Every manipulated identifier produced the same 404 body; the file name was reduced to 'evil.txt' and stored only under a UUID.

**Evidence (test output):**
```
real id (forbidden)    id='1b517492-88c0-4b52-8d2c-c256f3b535e2'       -> HTTP 404 'Document not found'
last digit flipped     id='1b517492-88c0-4b52-8d2c-c256f3b535e0'       -> HTTP 404 'Document not found'
sequential id          id='00000000-0000-0000-0000-000000000001'       -> HTTP 404 'Document not found'
random uuid            id='2be4e4e8-af97-4163-95d0-294a4d1cc285'       -> HTTP 404 'Document not found'
path traversal         id='../../etc/passwd'                           -> HTTP 404 'Document not found'
upper-case real id     id='1B517492-88C0-4B52-8D2C-C256F3B535E2'       -> HTTP 404 'Document not found'
sql-style              id="1' OR '1'='1"                               -> HTTP 404 'Document not found'
integer id             id='1'                                          -> HTTP 404 'Document not found'
blob directory contains only server-generated names: ['1b517492-88c0-4b52-8d2c-c256f3b535e2.bin', 'a12d537b-3636-4007-8cab-374423d8d8e8.bin']
audit reasons recorded: malformed_id, no_grant, no_such_document
```

**Limitation / improvement:** Existence of a *user* is revealed by 'username taken' and by sharing (needed for usability). Mitigation: rate-limit and, if required, use opaque invitation codes.

## 3. Storage exposure  - PASS

**Threat:** An attacker (or a curious DB/storage administrator) copies the database file and the blob directory.

**Asset:** Confidentiality of document contents, filenames and keys at rest

**Steps (controlled test):**
1. Checkpoint SQLite and read the raw bytes of dms.sqlite3 and every blob.
2. Search all stolen bytes for the plaintext marker, the filename and the test password.
3. Try to decrypt the blob with a random key; unwrap the DEK with mallory's private key; decrypt alice's private key with a wrong password.
4. The (insider) admin tries to download alice's document.

**Expected behaviour:** No plaintext, filename or password in the stolen data; decryption attempts fail; only metadata is visible.

**Actual behaviour:** No secret material recoverable; attacker learns who owns which document, sizes, timestamps, version and the sharing graph.

**Evidence (test output):**
```
stolen bytes contain plaintext marker: False
stolen bytes contain document body: False
stolen bytes contain filename: False
stolen bytes contain test password: False
blob = 12-byte nonce + ciphertext + 16-byte tag; first 24 bytes: 0d5fa7daed7df44f3ab57968fedcc8fbc031c7402b890a1a
decrypt with random key succeeded: False
unwrap alice's DEK with mallory's private key succeeded: False
decrypt alice's private key with a wrong password succeeded: False
admin download attempt -> HTTP 404 'Document not found'
WHAT IS visible to the attacker (metadata): {'id': '520cdbc6-53dc-4882-bae1-d7a6f17e54ce', 'owner_id': 'f1f660c9-f22a-49ab-a655-29ac193f95ec', 'size': 99, 'version': 1, 'ct_sha256': '80a1244a6bf1b4bebf10c2e2257fa9976b33eee40d15e540786632de3c6071d0', 'created_at': 1795606892.950782}
plaintext length 71 B vs stored blob 99 B (size leaks length +28 B overhead)
```

**Limitation / improvement:** Metadata (owner, size, times, who-shares-with-whom, usernames) is not encrypted. Passwords with low entropy can be attacked offline against the PBKDF2-protected private keys. Mitigations: padding sizes, stronger KDF (Argon2id), password policy.

## 4. Document modification outside the application  - PASS

**Threat:** An attacker with file-system / database write access modifies, swaps or rolls back stored data.

**Asset:** Integrity of stored documents

**Steps (controlled test):**
1. (a) flip one byte of the ciphertext blob; alice downloads; admin runs key-less integrity scan; restore.
2. (b) alice saves v2; attacker puts the old v1 blob back; alice downloads.
3. (c) attacker also rewrites ct_sha256 in the DB to match the v1 blob.
4. (d) attacker swaps in another document's valid blob and fixes the hash in the DB.
5. (e) informational: complete consistent rollback of blob+all DB columns to v1.

**Expected behaviour:** (a)-(d) detected (HTTP 409 + audit 'doc.integrity_violation'); (e) documented limitation.

**Actual behaviour:** Bit flip, rollback, hash-rewrite and blob-swap were all detected; the app refused to return data and wrote integrity_violation audit entries.

**Evidence (test output):**
```
(a) alice download after 1-bit flip -> HTTP 409 'Integrity check failed: the stored document was modified or is corrupt'
(a) verify report: {'id': '92c11e7c-16eb-47e6-a8dc-8d805a24eb61', 'version': 1, 'ciphertext_hash_ok': False, 'signature_ok': True, 'gcm_tag_ok': False, 'signed_by': 'alice', 'intact': False}
(a) admin key-less scan: {'scanned': 1, 'ok': False, 'findings': [{'doc_id': '92c11e7c-16eb-47e6-a8dc-8d805a24eb61', 'problem': 'ciphertext hash mismatch'}]}
(a) after restoring the original blob download works again: True
(b) old v1 blob put back over v2 -> HTTP 409 'Integrity check failed: the stored document was modified or is corrupt'
(c) + DB hash rewritten -> HTTP 409 'Integrity check failed: the stored document was modified or is corrupt' ; reasons logged: ['{"reason":"ciphertext_hash_mismatch"}', '{"reason":"signature_invalid"}']
(d) another document's blob swapped in + hash fixed -> HTTP 409 'Integrity check failed: the stored document was modified or is corrupt'
(e) NOT-detected case: if an attacker with full write access restored blob AND version/hash/signature to a previous *validly signed* state, the document checks alone cannot tell. The audit log still contains the 'doc.update' v2 record: ['{"version":2}']
```

**Limitation / improvement:** Whole-state rollback to an older, validly signed version is not detectable from the document alone. Fix: store a monotonic version counter / latest hash in the signed audit chain (or external store) and compare on read.

## 5. Privilege misuse  - PASS

**Threat:** Users attempt operations beyond their role: viewer editing/sharing, normal user using admin functions, admin reading content.

**Asset:** Role boundaries (admin / owner / editor / viewer)

**Steps (controlled test):**
1. alice shares the document with bob as VIEWER; bob tries update, share, revoke, delete, list_grants.
2. alice upgrades bob to EDITOR; bob updates (allowed) but tries delete/share (denied).
3. alice tries to grant role 'owner'.
4. mallory (normal user) calls every admin operation.
5. admin (no document key) tries to read alice's document.

**Expected behaviour:** Viewer/editor limits enforced with 403; owner role cannot be granted; non-admins get 403 on admin ops; admin cannot read content.

**Actual behaviour:** Every out-of-role operation was refused (403; 400 for owner grant; 404 for admin content read) and audited.

**Evidence (test output):**
```
viewer update            -> HTTP 403 'Insufficient permission for this operation'
viewer share             -> HTTP 403 'Insufficient permission for this operation'
viewer revoke            -> HTTP 403 'Insufficient permission for this operation'
viewer delete            -> HTTP 403 'Insufficient permission for this operation'
viewer list_grants       -> HTTP 403 'Insufficient permission for this operation'
editor delete            -> HTTP 403 'Insufficient permission for this operation'
editor share             -> HTTP 403 'Insufficient permission for this operation'
grant owner role         -> HTTP 400 'role must be 'viewer' or 'editor' (ownership cannot be granted)'
user -> admin_users      -> HTTP 403 'Administrator privileges required'
user -> admin_audit      -> HTTP 403 'Administrator privileges required'
user -> verify_audit     -> HTTP 403 'Administrator privileges required'
user -> integrity_scan   -> HTTP 403 'Administrator privileges required'
user -> admin_delete     -> HTTP 403 'Administrator privileges required'
user -> disable user     -> HTTP 403 'Administrator privileges required'
admin download content   -> HTTP 404 'Document not found'
editor update (allowed): True
audit reasons: no_grant, not_admin, role_editor_lacks_delete, role_editor_lacks_share, role_viewer_lacks_delete, role_viewer_lacks_list_grants, role_viewer_lacks_revoke, role_viewer_lacks_share, role_viewer_lacks_update
```

**Limitation / improvement:** Roles are coarse (owner/editor/viewer). No attribute-based rules (time, IP, device) and no two-person approval for destructive admin actions such as admin_delete_document.

## 6. Permission revocation  - PASS

**Threat:** A user whose access was revoked (or expired) tries to keep reading; also what a malicious ex-recipient may have kept.

**Asset:** Continued access after revocation

**Steps (controlled test):**
1. alice shares a document with bob (viewer). bob downloads it and keeps (i) plaintext, (ii) his wrapped key, (iii) a ciphertext copy.
2. alice revokes bob with key rotation. bob tries to download / list.
3. bob tries his retained key on the NEW ciphertext, and on his old ciphertext copy.
4. Control: revocation WITHOUT rotation on a second document - does the retained key still open the live file?
5. Expiry: share with expires_in_hours, force expiry, bob tries again.

**Expected behaviour:** bob is denied immediately (404) and cannot open the new ciphertext; copies he already holds remain readable (documented limit).

**Actual behaviour:** Access ended immediately; the live file is re-encrypted under a key bob never saw. Copies he already holds still open.

**Evidence (test output):**
```
bob downloaded before revoke: True
revoke result: {'doc_id': '0744b2d7-1cb7-4064-a307-e266c94d53fd', 'revoked': 'bob', 'key_rotated': True}
bob download after revoke -> HTTP 404 'Document not found'
bob document list: []
bob's retained key opens the NEW live ciphertext: False
bob's retained key opens his OLD ciphertext copy / plaintext he already saved: True
alice still reads her document after rotation: True
CONTROL (no rotation): retained key opens live file: True  -> why rotation is the default
expired grant -> HTTP 404 'Document not found' (audit reason: grant_expired)
```

**Limitation / improvement:** Cryptography cannot un-read data: a downloaded plaintext or an old ciphertext copy plus the old key stay readable. Mitigations: short expiry, watermarking, view-only (no download) mode, and the audit trail of who downloaded what.

## 7. Audit tampering  - PASS

**Threat:** Someone alters or removes audit records to hide actions.

**Asset:** Integrity and completeness of the audit trail

**Steps (controlled test):**
1. Generate activity, then verify the untouched chain (baseline).
2. Try UPDATE and DELETE on audit_log through the application's DB connection.
3. Attacker with file access copies the DB, DROPs the trigger and: (a) edits an entry, (b) deletes a middle entry, (c) truncates the last entries, (d) edits an entry and recomputes every hash (without the signing key).
4. Run admin audit verification on each tampered copy.

**Expected behaviour:** App-level tampering is blocked by triggers; file-level tampering is always detected by hash chain, DSA signatures or the signed anchor.

**Actual behaviour:** Triggers refused app-level edits; every file-level tamper (edit, delete, truncate, re-hash) was detected by verification.

**Evidence (test output):**
```
baseline verification: {'ok': True, 'entries': 11, 'problems': []}
app-level UPDATE blocked: audit_log is append-only
app-level DELETE blocked: audit_log is append-only
(a_edit_entry) detected=True problems=[{'seq': 11, 'problem': 'entry content does not match its hash (entry modified)'}]
(b_delete_middle) detected=True problems=[{'seq': 12, 'problem': 'sequence gap after 10 (entries deleted)'}, {'seq': 12, 'problem': 'prev_hash does not match previous entry (chain broken)'}]
(c_truncate_tail) detected=True problems=[{'seq': None, 'problem': 'log head does not match signed anchor (tail truncated or replaced)'}]
(d_edit_and_rehash) detected=True problems=[{'seq': 11, 'problem': 'invalid server signature (entry forged or re-hashed)'}, {'seq': 12, 'problem': 'invalid server signature (entry forged or re-hashed)'}]
```

**Limitation / improvement:** An attacker who steals BOTH the database and the server's audit-signing key can forge a consistent log. Mitigations: protect the key with a passphrase/HSM (DMS_SERVER_KEY_PASSPHRASE), stream entries to a remote write-once log, publish the anchor periodically.

## Appendix. Functional & authentication checks  - PASS

**Threat:** Regression checks for the baseline features (not one of the seven required scenarios).

**Asset:** Authentication, sessions, upload/download/delete

**Steps (controlled test):**
1. Round-trip upload/download; update creates v2; list shows decrypted filename.
2. 5 wrong passwords lock the account; correct password is then refused while locked.
3. Password change keeps access to existing documents (private keys re-wrapped) and kills other sessions.
4. Disabled user's session stops working immediately; delete removes blob and keys.

**Expected behaviour:** All succeed.

**Actual behaviour:** All functional checks passed.

**Evidence (test output):**
```
round trip / versioning / list: [True, True, True]
failed logins -> [401, 401, 401, 401, 401]; correct password while locked -> 429
other session killed after password change: True; alice still decrypts with new password: True
disabled user: existing token -> 401, new login -> 401
blob removed after delete: True
```
