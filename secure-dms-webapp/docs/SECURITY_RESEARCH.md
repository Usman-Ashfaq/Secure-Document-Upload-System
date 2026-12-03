# Part 1 - Security Research Summary (alternatives, choice, reasons, limits)

## 1. Data storage & confidentiality
1. *How stored?* Encrypted blobs on disk (UUID names); metadata/wrapped keys in SQLite. 2. *Original vs protected?* Protected only - plaintext is never written. 3. *When?* In the application, before the first write (encrypt-then-store). 4. *DB vs separate?* DB: metadata + wrapped keys; disk: ciphertext; `keys/`: audit key + anchor. 5. *If storage is compromised?* See `DATABASE_AND_STORAGE.md` - ciphertext + metadata only. **Alternatives:** plaintext+ACL, disk encryption only, client-side E2EE. **Limit:** metadata visible.

## 2. Cryptographic protection
1. Only holders of a wrapped DEK **and** the matching private key can read. 2. GCM tag + SHA-256 + DSA signature. 3. DEK per document, wrapped per user; private keys encrypted by password-derived KEK; audit key file 0600 (+passphrase). 4. Lost password = lost key (zero-knowledge); compromised password -> disable account, revoke + rotate. 5. Server performs all crypto in this prototype (DDR-2); design is client-ready.

## 3. Authentication & authorisation
1. Password (PBKDF2) + bearer session. 2. Roles: system `admin|user`; per-document owner/editor/viewer. 3. Per-request grant lookup keyed by the *caller*. 4. Central `_authorize()` for every operation. 5. Yes - owner revokes instantly and rotates the key. UI hiding is irrelevant: there is no client-side gate.

## 4. Secure sharing
1. Wrap DEK for the recipient. 2. Enforced by DB grant + the cryptographic capability. 3. Revoked users get 404 and cannot decrypt new ciphertext. 4. Download links are avoided: every download needs a bearer token, so a leaked URL grants nothing. 5. Downloads are streamed from memory; no temp plaintext files are written; the audit log records each download. Copies already downloaded cannot be recalled.

## 5. Auditing & accountability
1. Authentication, document lifecycle, sharing, authorisation failures, integrity events, admin actions. 2. Triggers + hash chain + signatures + anchor. 3. Metadata, audit log, integrity scan - not contents. 4. **No** - admins hold no document keys. 5. Pattern analysis: repeated `authz.denied` with `no_such_document`/`malformed_id` (probing), `bad_password` bursts, `integrity_violation`.
