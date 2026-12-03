# Design Decision Records (Part 4)

Each record: problem - alternatives - decision - IS concepts - limitations/trade-offs.

## DDR-1 Document storage and protection
* **Problem:** where/how to store uploads so storage compromise does not reveal content.
* **Alternatives:** (a) plaintext on disk + access control only; (b) full-disk/DB encryption (TDE); (c) application-level encryption before storage (selected); (d) client-side end-to-end encryption.
* **Decision:** encrypt **in the application before anything is written** (AES-256-GCM); ciphertext in a blob directory, metadata + wrapped keys in SQLite; filenames encrypted too; no plaintext hash stored.
* **Concepts:** data at rest, defence in depth, storage separation, encryption boundary, metadata minimisation.
* **Limitations:** server sees plaintext in RAM during requests; size/time/ownership metadata remains visible; (d) would remove the first at the price of usability.

## DDR-2 Cryptographic approach and key management
* **Problem:** let only authorised users read, detect modification, share without re-encrypting, survive revocation.
* **Alternatives:** single master key (server-wide); password-derived key per file; **hybrid envelope encryption** (selected); pure RSA.
* **Decision:** AES-256-GCM for data, per-document random DEK, RSA-3072-OAEP wrapping per user, DSA signature over the ciphertext hash, SHA-256 for hashes, PBKDF2-SHA256 (600k) for passwords/KEK; private keys stored encrypted under the user's password.
* **Concepts:** symmetric vs asymmetric crypto, AEAD, hybrid encryption, digital signatures, key wrapping, KDF, encrypt-then-sign.
* **Limitations:** no recovery of lost passwords; DSA is legacy (FIPS 186-5); server-side crypto (L1); no HSM.

## DDR-3 Authentication and access-control model
* **Problem:** distinguish admin/owner/editor/viewer and stop cross-user access on every operation.
* **Alternatives:** pure RBAC; ABAC; ACL-only DAC; **RBAC (system) + DAC (per-document grants)** (selected).
* **Decision:** system roles `admin|user`; per-document roles stored in `document_keys`; one central `_authorize()`; uniform 404; admins hold no document keys; session tokens stored hashed.
* **Concepts:** authentication vs authorisation, least privilege, BOLA/IDOR, complete mediation, secure sessions.
* **Limitations:** roles are coarse; no MFA; no contextual (ABAC) rules.

## DDR-4 Sharing and permission revocation
* **Problem:** share confidentially, and make revocation meaningful.
* **Alternatives:** public/secret download links; server-only ACL flag; re-share by copying file; **per-user key wrapping + key rotation on revoke** (selected).
* **Decision:** sharing = wrap DEK for recipient (+ optional expiry); no public URLs (all downloads need a bearer token, so links cannot leak access); revoke = delete grant + rotate DEK + re-encrypt + re-sign.
* **Concepts:** capability-based access, cryptographic revocation, forward secrecy of future versions, link-leak risk.
* **Limitations:** copies already downloaded cannot be recalled; rotation cost grows with file size.

## DDR-5 Audit logging and protection of audit records
* **Problem:** trustworthy record of security events that even a privileged attacker cannot silently change.
* **Alternatives:** plain log file; DB table; DB table with triggers; **hash chain + signatures + signed anchor** (selected); external SIEM/WORM.
* **Decision:** append-only table (triggers) + `entry_hash = SHA-256(prev||entry)` + DSA signature + signed head anchor stored outside the DB; admin `/audit/verify`; no secrets/content logged.
* **Concepts:** accountability, non-repudiation, tamper evidence, integrity chains, least privilege for administrators.
* **Limitations:** detects but does not prevent tampering; attacker with DB + signing key can forge; recommend remote write-once shipping.

## DDR-6 Framework and database
* **Problem:** choose the implementation stack.
* **Alternatives:** Django/Flask/FastAPI; SQLite/PostgreSQL.
* **Decision:** FastAPI + SQLite (stdlib) + `cryptography`. FastAPI gives typed validation and built-in OpenAPI UI for the demo; SQLite supports triggers and transactions (`BEGIN IMMEDIATE` serialises the audit chain) with zero setup.
* **Limitations:** SQLite is single-node; for production use PostgreSQL with row-level security and a separate audit DB role.
