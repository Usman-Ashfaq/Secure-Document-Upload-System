# Database & Storage Design

**Rule:** the database holds *metadata and wrapped keys*; the file system holds *ciphertext only*. Plaintext never touches disk.

| Where | What | Why there |
|---|---|---|
| `blobs/<uuid>.bin` | `nonce(12) \|\| AES-256-GCM ciphertext \|\| tag(16)` | Big binary data; separation means a DB leak alone gives no content and a blob leak alone gives no keys |
| `users` | username, role, PBKDF2 salt+verifier, separate KEK salt, RSA/DSA **public** keys, RSA/DSA **private keys encrypted** under a password-derived key | Needed for login and sharing; private keys are useless without the password |
| `documents` | id, owner, **encrypted** filename, ciphertext size, version, SHA-256 of ciphertext, DSA signature, signer, timestamps | Integrity metadata. We deliberately store *no plaintext hash* (it would let a thief confirm guessed files) |
| `document_keys` | (doc, user) -> RSA-OAEP-wrapped DEK, role, granted_by, expiry | One row = one permission *and* one cryptographic capability |
| `sessions` | SHA-256(token), user, expiry | Token itself is never stored |
| `audit_log` | who/what/when/outcome/ip + `prev_hash`, `entry_hash`, DSA signature | Append-only (triggers) and tamper-evident |
| `keys/` | audit signing key (0600, optional passphrase), signed anchor `{seq,last_hash}` | Kept outside the DB so deleting DB rows cannot also remove the proof |

## If an attacker obtains the storage (scenario 3)
**Cannot learn:** contents, filenames, passwords, private keys (without cracking a password), which text a file contains.
**Can learn:** usernames, document count, who owns/shares what, sizes (+28 B overhead), versions, timestamps, ciphertext hashes.
