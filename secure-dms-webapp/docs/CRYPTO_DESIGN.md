# Cryptographic Design

| Primitive | Use | Parameters | Library |
|---|---|---|---|
| **AES-256-GCM** | Encrypt file, filename, and users' private keys | 256-bit key, 96-bit random nonce per encryption, AAD = `doc:<id>:v<version>` / `name:<id>` / `rsa:<uid>` | `cryptography` (OpenSSL) |
| **RSA-OAEP** | Wrap the per-document key (DEK) for each authorised user | 3072-bit, OAEP with SHA-256/MGF1-SHA-256 | `cryptography` |
| **SHA-256** | Ciphertext hash, token hash, audit hash chain, inside PBKDF2 and DSA | - | `hashlib`/`cryptography` |
| **DSA** | Sign each document version (`id\|version\|ct_sha256`) with the writer's key; sign each audit entry + anchor with the server key | 2048-bit (shared domain parameters, per-user keys) | `cryptography` |
| **PBKDF2-HMAC-SHA256** | Password verifier and key-encryption-key (two independent salts) | 600 000 iterations | `cryptography` |

No algorithm is implemented by hand.

## Why a hybrid scheme
RSA cannot encrypt large files and is slow; AES is fast but needs a shared key. So: random **DEK** per document encrypts the data (AES-GCM) and is *wrapped* with each recipient's RSA public key. Sharing = wrap for one more key; the file is untouched.

## Key lifecycle
1. **Register:** generate RSA + DSA key pairs; encrypt private keys with KEK = PBKDF2(password, kek_salt); store public keys.
2. **Login:** verify password (separate salt), derive KEK, unwrap private keys into server RAM for the session; discard on logout/expiry/restart.
3. **Upload:** new random DEK; encrypt; wrap DEK for owner; sign ciphertext hash.
4. **Share / revoke:** wrap/delete; on revoke the DEK is **rotated** and the file re-encrypted.
5. **Password change:** private keys re-wrapped under the new KEK; other sessions killed.
6. **Delete:** blob and all wrapped keys removed (crypto-erase).

## Integrity: three independent layers
(1) SHA-256 of ciphertext (also lets an admin scan without any key), (2) DSA signature over id|version|hash - stops an attacker who rewrites hash + blob, and gives non-repudiation of *who* wrote the version, (3) GCM tag with AAD binding id and version - stops blob swaps and version rollback. We sign the **ciphertext** hash, not the plaintext hash, so a signature cannot be used to confirm guessed plaintexts.

## Client vs server
All crypto runs **server-side** (decision DDR-2). Reason: usable in a browser-less prototype and supports sharing/revocation without a JS crypto stack. Cost: the server briefly sees plaintext (L1). The design is "client-ready": the server stores only wrapped keys, so moving key generation/wrapping to the client is a mechanical change.

## Lost or compromised credentials
* **Forgotten password:** private key is unrecoverable (zero-knowledge to admins). Owners re-share documents; the user's own documents are lost unless shared.
* **Password compromised:** attacker can decrypt what the user could. Response: admin disables the account (sessions die), owners revoke with rotation, user re-registers. Rotating the user's RSA key pair is future work.
* **Token stolen:** short idle timeout; logout/password change invalidates.

## Trust assumptions
OpenSSL primitives are sound; the server host is not rooted while users are logged in; TLS protects tokens in transit; passwords have reasonable entropy.
