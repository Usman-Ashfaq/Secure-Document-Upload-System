# Architecture & Threat Model

## 1. Architecture diagram (Mermaid - renders on GitHub)

```mermaid
flowchart LR
    U[User / Admin<br/>browser, curl, Swagger UI] -- "HTTPS + Bearer token (TLS terminated by reverse proxy)" --> API
    subgraph TB1["Trust boundary: application server (one process)"]
        API[FastAPI routes<br/>app/main.py] --> SVC[Services + central authorize()<br/>app/services.py]
        SVC --> CR[Crypto module<br/>AES-GCM / RSA-OAEP / DSA / SHA-256 / PBKDF2<br/>app/crypto.py]
        SVC --> AU[Audit module<br/>hash chain + DSA signature<br/>app/audit.py]
        SVC --- MEM[(Session cache<br/>unwrapped private keys<br/>RAM only)]
    end
    subgraph TB2["Trust boundary: storage (assumed attackable)"]
        DB[(SQLite: users, wrapped keys,<br/>doc metadata, audit_log)]
        BL[(Blob directory:<br/>ciphertext only, UUID names)]
        KF[(keys/: audit signing key + signed anchor)]
    end
    SVC --> DB
    SVC --> BL
    AU --> DB
    AU --> KF
```

### Data flows
| Flow | Path |
|---|---|
| Upload | client -> API -> authenticate -> random DEK -> AES-256-GCM encrypt -> blob to disk; metadata + RSA-wrapped DEK + DSA signature to DB; audit entry |
| Download | client -> API -> authorize(read) -> unwrap DEK with caller's RSA key (from session RAM) -> verify SHA-256 + DSA + GCM tag -> plaintext to caller; audit entry |
| Share | owner's session unwraps DEK -> wraps with grantee's RSA public key -> new `document_keys` row; audit entry |
| Revoke | delete grant -> generate new DEK -> re-encrypt file + filename -> re-wrap for remaining users -> re-sign; audit entry |

## 2. Assets
A1 document contents - A2 filenames/metadata - A3 users' private keys - A4 passwords - A5 session tokens - A6 audit trail - A7 audit signing key - A8 availability of the service.

## 3. Trust boundaries & assumptions
* **Browser/network <-> server**: untrusted. TLS is required in deployment (reverse proxy); the demo runs on localhost.
* **Server process**: trusted while running (it momentarily holds plaintext and unwrapped private keys of *logged-in* users - see limitation L1).
* **Storage (DB file, blobs, backups)**: *untrusted for confidentiality and integrity* - this is the main design driver.
* **Administrators**: trusted to operate the system, **not** trusted with document contents (no document keys).

## 4. Threats (STRIDE) and mitigations
| ID | Threat | Asset | Mitigation | Test |
|---|---|---|---|---|
| T1 | Spoofing: credential guessing / stuffing | A4 | PBKDF2-SHA256 600k, lock-out after 5 failures, uniform error + dummy hash for unknown users | Appendix |
| T2 | Stolen/replayed session token | A5 | 256-bit random tokens, only SHA-256 stored, idle + absolute expiry, logout, killed on password change/disable | Appendix |
| T3 | Unauthorised read/write (BOLA/IDOR) | A1 | UUIDv4 ids + server-side grant lookup on every call, uniform 404 | S1, S2 |
| T4 | Privilege escalation | A1,A6 | Roles checked in services; owner cannot be granted; admin has no keys | S5 |
| T5 | Storage / backup theft | A1,A2 | Encrypt-before-store, filenames encrypted, keys wrapped, blobs separated from DB | S3 |
| T6 | Tampering with stored data / rollback / blob swap | A1 | SHA-256 + DSA signature + AES-GCM (AAD binds id+version) | S4 |
| T7 | Access after revocation | A1 | Grant deletion + key rotation + expiry | S6 |
| T8 | Repudiation: hiding actions | A6 | Append-only triggers, hash chain, DSA-signed entries, signed anchor | S7 |
| T9 | Information disclosure via logs/errors | A4,A3 | Audit scrubber drops secret-like fields; generic error bodies | review |
| T10 | DoS via huge uploads | A8 | 25 MB bounded read, login lock-out | review |
| T11 | Path traversal via filenames | A1 | Blob names are server UUIDs; display names sanitised | S2 |

## 5. Known limitations (honest list)
* **L1** Server-side crypto: a compromised *running* server (memory dump) exposes plaintext/keys of logged-in users. Client-side (end-to-end) crypto would remove this at the cost of usability/recovery.
* **L2** No password recovery by design: forgotten password = lost private key. Owners can re-share to restore access.
* **L3** Metadata (owner, size, time, sharing graph) is visible to storage attackers.
* **L4** DSA is deprecated for new signatures in FIPS 186-5; kept because of the assignment's algorithm list. Production: Ed25519 / RSA-PSS.
* **L5** Single-process session cache (run one worker); no HTTPS in the demo; no per-IP rate limiting.
* **L6** Full consistent rollback to an older validly-signed state is not detectable from the document alone (see S4(e)).
