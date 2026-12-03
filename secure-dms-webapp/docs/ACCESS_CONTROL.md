# Access-Control Design

**Model:** RBAC for the system (admin / user) + per-document DAC (owner grants roles) + least privilege. Every document call goes through `services._authorize()`.

| Operation | Viewer | Editor | Owner | Admin (no grant) |
|---|---|---|---|---|
| read / download / verify | yes | yes | yes | **no (404)** |
| update (new version) | - | yes | yes | no |
| share / revoke / list grants | - | - | yes | no |
| delete document | - | - | yes | metadata-level takedown only |
| list users, disable user, read audit, verify audit, integrity scan | - | - | - | yes |

## Per-request algorithm
1. Authenticate token -> session (idle/absolute expiry, user active).
2. Validate id is a UUID (else audited 404).
3. Load document + *caller's* grant. Missing doc, missing grant, expired grant -> **same 404** (no existence oracle), audited with the real reason.
4. Check role contains permission, else 403 + audit.
5. Cryptographic enforcement: even a bug in steps 1-4 cannot decrypt without the caller's wrapped DEK **and** private key.

Hiding a UI button is never relied upon: the UI does not exist; the API is the only interface.

## Authentication
Username + password; PBKDF2-SHA256 (600k) with unique salts; constant-time compare; dummy hashing for unknown users; 5 failures -> 5-minute lock; opaque random bearer tokens, stored hashed; idle timeout 30 min, absolute 8 h.

## Revocation
Owner deletes the grant (immediate), then DEK rotation by default; optional grant expiry (`expires_in_hours`).

## Audit
Recorded: registration, login success/failure/lock, logout, password change, upload, download, update, delete, share, revoke, every authz denial (with reason), integrity violations/verifications, all admin actions, audit views/verification. Never recorded: passwords, tokens, keys, content. Admins investigate via `/admin/audit` (filter by actor/action/outcome) and can distinguish legitimate vs suspicious by `authz.denied` bursts, `no_such_document`/`malformed_id` probing, repeated `bad_password`, `doc.integrity_violation`.
