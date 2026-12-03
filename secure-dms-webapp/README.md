# Secure Document Management System (CS3002 - Information Security)

FastAPI + SQLite + the `cryptography` library. Documents are encrypted **before** storage (AES-256-GCM), keys are shared per user with RSA-OAEP, integrity is protected by SHA-256 + DSA signatures + GCM, and every security-relevant action goes into a tamper-evident, signed audit chain.

| Requirement (Part 2) | Where |
|---|---|
| Identity management & authentication | `/auth/*`, `app/services.py` (PBKDF2, lock-out, hashed session tokens) |
| Upload, storage, retrieval, deletion | `/documents` |
| Protecting contents | AES-256-GCM + per-document key, RSA-OAEP wrapped |
| Document-level access control | `services._authorize` (owner / editor / viewer) |
| Controlled sharing | `/documents/{id}/share`, `/revoke`, `/grants` |
| Modification detection | `/documents/{id}/verify`, `/admin/integrity-scan` |
| Audit trail | `/me/audit`, `/admin/audit`, `/admin/audit/verify` |

## Setup (Python 3.10+)
```bash
python -m venv .venv
source .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python scripts/create_admin.py --username admin     # prompts for a password (min 10 chars)
uvicorn app.main:app --host 127.0.0.1 --port 8000   # keep ONE worker (keys live in process memory)
```
Open **http://127.0.0.1:8000/** for the full Web Application UI (or **http://127.0.0.1:8000/docs** for the interactive Swagger API).
Optional: `DMS_DATA_DIR=...`, `DMS_SERVER_KEY_PASSPHRASE=...` (encrypts the audit signing key), `DMS_MAX_UPLOAD_MB`.

## Demo script (curl)
```bash
B=http://127.0.0.1:8000
curl -X POST $B/auth/register -H 'Content-Type: application/json' -d '{"username":"alice","password":"Correct-Horse-9!"}'
curl -X POST $B/auth/register -H 'Content-Type: application/json' -d '{"username":"bobby","password":"Correct-Horse-9!"}'
TA=$(curl -s -X POST $B/auth/login -H 'Content-Type: application/json' -d '{"username":"alice","password":"Correct-Horse-9!"}' | python -c 'import sys,json;print(json.load(sys.stdin)["access_token"])')
echo "secret" > note.txt
curl -X POST $B/documents -H "Authorization: Bearer $TA" -F file=@note.txt          # -> id
curl -X POST $B/documents/<id>/share -H "Authorization: Bearer $TA" -H 'Content-Type: application/json' -d '{"username":"bobby","role":"viewer"}'
curl -X POST $B/documents/<id>/revoke -H "Authorization: Bearer $TA" -H 'Content-Type: application/json' -d '{"username":"bobby"}'
```

## Security tests (Part 3)
```bash
python scripts/run_scenarios.py                 # runs all 7 scenarios + appendix, writes evidence/SECURITY_TEST_REPORT.md
python -m unittest discover -s tests -v         # same scenarios as unit tests (stdlib only)
python -m unittest tests.test_api -v            # HTTP-level smoke test (needs fastapi + httpx installed)
```
`evidence/SECURITY_TEST_REPORT.md` already contains a recorded run (threat, asset, steps, expected/actual, evidence, limitation for each scenario).

## Documentation (Part 5)
`docs/ARCHITECTURE_AND_THREAT_MODEL.md` - `docs/DATABASE_AND_STORAGE.md` - `docs/CRYPTO_DESIGN.md` - `docs/ACCESS_CONTROL.md` - `docs/DESIGN_DECISIONS.md` (6 DDRs) - `docs/SECURITY_RESEARCH.md` (Part 1) - `evidence/SECURITY_TEST_REPORT.md`.

## Project layout
```
app/        crypto.py db.py audit.py services.py main.py config.py errors.py
scripts/    create_admin.py run_scenarios.py
tests/      security_scenarios.py test_security.py test_api.py
docs/ evidence/
```

## Honest limitations
Server-side crypto (server sees plaintext in RAM); no HTTPS in the demo (use a TLS reverse proxy); DSA is legacy; metadata is not encrypted; downloaded copies cannot be recalled. See `docs/ARCHITECTURE_AND_THREAT_MODEL.md` section 5.

## References / acknowledgements
* `cryptography` library documentation (AESGCM, RSA-OAEP, DSA, PBKDF2HMAC) - https://cryptography.io
* NIST SP 800-38D (GCM), NIST FIPS 186-5 (digital signatures), RFC 8017 (RSA-OAEP)
* OWASP Password Storage Cheat Sheet (PBKDF2 iteration guidance), OWASP API Security Top 10 (BOLA/IDOR)
* FastAPI documentation - https://fastapi.tiangolo.com
All application code, design and tests were written for this assignment; add your team's names/roll numbers and any further sources you consulted.
