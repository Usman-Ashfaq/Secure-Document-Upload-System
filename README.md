# 🔐 AegisVault – Secure Document Management System

**A Secure, Cryptography-Based Document Management System**

AegisVault is a web-based Secure Document Management System developed as an Information Security project. It provides a secure environment for uploading, storing, downloading, updating, sharing, and managing confidential documents.

The system uses modern cryptographic techniques to protect documents against unauthorized access, modification, and tampering. Documents are encrypted before being stored, and only authorized users can access them.

---

## 📌 1. Project Overview

The main objective of AegisVault is to ensure:

- **Confidentiality:** Documents remain unreadable to unauthorized users.
- **Integrity:** Unauthorized modifications can be detected.
- **Authentication:** Only authenticated users can access the system.
- **Authorization:** Users can perform operations according to their permissions.
- **Accountability:** Security-related activities are recorded in a tamper-evident audit log.

The system follows a hybrid encryption approach using AES and RSA, supported by digital signatures, hashing, and secure key management.

---

## 🛠️ 2. Technology Stack

| Component | Technology | Purpose |
|---|---|---|
| Frontend | HTML5 | Website structure |
| Styling | Tailwind CSS | Responsive UI and styling |
| Frontend scripting | JavaScript | User interactions and API communication |
| Backend | Python | Application logic |
| Backend framework | FastAPI | REST API development |
| Web server | Uvicorn | Runs the application |
| Database | SQLite | Stores users, documents metadata, permissions, and logs |
| Cryptography | Python Cryptography Library | Encryption, hashing, signatures, and key management |
| API documentation | Swagger UI | API testing and documentation |
| Testing | Python unittest | Security and functional testing |
| HTTP testing | HTTPX | API-level testing |

---

## 🔐 3. Cryptographic Algorithms Used

AegisVault uses the following cryptographic algorithms:

### 1. AES-256-GCM (Encryption)
- Encrypts uploaded documents.
- Encrypts filenames and users' private keys.
- Uses a randomly generated 256-bit encryption key.
- Provides confidentiality and authentication of encrypted data.

### 2. RSA-OAEP (Secure Key Sharing)
- Uses RSA with 3072-bit keys.
- Protects the AES document encryption key.
- Each authorized user receives their own RSA-wrapped copy of the document key.
- Uses OAEP padding with SHA-256.

### 3. SHA-256 (Hashing)
- Generates document integrity hashes.
- Detects unauthorized document modifications.
- Hashes session tokens before storage.
- Supports the audit log hash chain.

### 4. DSA (Digital Signature Algorithm)
- Uses 2048-bit keys.
- Signs document versions and their hashes.
- Verifies document authenticity.
- Signs audit log entries and audit anchors.

### 5. PBKDF2-HMAC-SHA256 (Password Protection)
- Protects user passwords.
- Derives encryption keys for protecting private keys.
- Uses 600,000 iterations with random salts.

**Additional security techniques:**
- Role-Based Access Control (RBAC)
- Discretionary Access Control (DAC)
- Secure random token generation
- Constant-time comparison
- UUIDv4 document identifiers
- Cryptographic key rotation
- Hash-chain-based audit logging

---

## 🚀 4. Main Features and Modules

### A. User Authentication
- User registration and login.
- Secure password verification using PBKDF2.
- Automatic RSA and DSA key-pair generation during registration.
- Secure session management.
- Logout functionality.
- Password change with private-key re-encryption.
- Account lockout after five consecutive failed login attempts.

### B. Secure Document Management
- Upload documents securely.
- Encrypt documents before storage.
- View available documents.
- Download and decrypt documents.
- Update existing documents with a new version.
- Delete owned documents.
- Verify document integrity.
- Support for files up to 25 MB.

### C. Document Sharing
- Share documents with other registered users.
- Assign Viewer or Editor permissions.
- Set optional sharing expiration times.
- Revoke document access.
- Rotate encryption keys after revocation.
- Maintain separate encryption-key access for each authorized user.

### D. Access Control
The system uses two levels of access control:

**System-Level Roles (RBAC)**
- Admin
- Normal User

**Document-Level Roles (DAC)**
- Owner
- Editor
- Viewer

| Permission | Owner | Editor | Viewer |
|---|:---:|:---:|:---:|
| View document | ✅ | ✅ | ✅ |
| Download document | ✅ | ✅ | ✅ |
| Verify integrity | ✅ | ✅ | ✅ |
| Update document | ✅ | ✅ | ❌ |
| Share document | ✅ | ❌ | ❌ |
| Revoke access | ✅ | ❌ | ❌ |
| Delete document | ✅ | ❌ | ❌ |

Administrators can manage users, inspect document metadata, review audit logs, and perform integrity scans. Administrators do not automatically receive document decryption keys.

### E. Security and Audit Management
- Record important security-related activities.
- Maintain a tamper-evident audit log.
- Verify audit log integrity.
- Detect unauthorized document modifications.
- Perform system-wide document integrity scans.
- Allow administrators to inspect security events.

### F. Admin Dashboard
- View registered users.
- Activate or deactivate user accounts.
- View document metadata.
- Inspect system audit records.
- Filter audit records by user, action, and outcome.
- Verify the audit hash chain.
- Run document integrity scans.

---

## 🔄 5. Document Upload Workflow

When a user uploads a document, the following operations take place:

1. The user selects a document from their computer.
2. FastAPI receives the uploaded file.
3. The system validates the uploaded file and its size.
4. A random AES-256 key (DEK) is generated.
5. AES-256-GCM encrypts the document.
6. SHA-256 generates a hash of the encrypted document.
7. DSA creates a digital signature for the document version and hash.
8. RSA-OAEP wraps the AES encryption key using the owner's public key.
9. The encrypted document is saved in the blob storage directory.
10. Document metadata, wrapped key, hash, and signature are stored in SQLite.
11. An audit log entry records the upload activity.

**Upload Flow:**

User → File Validation → AES Encryption → SHA-256 Hashing → DSA Signature → RSA Key Wrapping → Secure Storage → Audit Logging

---

## 📥 6. Document Download Workflow

When an authorized user downloads a document:

1. The user requests the document.
2. The system authenticates the user's session.
3. The system checks document access permissions.
4. The user's RSA private key unwraps the AES encryption key.
5. SHA-256 verifies the encrypted document hash.
6. DSA verifies the document's digital signature.
7. AES-256-GCM verifies the authentication tag and decrypts the document.
8. The original document is returned to the user.
9. The download activity is recorded in the audit log.

**Download Flow:**

User Request → Authentication → Authorization → RSA Key Unwrapping → Integrity Verification → AES Decryption → Original Document → Audit Logging

---

## 🗄️ 7. Database and Storage Design

AegisVault uses SQLite for structured application data and a separate file storage directory for encrypted documents.

### Database Tables

| Table | Purpose |
|---|---|
| users | Stores user accounts, password verifiers, and public/encrypted private keys |
| documents | Stores document metadata, versions, hashes, and signatures |
| document_keys | Stores RSA-wrapped document keys and access permissions |
| sessions | Stores hashed session tokens and expiry information |
| audit_log | Stores security activities and hash-chain information |

### File Storage

Encrypted documents are stored separately:

`data/blobs/`

The database stores metadata and wrapped encryption keys, while the blob directory stores encrypted document contents.

This separation improves security because accessing the database alone does not provide direct access to document contents.

---

## 🔑 8. Key Management and Document Sharing

The system uses a hybrid encryption approach.

- AES encrypts the actual document.
- RSA protects the AES encryption key.
- Each document has its own randomly generated AES key.
- Each authorized user receives a separately RSA-wrapped copy of that key.
- Private keys are encrypted using password-derived keys.

### Sharing Process

1. The owner selects a registered user.
2. The owner assigns Viewer or Editor permission.
3. The system retrieves the document encryption key.
4. RSA-OAEP wraps the key using the recipient's public key.
5. The wrapped key and permission are saved in the database.

### Revocation Process

1. The owner revokes the recipient's access.
2. The recipient's access grant is deleted.
3. A new AES encryption key is generated.
4. The document is decrypted and encrypted again using the new key.
5. The new key is wrapped for the remaining authorized users.
6. The document is re-signed.
7. The revocation activity is recorded.

This process helps prevent the revoked user from accessing future document content through their old encryption key. Previously downloaded copies cannot be recalled.

---

## 📜 9. Audit Logging and Tamper Detection

AegisVault implements a hash-chain-based audit logging mechanism.

Each audit entry contains:

- Timestamp
- User information
- Action performed
- Operation result
- Previous entry hash
- Current entry hash
- Digital signature

### How the Hash Chain Works

1. The system calculates the hash of the current audit entry together with the previous entry's hash.
2. The new entry receives its own SHA-256 hash.
3. The server signs the entry hash using its DSA private key.
4. A signed anchor containing the latest sequence number and hash is stored separately.
5. During verification, the system checks the hash chain, signatures, and anchor.

This makes unauthorized modification or deletion of audit records detectable.

---

## 🧪 10. Security Testing

The project includes automated security scenarios to test important security requirements.

The seven main security scenarios are:

| Test | Description |
|---|---|
| S1 | Unauthorized document access |
| S2 | Identifier manipulation (IDOR) |
| S3 | Storage exposure |
| S4 | Document modification outside the application |
| S5 | Privilege misuse |
| S6 | Permission revocation |
| S7 | Audit log tampering |

The project also includes functional and authentication checks.

**Run security scenarios:**

```bash
python scripts/run_scenarios.py
```

**Run unit tests:**

```bash
python -m unittest discover -s tests -v
```

**Run HTTP-level API tests:**

```bash
python -m unittest tests.test_api -v
```

The security scenario results are saved in:

`evidence/SECURITY_TEST_REPORT.md`

---

## ⚙️ 11. Installation and Setup

Follow these steps to run the project locally.

### Step 1: Clone the Repository

```bash
git clone <your-github-repository-url>
```

### Step 2: Open the Project Directory

```bash
cd secure-dms-webapp
```

### Step 3: Create a Virtual Environment

```bash
python -m venv .venv
```

### Step 4: Activate the Virtual Environment

**Windows (PowerShell):**

```bash
.venv\Scripts\Activate.ps1
```

**Windows (Command Prompt):**

```bash
.venv\Scripts\activate
```

**Linux / macOS:**

```bash
source .venv/bin/activate
```

### Step 5: Install Dependencies

```bash
pip install -r requirements.txt
```

### Step 6: Create the Admin Account

```bash
python scripts/create_admin.py --username admin
```

The system will ask you to enter an admin password. Use a password with at least 10 characters.

### Step 7: Run the Application

```bash
uvicorn app.main:app --reload --port 8000
```

### Step 8: Open the Application

**Web Application:**

http://127.0.0.1:8000/

**Swagger API Documentation:**

http://127.0.0.1:8000/docs

The application is now running locally.

**Important:** Run the application from the main project directory. Use one Uvicorn worker because the application keeps unwrapped private keys in process memory.

---

## 📂 12. Project Structure

```text
secure-dms-webapp/
│
├── app/
│   ├── __init__.py
│   ├── main.py
│   ├── services.py
│   ├── crypto.py
│   ├── db.py
│   ├── audit.py
│   ├── config.py
│   └── errors.py
│
├── frontend/
│   └── index.html
│
├── scripts/
│   ├── create_admin.py
│   └── run_scenarios.py
│
├── tests/
│   ├── __init__.py
│   ├── security_scenarios.py
│   ├── test_security.py
│   └── test_api.py
│
├── docs/
│   ├── ARCHITECTURE_AND_THREAT_MODEL.md
│   ├── DATABASE_AND_STORAGE.md
│   ├── CRYPTO_DESIGN.md
│   ├── ACCESS_CONTROL.md
│   ├── DESIGN_DECISIONS.md
│   └── SECURITY_RESEARCH.md
│
├── evidence/
│   └── SECURITY_TEST_REPORT.md
│
├── requirements.txt
├── README.md
└── .gitignore
```

### Important Files

| File | Responsibility |
|---|---|
| main.py | FastAPI application and API endpoints |
| services.py | Business logic, authentication, permissions, and document operations |
| crypto.py | Cryptographic algorithms and key management |
| db.py | Database connection, initialization, and tables |
| audit.py | Audit logging, hash chains, and signatures |
| config.py | Application configuration and security parameters |
| index.html | Frontend user interface |

---


## ⚠️ 13. Security Considerations and Limitations

Although AegisVault implements several security mechanisms, the following limitations should be considered:

- Cryptographic operations are performed on the server, so plaintext and unwrapped keys temporarily exist in server memory.
- HTTPS is not configured in the local development setup. Production deployment requires HTTPS.
- Document metadata such as ownership, size, and timestamps is not encrypted.
- DSA is retained for the project requirements but is considered a legacy choice for new signature systems.
- Forgotten passwords cannot be recovered because private keys are protected using password-derived encryption keys.
- Previously downloaded documents cannot be remotely recalled after access revocation.
- The current application uses a single-process session cache and should run with one worker.

---

## 📚 14. References and Documentation

- [FastAPI Documentation](https://fastapi.tiangolo.com/)
- [Python Documentation](https://docs.python.org/3/)
- [Python Cryptography Documentation](https://cryptography.io/en/latest/)
- [SQLite Documentation](https://www.sqlite.org/docs.html)
- [Tailwind CSS Documentation](https://tailwindcss.com/docs)
- [NIST SP 800-38D – AES-GCM](https://csrc.nist.gov/pubs/sp/800/38/d/final)
- [RFC 8017 – RSA Cryptography Specifications](https://datatracker.ietf.org/doc/html/rfc8017)
- [NIST FIPS 186-5 – Digital Signatures](https://csrc.nist.gov/pubs/fips/186-5/final)
- [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)

---

## 👨‍💻 16. Project Information

**Project Name:** AegisVault – Secure Document Management System

**Project Type:** Web-Based Information Security Application

**Core Technologies:** Python, FastAPI, SQLite, HTML, CSS, JavaScript

**Core Security Algorithms:** AES-256-GCM, RSA-OAEP, SHA-256, DSA

**Main Objective:** To provide secure document storage, encryption, controlled sharing, integrity verification, and tamper-evident activity tracking.

---

**AegisVault – Protecting Documents Through Cryptography and Secure Access Control.**
