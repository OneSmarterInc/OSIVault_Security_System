# OSIVault: Enterprise Security Architecture & Cryptographic Core Suite

[![Python Version](https://img.shields.io/badge/python-3.12%20%7C%203.13-blue.svg)](https://python.org)
[![Django Framework](https://img.shields.io/badge/django-4.2%20LTS%20%7C%205.0%20%7C%206.0-green.svg)](https://djangoproject.com)
[![Test Suite Status](https://img.shields.io/badge/test%20suite-472%20passed%20%7C%20100%25-brightgreen.svg)]()
[![Compliance Standards](https://img.shields.io/badge/compliance-HIPAA%20%7C%20NIST%20SP%20800--63B%20%7C%20SOC2-informational.svg)]()
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

---

## Table of Contents

1. [Executive Overview](#1-executive-overview)
2. [Architectural Principles & Compliance Mapping](#2-architectural-principles--compliance-mapping)
3. [Core Module Directory](#3-core-module-directory)
4. [Universal Prerequisites & Installation](#4-universal-prerequisites--installation)
5. [Complete Module-by-Module Integration Guides (`OSIVault_Complete_Integration_Guide.docx`)](#5-complete-module-by-module-integration-guides-osivault_complete_integration_guidedocx)
   - [Module 1: osivault.fields](#osivault-integration-guide--module-1-osivaultfields)
   - [Module 2: osivault.audit](#osivault-integration-guide--module-2-osivaultaudit)
   - [Module 3: osivault.auth](#osivault-integration-guide--module-3-osivaultauth)
   - [Module 4: osivault.sftp](#osivault-integration-guide--module-4-osivaultsftp)
   - [Module 5: osivault.tokens](#osivault-integration-guide--module-5-osivaulttokens)
   - [Module 6: osivault.sign](#osivault-integration-guide--module-6-osivaultsign)
   - [Module 7: osivault.watch](#osivault-integration-guide--module-7-osivaultwatch)
   - [Module 8: osivault.pqc](#osivault-integration-guide--module-8-osivaultpqc)
6. [Complete Project Integration Checklist](#6-complete-project-integration-checklist)
7. [Automated Test Suite & Verification](#7-automated-test-suite--verification)
8. [License & Engineering Governance](#8-license--engineering-governance)

---

## 1. Executive Overview

**OSIVault** is an enterprise-grade, zero-trust security core framework designed for Python and Django applications operating in regulated environments (Healthcare/HIPAA, Banking/PCI-DSS, Defense/FedRAMP, and B2B SaaS).

Modern cloud web applications frequently suffer from structural architectural vulnerabilities:
- **Database Leaks**: Sensitive identifiers (Social Security Numbers, Credit Cards, Medical Diagnoses) are stored as plaintext or weakly encrypted without indexing capabilities.
- **Audit Tampering**: Traditional database logs stored in standard rows or flat text files can be modified or purged by database administrators or SQL injection exploits without detection.
- **Phishing Vulnerabilities**: Traditional Multi-Factor Authentication (SMS OTP and software TOTP) remains susceptible to reverse-proxy phishing (Evilginx) and session hijacking.
- **Unencrypted File Pipelines**: Automated SFTP pipelines commonly decrypt incoming files onto application disks in cleartext, exposing Electronic Protected Health Information (ePHI) to server administrators and forensic recovery.
- **Symmetric Key Exposure**: Microservices sharing single symmetric JWT secrets enable any compromised service to forge administrator tokens across the entire enterprise topology.

OSIVault resolves these systematic vulnerabilities by providing a unified, decoupled suite of seven standalone cryptographic modules. Each module functions autonomously or harmoniously within existing application pipelines without forcing architectural refactoring.

---

## 2. Architectural Principles & Compliance Mapping

OSIVault enforces strict security constraints derived from federal and international standards:

| Compliance Mandate | Regulatory Standard | OSIVault Defensive Control | Implemented In |
| :--- | :--- | :--- | :--- |
| **ePHI Encryption at Rest** | HIPAA 45 CFR § 164.312(a)(2)(iv) | AES-256-GCM envelope encryption with blind HMAC indexing | `osivault.fields` |
| **Tamper-Evident Audit Controls** | HIPAA 45 CFR § 164.312(b) | HMAC-SHA-256 Merkle hash-linked immutable ledger with database-level trigger locks | `osivault.audit` |
| **Phishing-Resistant Authentication** | NIST SP 800-63B AAL3 | FIDO2 / WebAuthn Level 3 hardware security key authentication (YubiKey) | `osivault.auth` |
| **Transmission & Storage Security** | HIPAA § 164.312(e)(1) | Strict SSH host-key pinning + AES-256-GCM at-rest file storage | `osivault.sftp` |
| **Cryptographic Agility & Delegation** | SOC2 Type II Trust Services | Asymmetric RS256/Ed25519 token issuance with RFC 7517/8037 JWKS distribution | `osivault.tokens` |
| **Non-Repudiation Document Signing** | ESIGN Act / eIDAS Standards | Self-describing `OSV1-SIG` signature envelopes with allowlist-first enforcement | `osivault.sign` |
| **Continuous Compliance Assessment** | NIST CSF / ISO 27001 | Machine-readable cryptographic inventory and baseline drift detection | `osivault.watch` |
| **Post-Quantum & Hybrid Readiness** | NIST FIPS 205 / Mosca's Rule | Stateless SLH-DSA, Hybrid Ed25519+SLH-DSA (`OSV2-PQC$`), `OSV2-KEM$` & lattice-free policies | `osivault.pqc` |

### Core Design Rules
1. **Decoupled Architecture**: Modules are strictly decoupled. Applications requiring only field encryption or JWT verification can consume individual modules without loading database models or foreign dependencies.
2. **Fail-Closed Security**: Cryptographic mismatches, algorithm deviations, or corrupt data blocks always raise explicit exceptions and refuse execution rather than falling back to unencrypted or default states.
3. **Zero Forensic Retention**: Temporary decrypted plaintext streams are loaded in volatile memory and overwritten with null bytes (`\x00`) prior to process release.

---

## 3. Core Module Directory

OSIVault consists of seven specialized modules:

```text
osivault/
├── fields/     # Field-level database encryption at rest & blind index search
├── audit/      # Immutable cryptographic Merkle hash-chain audit trail
├── auth/       # Hardware WebAuthn/FIDO2 MFA, monotonic TOTP & email proofing
├── sftp/       # At-rest encrypted SFTP client & hardware-gated terminal viewer
├── tokens/     # Asymmetric JWT engine & RFC 7517 / RFC 8037 JWKS endpoints
├── sign/       # Self-describing digital signature envelopes & allowlist engine
├── watch/      # Automated security baseline & compliance inventory reporter
└── pqc/        # Post-quantum SLH-DSA, Hybrid Ed25519+SLH-DSA, KEM & policy gates
```

---

## 4. Universal Prerequisites & Installation

### System Requirements
- **Python**: Version `3.12` or `3.13` (Required for modern OpenSSL 3.x bindings and cryptographic agility).
- **Framework**: Django `4.2 LTS`, `5.0`, `5.1`, `5.2`, or `6.0+` (plus Django REST Framework compatible fields).
- **Database**: PostgreSQL (recommended for hardware triggers), MySQL, MariaDB, or SQLite.
- **Operating System**: OS-independent (Linux, macOS, Windows Server/Desktop, Docker).

### Universal Installation Command
```bash
pip install "git+https://github.com/OneSmarterInc/OSIVault_Security_System.git"
# Or with PostgreSQL driver included:
pip install "osivault[postgres] @ git+https://github.com/OneSmarterInc/OSIVault_Security_System.git"
```

*Runtime Dependencies:* `django>=4.2`, `cryptography>=42.0.0`, `webauthn>=2.1.0`, `paramiko>=3.4.0`, `pyotp>=2.9.0`, `qrcode>=7.4.2`, `pillow>=10.0.0`.

---

## 5. Complete Module-by-Module Integration Guides (`OSIVault_Complete_Integration_Guide.docx`)

> Enterprise Security Architecture & Cryptographic Core Suite (All 8 Modules)
Verified End-to-End Integration Reference | Python >= 3.12 | Django >= 4.2
> This master handbook consolidates the complete step-by-step integration guides for all eight OSIVault modules. Click any module entry in the Table of Contents below to jump directly to its section. Each module begins on a new page.
> 1.  Module 1: osivault.fields — Field-Level Encryption & Blind-Index Search
> 2.  Module 2: osivault.audit — Tamper-Evident Merkle Hash-Chain Audit Ledger
> 3.  Module 3: osivault.auth — FIDO2/WebAuthn, TOTP, Email OTP & Recovery Codes
> 4.  Module 4: osivault.sftp — Encrypted SFTP Vault, Watcher, EDI Search & CLI
> 5.  Module 5: osivault.tokens — Asymmetric RS256/Ed25519 JWT & JWKS
> 6.  Module 6: osivault.sign — Self-Describing Signature Envelopes
> 7.  Module 7: osivault.watch — Runtime Crypto Inventory & Compliance Report
> 8.  Module 8: osivault.pqc — Post-Quantum & Hybrid Cryptography (SLH-DSA, Hybrid, KEM)

> Full printable Word document: [`Integration_Guides/OSIVault_Complete_Integration_Guide.docx`](Integration_Guides/OSIVault_Complete_Integration_Guide.docx)

### OSIVault Integration Guide — Module 1: osivault.fields

Database Field-Level AES-256-GCM Envelope Encryption, Blind-Index Search & KMS Integration
Package Version: osivault v0.1.0 | Python >= 3.12 | Django >= 4.2

#### 1. Module Overview & Cryptographic Architecture

osivault.fields provides transparent, database-agnostic field-level encryption at rest for Django applications, along with constant-time blind-index searching and zero-downtime DEK rotation:

- Cipher Suite: AES-256-GCM (AEAD) with a fresh 256-bit random Data Encryption Key (DEK) and 12-byte IV per encryption.
- Self-Describing Envelope: Stored as OSV1$AES-256-GCM$<kid>$<base64url_payload> with allowlist-first algorithm enforcement.
- Context AAD Binding: Optional context= string prevents ciphertext copy-paste attacks across columns, rows, or tenants.
- Blind-Index Search: SearchHash(value) uses deterministic HMAC-SHA-256 so models can query encrypted fields via standard Django ORM filters.
- Production Fail-Closed: When ENVIRONMENT=production (or prod), missing OSIVAULT_FIELD_KEY or OSIVAULT_SEARCH_SALT raises an error immediately.
#### 2. Step 1 — Installation

Install OSIVault directly from GitHub into your project virtual environment:

```bash
pip install "git+https://github.com/yashtayade3105/OSIVault_Company_Security_System.git"
```

Optional: If you use AWS KMS via AWSKMSProvider, install boto3 as well:

```bash
pip install boto3
```

#### 3. Step 2 — Configure Keys & Django Settings

Generate a strong 256-bit (32-byte) master field key and a blind-index HMAC salt:

```bash
python -c "import os; print('OSIVAULT_FIELD_KEY=hex:' + os.urandom(32).hex()); print('OSIVAULT_SEARCH_SALT=' + os.urandom(32).hex())"
```

Add these secrets to your .env or environment variables (recommended for production):

```env
ENVIRONMENT=production
OSIVAULT_FIELD_KEY=hex:<64_hex_characters>
OSIVAULT_SEARCH_SALT=<your_64_char_random_salt>
```

Load them in your Django settings.py (osivault.fields does NOT require adding anything to INSTALLED_APPS, though you may configure settings attributes as fallback):

```python
import os

OSIVAULT_FIELD_KEY = os.environ.get("OSIVAULT_FIELD_KEY")
OSIVAULT_SEARCH_SALT = os.environ.get("OSIVAULT_SEARCH_SALT")
```

Accepted Key Formats for OSIVAULT_FIELD_KEY: (1) 'hex:<64_hex_chars>' (recommended, exact 256-bit key; malformed hex: raises ValueError), (2) strict Base64 encoding of 32 bytes, or (3) 32-byte raw bytes / UTF-8 string.

#### 4. Step 3 — Add Encrypted Fields to Django Models

Use EncryptedCharField, EncryptedTextField, and EncryptedJSONField in your app's models.py. Always pair searchable encrypted fields with a separate CharField(max_length=64, db_index=True) populated via SearchHash():

```python
from django.db import models
from osivault.fields import EncryptedCharField, EncryptedTextField, EncryptedJSONField, SearchHash

class PatientRecord(models.Model):
    patient_id = models.CharField(max_length=32, unique=True)
    ssn = EncryptedCharField(
        max_length=255,
        context="patient:ssn",
        search_hash=True,
        null=True,
        blank=True,
    )
    ssn_hash = models.CharField(max_length=64, db_index=True, blank=True, default="")
    clinical_notes = EncryptedTextField(context="patient:notes", blank=True, default="")
    metadata = EncryptedJSONField(context="patient:meta", null=True, blank=True)

    def save(self, *args, **kwargs):
        if self.ssn:
            self.ssn_hash = SearchHash(self.ssn)
        else:
            self.ssn_hash = ""
        super().save(*args, **kwargs)
```

#### 5. Step 4 — Generate & Apply Migrations

All osivault.fields model classes implement Django deconstruct() cleanly: context and search_hash are preserved in migration files while secret keys are never serialized into migrations.

```bash
python manage.py makemigrations
python manage.py migrate
```

#### 6. Step 5 — Usage, Blind-Index Querying & Key Rotation

#### 6.1 Creating, Reading & Querying Encrypted Records

```python
from yourapp.models import PatientRecord
from osivault.fields import SearchHash

# Create (automatically encrypted before hitting database)
patient = PatientRecord.objects.create(
    patient_id="PAT-1001",
    ssn="123-45-6789",
    clinical_notes="Patient stable.",
    metadata={"allergies": ["Penicillin"], "active": True},
)

# Read (automatically decrypted on model retrieval)
fetched = PatientRecord.objects.get(patient_id="PAT-1001")
print(fetched.ssn)       # "123-45-6789"
print(fetched.metadata)  # {"allergies": ["Penicillin"], "active": True}

# Blind-index O(1) query without decrypting the database
match = PatientRecord.objects.filter(ssn_hash=SearchHash("123-45-6789")).first()
```

#### 6.2 Standalone Encrypt / Decrypt & Key Rotation

```python
from osivault.fields import encrypt, decrypt, rotate_dek, FieldEncryptionError

ct = encrypt("Confidential Payload", context="tenant:alpha")
plaintext = decrypt(ct, context="tenant:alpha")

# Rotate to a new 256-bit master key
new_key = "hex:" + ("2b" * 32)
ct_rotated = rotate_dek(ct, new_key=new_key, context="tenant:alpha")
```

#### 7. Production Readiness & Troubleshooting Checklist


| Symptom / Error | Root Cause | Resolution |
| :--- | :--- | :--- |
| ValueError: OSIVAULT_FIELD_KEY environment variable is missing | ENVIRONMENT=production without OSIVAULT_FIELD_KEY. | Set OSIVAULT_FIELD_KEY=hex:<64_hex> in env or settings.py. |
| ValueError: OSIVAULT_SEARCH_SALT environment variable is missing | Calling SearchHash() in production without OSIVAULT_SEARCH_SALT. | Set OSIVAULT_SEARCH_SALT in env or settings.py. |
| ValueError: Invalid 'hex:' master key length | Key starts with 'hex:' but is not 68 chars total (hex: + 64 hex chars). | Provide an exact 32-byte hex key (64 hex chars after 'hex:'). |
| FieldEncryptionError: Decryption or MAC tag authentication failure | Wrong key, wrong context= AAD, or tampered database ciphertext. | Verify OSIVAULT_FIELD_KEY and matching context= value. |
| ValueError: Out of range float values are not JSON compliant | Passing float('nan') or Infinity into EncryptedJSONField. | Sanitize NaN/Infinity values before saving. |

---

### OSIVault Integration Guide — Module 2: osivault.audit

Tamper-Evident HMAC-SHA-256 Merkle Hash-Chain Audit Ledger, Checkpoints, Signals & PostgreSQL Immutability
Package Version: osivault v0.1.0 | Python >= 3.12 | Django >= 4.2

#### 1. Module Overview & Security Architecture

osivault.audit creates an append-only, cryptographically chained audit ledger backed by HMAC-SHA-256:

- Merkle Hash-Chaining: Every audit row links to the previous entry_hash using HMAC-SHA-256 over canonical JSON.
- Auto-PK & UUID-PK Support: Supports standard BigAutoField and custom UUIDField primary keys cleanly.
- ORM Immutability Guards: Blocks .update(), .delete(), .bulk_create(), and direct .save() outside osivault.audit.append().
- PostgreSQL Hardware Triggers: Automatically installs BEFORE UPDATE OR DELETE database triggers via register_audit_signal() or install_postgres_immutability_trigger().
- Signed Checkpoints: Periodic checkpoint() / verify_checkpoint() records catch whole-table replacement or truncation attacks.
- Automatic Signal & Request Context: register_audit_signal() captures CREATE, UPDATE (with pre-save diff), and DELETE; OSIVaultAuditMiddleware tracks actor and X-Tenant-ID.
#### 2. Step 1 — Installation

```bash
pip install "git+https://github.com/yashtayade3105/OSIVault_Company_Security_System.git"
```

If using PostgreSQL in production:

```bash
pip install "osivault[postgres] @ git+https://github.com/yashtayade3105/OSIVault_Company_Security_System.git"
```

#### 3. Step 2 — Configure Django settings.py & Signing Keys

Generate a strong 32+ byte HMAC signing key:

```bash
python -c "import os; print('OSIVAULT_AUDIT_CURRENT_KEY=' + os.urandom(32).hex())"
```

Register osivault.audit in INSTALLED_APPS and optionally enable OSIVaultAuditMiddleware:

```python
import os

INSTALLED_APPS = [
    # ...
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "osivault.audit",
    "yourapp",
]

MIDDLEWARE = [
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "osivault.audit.signals.OSIVaultAuditMiddleware",  # Optional: auto-captures actor & X-Tenant-ID
]

OSIVAULT_AUDIT_CURRENT_KEY = os.environ.get("OSIVAULT_AUDIT_CURRENT_KEY")
OSIVAULT_AUDIT_PREVIOUS_KEY = os.environ.get("OSIVAULT_AUDIT_PREVIOUS_KEY")  # Used during key rotation
```

#### 4. Step 3 — Define Your Concrete Audit Model(s)

OSIVaultAuditLog is abstract. Subclass it in your app's models.py (standard integer PK or UUIDField PK):

```python
import uuid
from django.db import models
from osivault.audit.models import OSIVaultAuditLog

class AppAuditLog(OSIVaultAuditLog):
    class Meta:
        db_table = "app_audit_log"

# Optional: UUID Primary Key Audit Model
class CentralUuidAuditLog(OSIVaultAuditLog):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    class Meta:
        db_table = "central_uuid_audit_log"
```

#### 5. Step 4 — Generate & Run Migrations

```bash
python manage.py makemigrations
python manage.py migrate
```

This creates your audit table(s) along with osivault_audit_checkpoint.

#### 6. Step 5 — Usage Modes (Manual Append, Signals, Bulk Delete, Verification & Checkpoints)

#### 6.1 Manual Append & Chain Verification

```python
import osivault.audit as audit
from yourapp.models import AppAuditLog

audit.append(
    AppAuditLog,
    actor="admin_user",
    tenant="hospital_a",
    resource_type="Claim",
    resource_id="CLM-1001",
    action="APPROVED",
    old_values={"status": "PENDING"},
    new_values={"status": "APPROVED"},
)

report = audit.verify_chain(AppAuditLog)
if not report.is_intact:
    raise RuntimeError(f"Tampering at PK {report.failed_pk}: {report.failure_reason}")
```

#### 6.2 Automatic 1-Line Model Signal Auditing & Bulk Delete

Register automatic CREATE/UPDATE/DELETE tracking inside your app's apps.py ready():

```python
from django.apps import AppConfig

class YourAppConfig(AppConfig):
    name = "yourapp"

    def ready(self):
        from osivault.audit import register_audit_signal
        from yourapp.models import PatientClaim, AppAuditLog
        register_audit_signal(PatientClaim, AppAuditLog, tenant_name="hospital_a")
```

For bulk deletions (since Django QuerySet.delete() bypasses some paths or needs grouped logging), use audit_bulk_delete():

```python
from osivault.audit import audit_bulk_delete
deleted = audit_bulk_delete(PatientClaim.objects.filter(archived=True), AppAuditLog, actor="cleanup_job")
```

#### 6.3 Signed Checkpoints & Key Rotation

```python
import osivault.audit as audit
from yourapp.models import AppAuditLog

# Create and verify periodic checkpoint
cp = audit.checkpoint(AppAuditLog)
cp_report = audit.verify_checkpoint(cp, AppAuditLog)
assert cp_report.is_valid
```

Operational Key Rotation: Set OSIVAULT_AUDIT_PREVIOUS_KEY to the old key, set OSIVAULT_AUDIT_CURRENT_KEY to the new key, restart the app, and call audit.checkpoint(AppAuditLog) under the new key before retiring the previous key.

#### 7. Production Troubleshooting Checklist


| Symptom / Error | Root Cause | Resolution |
| :--- | :--- | :--- |
| ConfigurationError: missing required environment variable 'OSIVAULT_AUDIT_CURRENT_KEY' | DEBUG=False (or production env) without OSIVAULT_AUDIT_CURRENT_KEY. | Set OSIVAULT_AUDIT_CURRENT_KEY in env or settings.py. |
| ImmutabilityError: can only be created through osivault.audit.append() | Calling Model(...).save(), .update(), or .delete() directly. | Always use osivault.audit.append(). |
| verify_chain() reports is_intact=False | Row modified/deleted directly in SQL, or old key missing after rotation. | Restore from backup / set OSIVAULT_AUDIT_PREVIOUS_KEY. |
| PostgreSQL trigger not firing in SQLite tests | Triggers target PostgreSQL PL/pgSQL only; SQLite relies on ORM guards. | Run concurrency/trigger verification on PostgreSQL. |

---

### OSIVault Integration Guide — Module 3: osivault.auth

FIDO2/WebAuthn Hardware MFA, Monotonic TOTP, Email OTP, Recovery Codes & Built-in Portals/APIs
Package Version: osivault v0.1.0 | Python >= 3.12 | Django >= 4.2

#### 1. Module Overview & Security Capabilities

- FIDO2 / WebAuthn Level 3: Hardware YubiKey & platform passkeys with strict origin, RP ID, challenge single-use, and monotonic sign_count clone detection.
- Monotonic TOTP MFA: Authenticator app setup with offline local PNG QR generation (zero external API leaks) and replay guard (last_counter).
- Production-Safe Email OTP: 6-digit OTP verification with 10-minute expiry, 5-attempt limit, and automatic hiding of otp_code from HTTP responses when ENVIRONMENT=production.
- Break-Glass Recovery Codes: 8 single-use backup codes stored strictly as SHA-256 hashes.
- Custom User Model Support: Works seamlessly with standard Django User AND email-only AbstractBaseUser models (e.g., UUID PK without username column).
- Optional Audit Integration: Set OSIVAULT_AUTH_AUDIT_MODEL to log MFA/OTP events directly into your OSIVaultAuditLog table.
#### 2. Step 1 — Installation

```bash
pip install "git+https://github.com/yashtayade3105/OSIVault_Company_Security_System.git"
```

#### 3. Step 2 — Configure Django settings.py

Ensure standard Django SessionMiddleware, AuthenticationMiddleware, and TEMPLATES (APP_DIRS=True) are enabled:

```python
INSTALLED_APPS = [
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "osivault.auth",
    # Optional: "osivault.audit",
    "yourapp",
]

MIDDLEWARE = [
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
]

TEMPLATES = [{
    "BACKEND": "django.template.backends.django.DjangoTemplates",
    "APP_DIRS": True,
    "OPTIONS": {"context_processors": [
        "django.template.context_processors.request",
        "django.contrib.auth.context_processors.auth",
    ]},
}]

# Email backend (use SMTP in production so Email OTPs are delivered)
EMAIL_BACKEND = "django.core.mail.backends.smtp.EmailBackend"

# Optional: Audit MFA/OTP events into your concrete OSIVaultAuditLog model
# OSIVAULT_AUTH_AUDIT_MODEL = "yourapp.AppAuditLog"

# JWT signing key for /api/user/register/ and /api/user/login/ tokens
OSIVAULT_TOKEN_PRIVATE_KEY = os.environ.get("OSIVAULT_TOKEN_PRIVATE_KEY")
```

#### 4. Step 3 — Mount URLs & Run Migrations

```python
# config/urls.py
from django.urls import path, include

urlpatterns = [
    path("osivault/auth/", include("osivault.auth.urls")),
]
python manage.py migrate
```

Note: All built-in templates and redirects automatically resolve whatever mount prefix you choose (e.g. /osivault/auth/ or /sec/).

#### 5. Step 4 — Built-in UI Routes & JSON API Endpoints

#### 5.1 Ready-Made UI Pages

- GET /osivault/auth/portal/ — User Registration, Email OTP Verification & Login Portal
- GET /osivault/auth/setup/ — Authenticated MFA Setup Portal (YubiKeys, Offline TOTP QR, Recovery Codes)
- GET /osivault/auth/admin-login/ — Enterprise Admin Sign-In Page (Password + WebAuthn Hardware Key)
#### 5.2 Core JSON APIs

- POST /api/email-otp/send/ & /api/email-otp/verify/ — Send & verify 6-digit registration/login OTPs
- POST /api/user/register/, /api/user/login/, /api/user/logout/ — User onboarding/login issuing RS256/Ed25519 JWT
- POST /api/totp/setup/ & /api/totp/verify/ — Generates secret + offline data:image/png;base64 QR and verifies codes
- POST /api/recovery-codes/generate/ & /api/recovery-codes/verify/ — Generates 8 single-use SHA-256 backup codes
- GET/POST /api/webauthn/register/options|verify/ & assertion/options|verify/ — FIDO2 hardware key registration & assertion
#### 6. Production Troubleshooting Checklist


| Symptom / Error | Root Cause | Resolution |
| :--- | :--- | :--- |
| otp_code missing from /api/email-otp/send/ JSON | Expected production behavior when ENVIRONMENT=production. | Read OTP from user's email inbox (SMTP) or set OSIVAULT_AUTH_EXPOSE_OTP_IN_RESPONSE=True only in staging. |
| WebAuthn assertion fails on origin mismatch | Browser origin header does not match HTTP_HOST / HTTPS scheme. | Serve over HTTPS in production (or localhost in dev) with matching RP ID. |
| TOTP verify returns 400 for valid-looking 6-digit code | Monotonic replay guard blocked reusing the same 30-second window code. | Wait for the next 30-second TOTP window. |

---

### OSIVault Integration Guide — Module 4: osivault.sftp

At-Rest AES-256-GCM Encrypted SFTP Transport, Auto-Encrypt Watcher, EDI Search & Zero-Wipe Viewer
Package Version: osivault v0.1.0 | Python >= 3.12 | Django >= 4.2

#### 1. Module Overview & Security Architecture

- At-Rest Payload Encryption: Every file stored on disk is encrypted with AES-256-GCM (OSIV header + 12-byte random nonce + ciphertext).
- Strict Host Key Pinning: StrictHostKeyPolicy verifies SSH server SHA256:... fingerprints to prevent MitM attacks.
- Auto-Encrypt Watcher (sftp_watch): Background or single-sweep daemon automatically encrypts incoming files after write-stability checks.
- Hardware-Gated Inspection (sftp_session & sftp_view_file): Superusers (max 3 per project) authenticate with password + physical YubiKey touch; temporary buffers are zero-wiped (\x00) and fsynced before unlink.
- In-Memory EDI X12 Search & Universal Roster Analysis: Search encrypted EDI 834/835/837 vaults in RAM without leaving plaintext on disk.
#### 2. Step 1 — Installation

```bash
pip install "git+https://github.com/yashtayade3105/OSIVault_Company_Security_System.git"
```

#### 3. Step 2 — Configure Django settings.py & Environment

```bash
python -c "import os; print('OSIVAULT_SFTP_KEY=hex:' + os.urandom(32).hex())"
import os

INSTALLED_APPS = [
    "django.contrib.contenttypes",
    "osivault.sftp",
    "yourapp",
]

OSIVAULT_SFTP_DIRECTORY = "/var/vault/sftp_storage"
OSIVAULT_SFTP_KEY = os.environ.get("OSIVAULT_SFTP_KEY")

# Optional: Custom writable path for watcher SQLite registry (recommended in Docker/Linux)
OSIVAULT_WATCHER_DB_PATH = "/var/vault/osivault_watcher.db"
```

#### 4. Step 3 — Run Migrations & Register SFTP Superuser

```bash
python manage.py migrate

# Interactive superuser creation:
python manage.py create_sftp_superuser

# Or non-interactive CI/automation:
python manage.py create_sftp_superuser --username vault_admin --email admin@corp.com --mobile +15550001 --password "StrongPassword!9" --noinput
```

#### 5. Step 4 — Auto-Encrypt Watcher CLI

```bash
# Register directory for automatic encryption
python manage.py sftp_watch register --path /var/vault/sftp_storage --recursive

# Run single sweep or continuous daemon
python manage.py sftp_watch run --once
python manage.py sftp_watch status
```

#### 6. Step 5 — Secure SFTP Client Transfer in Python

```python
from osivault.sftp import SecureSFTPClient

with SecureSFTPClient(
    hostname="sftp.partner.com",
    username="gateway_user",
    private_key_path="/etc/ssl/id_ed25519",
    expected_fingerprint="SHA256:your_server_fingerprint_here",
    require_connected=True,
) as client:
    client.download_file(
        remote_path="/outbound/claims_837.edi",
        local_path="/var/vault/sftp_storage/claims_837.edi",
        decrypt_at_rest=False,  # Keeps encrypted ciphertext on disk
    )
```

#### 7. Step 6 — Hardware-Gated Session Viewing & EDI Search

```bash
python manage.py sftp_session activate --duration 60
python manage.py sftp_session view /var/vault/sftp_storage/claims_837.edi
python manage.py sftp_session search --field member_id --query MEM123456
python manage.py sftp_session status
python manage.py sftp_session deactivate
```

#### 8. Production Troubleshooting Checklist


| Symptom / Error | Root Cause | Resolution |
| :--- | :--- | :--- |
| HostKeyVerificationError on connect | Server SSH key fingerprint changed or does not match expected_fingerprint. | Verify server SSH fingerprint out-of-band and update expected_fingerprint. |
| SFTPCryptoError: File decryption failed | Wrong OSIVAULT_SFTP_KEY or file tampered on disk. | Ensure matching 32-byte OSIVAULT_SFTP_KEY=hex:<64_hex> is loaded. |
| Read-only watcher DB error in Docker | site-packages is read-only on container user. | Set OSIVAULT_WATCHER_DB_PATH to a writable volume path. |

---

### OSIVault Integration Guide — Module 5: osivault.tokens

Asymmetric RS256 / Ed25519 JWT Issuance, Verification & RFC 7517/8037 JWKS
Package Version: osivault v0.1.0 | Python >= 3.12 | Django >= 4.2

#### 1. Module Overview & Security Capabilities

- Asymmetric-Only Signing: Supports RS256 (RSA-2048) and Ed25519; rejects alg=none and HS256 key-confusion attacks.
- Auto-Algorithm Inference: Omitting alg= automatically infers Ed25519 for Ed25519 private keys or defaults to RS256.
- RFC 7517 / RFC 8037 JWKS: jwks_document() publishes public keys for external microservices (React, Node, Go).
- Zero-Downtime Key Rotation: rotate('RS256') or rotate('Ed25519') generates fresh keypairs with unique key IDs (kid).
- Production Fail-Closed: When ENVIRONMENT=production, issue() requires OSIVAULT_TOKEN_PRIVATE_KEY or an explicit private_key.
#### 2. Step 1 — Installation & Key Configuration

```bash
pip install "git+https://github.com/yashtayade3105/OSIVault_Company_Security_System.git"
```

Generate a persistent Ed25519 or RSA private key PEM and configure it in .env / settings.py:

```env
ENVIRONMENT=production
OSIVAULT_TOKEN_KEY_ID=prod-ed25519-v1
OSIVAULT_TOKEN_PRIVATE_KEY="-----BEGIN PRIVATE KEY-----
...
-----END PRIVATE KEY-----"
```

#### 3. Step 2 — Issue & Verify JWTs

```python
from osivault.tokens import issue, verify, TokenError

# Uses OSIVAULT_TOKEN_PRIVATE_KEY (or pass private_key= explicitly)
token = issue(
    claims={"sub": "user_101", "role": "physician", "iss": "https://auth.company.com"},
    ttl_seconds=3600,
)

try:
    claims = verify(token, expected_issuer="https://auth.company.com")
except TokenError as exc:
    raise PermissionError(f"Invalid token: {exc}")
```

#### 4. Step 3 — Expose /.well-known/jwks.json & Rotate Keys

```python
from django.http import JsonResponse
from osivault.tokens import jwks_document, rotate, verify

priv_new, pub_new, kid_new = rotate("Ed25519")
jwks = jwks_document([(pub_new, kid_new, "Ed25519")])

def jwks_view(request):
    return JsonResponse(jwks)

# Verifying with JWKS dictionary automatically matches the token's 'kid'
decoded = verify(token, public_key_or_jwks=jwks)
```

#### 5. Production Troubleshooting Checklist


| Symptom / Error | Root Cause | Resolution |
| :--- | :--- | :--- |
| TokenError: Production fails closed: set OSIVAULT_TOKEN_PRIVATE_KEY | ENVIRONMENT=production without persistent signing key. | Set OSIVAULT_TOKEN_PRIVATE_KEY (PEM string or file path) in env or settings.py. |
| TokenError: Token algorithm 'HS256' is disallowed | Symmetric or 'none' algorithm rejected by allowlist. | Only RS256 and Ed25519 are allowed. |
| TokenError: Issuer mismatch | expected_issuer passed to verify() did not match token 'iss' claim. | Include matching 'iss' claim when calling issue(). |

---

### OSIVault Integration Guide — Module 6: osivault.sign

Self-Describing Asymmetric Signature Envelopes (RS256 & Ed25519) with Allowlist-First Verification
Package Version: osivault v0.1.0 | Python >= 3.12 | Django >= 4.2

#### 1. Module Overview & Envelope Format

- Self-Describing Format: OSV1-SIG$<alg>$<key_id>$<hash_alg>$<base64url_payload>$<base64url_signature>
- Allowlist-First Security: Only RS256 (RSA-2048 PKCS1v15 SHA-256) and Ed25519 are permitted; disallowed algorithms are rejected before key resolution.
- Dynamic Key Resolution: Supports direct public_key= or a key_resolver(key_id) callback for multi-key rotation.
#### 2. Step 1 — Installation

```bash
pip install "git+https://github.com/yashtayade3105/OSIVault_Company_Security_System.git"
```

#### 3. Step 2 — Sign & Verify Payloads

```python
from cryptography.hazmat.primitives.asymmetric import ed25519
from osivault.sign import sign, verify, SignatureVerificationError

private_key = ed25519.Ed25519PrivateKey.generate()
public_key = private_key.public_key()

envelope_str = sign(
    payload=b"Prescription #RX-9001 authorized",
    key=private_key,
    alg="Ed25519",
    key_id="rx-signer-v1",
)

try:
    verified = verify(envelope_str, public_key=public_key)
    print(verified.sig_alg, verified.key_id, verified.payload)
except SignatureVerificationError as exc:
    raise ValueError(f"Invalid or tampered envelope: {exc}")
```

#### 4. Step 3 — Multi-Key Verification via key_resolver

```python
KEY_STORE = {
    "rx-signer-v1": public_key_v1,
    "rx-signer-v2": public_key_v2,
}

verified = verify(envelope_str, key_resolver=KEY_STORE.get)
```

#### 5. Troubleshooting Checklist


| Error | Root Cause | Resolution |
| :--- | :--- | :--- |
| SignatureVerificationError: Allowlist check failed | Envelope algorithm is not RS256 or Ed25519. | Sign and verify exclusively using RS256 or Ed25519. |
| SignatureVerificationError: No public key available for key_id | Neither public_key nor key_resolver returned a key. | Pass public_key= or ensure key_resolver(key_id) returns the matching public key. |
| TypeError: Ed25519 requires cryptography Ed25519PrivateKey | Key type does not match alg= parameter. | Match RSAPrivateKey with RS256 and Ed25519PrivateKey with Ed25519. |

---

### OSIVault Integration Guide — Module 7: osivault.watch

Automated Runtime Crypto Inventory, Baseline Policy & HIPAA/SOC2 Compliance Scorecard
Package Version: osivault v0.1.0 | Python >= 3.12 | Django >= 4.2

#### 1. Module Overview & Capabilities

- inventory(): Machine-readable snapshot of active OSIVault cryptographic primitives, Python version, platform, environment mode, and installed library versions.
- baseline(): Returns the approved corporate security baseline (RSA >= 2048, SHA-256+, AES-256-GCM, RS256/Ed25519, FIDO2/TOTP).
- report(): Audits live environment posture against the baseline and flags missing production secrets as VIOLATIONS (NON-COMPLIANT).
#### 2. Step 1 — Installation

```bash
pip install "git+https://github.com/yashtayade3105/OSIVault_Company_Security_System.git"
```

#### 3. Step 2 — Run Compliance Check in Django Healthcheck / CI

```python
from django.http import JsonResponse
import osivault.watch as watch

def compliance_health_view(request):
    rep = watch.report()
    status_code = 200 if rep["is_compliant"] else 503
    return JsonResponse(rep, status=status_code)
```

#### 4. Step 3 — CLI / Startup Gate Example

```bash
python -c "import osivault.watch as w, sys; r = w.report(); print(r['summary']); sys.exit(0 if r['is_compliant'] else 1)"
```

#### 5. Troubleshooting Checklist


| Symptom | Root Cause | Resolution |
| :--- | :--- | :--- |
| summary == 'NON-COMPLIANT' in production | One or more required OSIVAULT_* keys missing when ENVIRONMENT=production. | Configure OSIVAULT_FIELD_KEY, OSIVAULT_AUDIT_CURRENT_KEY, OSIVAULT_TOKEN_PRIVATE_KEY, and OSIVAULT_SFTP_KEY. |
| psycopg2 warning in report()['warnings'] | psycopg2 / psycopg2-binary not installed in environment. | Install osivault[postgres] if deploying on PostgreSQL. |

---

### OSIVault Integration Guide — Module 8: osivault.pqc

Post-Quantum & Hybrid Cryptography (Stateless SLH-DSA, Hybrid Ed25519+SLH-DSA, KEM & Policies)
Package Version: osivault | Python >= 3.12

#### 1. Module Overview & Post-Anthropic Lattice-Free Defense

- Stateless Hash-Based Signatures (SLH-DSA-SHA2-128f / SLH-DSA-SHAKE-128f): Built-in pure-Python implementation (zero C dependencies, zero lattice math — immune to both Shor's algorithm and structured-lattice breakthroughs).
- Hybrid Dual Signatures (HYBRID-ED25519-SLH-DSA): Wraps Ed25519 + SLH-DSA inside OSV2-PQC$ self-describing envelopes; BOTH signatures must pass verification.
- Declarative Crypto-Agility Policies (PQCPolicy): Enforce POLICY_POST_ANTHROPIC_STRICT (lattice_free_only=True, require_hybrid=True) before key resolution.
- Key Encapsulation + AES-256-GCM (OSV2-KEM$): seal() / unseal() with HKDF-SHA-256 + context AAD binding.
- Optional liboqs Backend: Automatically enables ML-DSA-65, ML-KEM-768, HQC-128, and hybrids when liboqs-python is installed; fails closed otherwise.
#### 2. Step 1 — Hybrid Signing & Verification (Zero External Deps)

```python
from osivault.pqc import (
    generate_signing_keypair,
    sign,
    verify,
    POLICY_POST_ANTHROPIC_STRICT,
)

sk, pk = generate_signing_keypair("HYBRID-ED25519-SLH-DSA")

envelope = sign(
    payload=b"Wire Transfer #9001 Approved",
    private_key=sk,
    alg="HYBRID-ED25519-SLH-DSA",
    key_id="treasury-hyb-v1",
    policy=POLICY_POST_ANTHROPIC_STRICT,
)

verified = verify(envelope, public_key=pk, policy=POLICY_POST_ANTHROPIC_STRICT)
print(verified.sig_alg, verified.payload)
```

#### 3. Step 2 — KEM Seal / Unseal (Encrypted Payload Transfer)

```python
from osivault.pqc import generate_kem_keypair, seal, unseal

sk_kem, pk_kem = generate_kem_keypair("X25519-AES-256-GCM")
sealed = seal("Sensitive ePHI", recipient_public_key=pk_kem, context="tenant:clinic-1")
plaintext = unseal(sealed, recipient_private_key=sk_kem, context="tenant:clinic-1")
```

#### 4. Troubleshooting Checklist


| Error | Root Cause | Resolution |
| :--- | :--- | :--- |
| PQCAlgorithmError: uses structured lattices | ML-DSA/ML-KEM blocked by PQCPolicy(lattice_free_only=True). | Use HYBRID-ED25519-SLH-DSA, SLH-DSA-*, or HQC-128. |
| PQCBackendUnavailableError: requires optional 'liboqs-python' | ML-DSA-65, ML-KEM-768, or HQC-128 requested without oqs installed. | Install liboqs-python or use built-in SLH-DSA / HYBRID-ED25519-SLH-DSA. |

---

## 6. Complete Project Integration Checklist

To integrate OSIVault into any Django or Django REST Framework project, execute these standard steps:

- [ ] **1. Install Package**:
  ```bash
  pip install "git+https://github.com/OneSmarterInc/OSIVault_Security_System.git"
  ```
- [ ] **2. Register Required Apps in `settings.py`**:
  ```python
  INSTALLED_APPS = [
      # ...
      "osivault.audit",  # Merkle hash-chain logging
      "osivault.auth",   # Hardware FIDO2/WebAuthn MFA, TOTP & Email OTP
      "osivault.sftp",   # At-rest encrypted SFTP transport & watcher
  ]
  ```
- [ ] **3. Configure Secrets (`ENVIRONMENT=production` fails closed if missing)**:
  ```env
  ENVIRONMENT=production
  OSIVAULT_FIELD_KEY=hex:<64_hex_chars>
  OSIVAULT_SEARCH_SALT=<your_hmac_salt>
  OSIVAULT_AUDIT_CURRENT_KEY=<32+_byte_secret>
  OSIVAULT_TOKEN_PRIVATE_KEY="-----BEGIN PRIVATE KEY-----
...
-----END PRIVATE KEY-----"
  OSIVAULT_SFTP_KEY=hex:<64_hex_chars>
  ```
- [ ] **4. Mount Auth URLs, Define Concrete Audit Model & Run Migrations**:
  ```bash
  python manage.py makemigrations
  python manage.py migrate
  ```
- [ ] **5. Verify Production Compliance**:
  ```python
  import osivault.watch
  assert osivault.watch.report()["is_compliant"] is True
  ```

---

## 7. Automated Test Suite & Verification

OSIVault maintains an exhaustive automated test suite plus standalone real-world integration suites (`integration_testing/` and `Final_OSIVault_Testing/`):

```bash
# Run the complete pytest suite
pytest -v
```

### Verified Test Suite Breakdown

| Module | Test File | Test Cases | Areas Covered | Status |
| :--- | :--- | :---: | :--- | :---: |
| **Tokens** | `tests/test_tokens.py` | **66** | RS256/Ed25519, Expiry, RFC 7517/8037 JWKS, Rotation, Attacks | Passed |
| **Signatures** | `tests/test_sign.py` | **58** | Envelopes, Allowlist-first, Tampering, Malformed Inputs | Passed |
| **Auth & MFA** | `tests/test_auth.py` | **46** | FIDO2 YubiKey ceremonies, Monotonic TOTP guard, Email OTP, Recovery codes | Passed |
| **Audit Logs** | `tests/test_audit.py` | **35** | Merkle hash linkage, Chunk iteration, Append-only triggers, Checkpoints | 34 Passed, 1 Skipped (PG-only) |
| **SFTP Vault & Pipeline** | `tests/test_sftp.py` | **25** | Strict host keys, Payload encryption, YubiKey viewer, Zero-wipe, Session | Passed |
| **EDI In-Memory Search** | `tests/test_edi_search.py` | **9** | EDI 834/835/837 parsing, In-memory search, Normalization, Spinners | Passed |
| **Universal EDI Roster Analysis** | `tests/test_edi_universal.py` | **7** | Family Roster & File Gap Analysis, Encrypted Vault Scan, CLI integration | Passed |
| **SFTP Comprehensive Suite** | `tests/test_sftp_comprehensive.py` | **80** | PULL/PUSH, Headless Linux/AWS EC2, GCM Tamper Rejection, SaaS Superuser limits, HMAC Session Shredding, Deep Directory Traversal, Enterprise CLI | Passed |
| **SFTP E2E Real-World Suite** | `tests/test_sftp_e2e_integration.py` | **17** | Real EDI 834 subscribers/dependents/benefits, multi-tenant isolation, 50-file stress concurrency, non-EDI/corrupt tolerance, zero-trace wipe, non-interactive CLI | Passed |
| **SFTP Auto-Encrypt Watcher** | `tests/test_sftp_watcher.py` | **66** | Auto-Encrypt Watcher, Idempotency, Lock Detection, Registry CRUD, Integration | Passed |
| **Fields** | `tests/test_fields.py` | **41** | AES-256-GCM at rest, HMAC-SHA-256 blind indexing, Key providers, DRF JSONField, Fail-closed guards | Passed |
| **Watch & Compliance** | `tests/test_watch.py` | **16** | Baseline verification, Runtime inventory, HIPAA/SOC2 compliance checks | Passed |
| **Post-Quantum & Hybrid** | `tests/test_pqc.py` | **7** | Stateless SLH-DSA, Hybrid Ed25519+SLH-DSA, KEM, Policy Gates | Passed |
| **Total** | | **473** | **Full Conformance Suite Execution** | **472 Passed, 1 Skipped (PG-only)** |

---

## 8. License & Engineering Governance

OSIVault is distributed under the enterprise-friendly **MIT License**.

- **Repository**: [https://github.com/OneSmarterInc/OSIVault_Security_System](https://github.com/OneSmarterInc/OSIVault_Security_System)
- **Author**: Yash Tayade & OSIVault Security Engineering
- **Engineering Inquiries**: `tayadeyash2005@gmail.com`
- **Security Disclosures**: Please report sensitive vulnerabilities directly to the maintainers via secure email before public disclosure.
