"""
Unified Full-Stack Integration Test Suite — ALL 7 OSIVault Modules Together
===========================================================================
Simulates a single enterprise developer integrating ALL 7 OSIVault modules
(fields, audit, auth, sftp, tokens, sign, watch) into ONE Django project
from the built wheel and verifying end-to-end interoperability.

Run from anywhere:
    python integration_testing/08_full_stack_all_modules_integration/run_integration_test.py
"""

from __future__ import annotations

import glob
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent.parent


def _find_wheel() -> Path:
    wheels = sorted(glob.glob(str(REPO_ROOT / "dist" / "*.whl")))
    if not wheels:
        raise FileNotFoundError(
            "No wheel found in dist/. Build first with: python -m build --no-isolation --wheel"
        )
    return Path(wheels[-1])


def _write_full_stack_project(proj_dir: Path, ed_pem: str, vault_dir: Path, watcher_db: Path) -> None:
    (proj_dir / "enterprise").mkdir(parents=True)
    (proj_dir / "core" / "migrations").mkdir(parents=True)
    (proj_dir / "enterprise" / "__init__.py").write_text("", encoding="utf-8")
    (proj_dir / "core" / "__init__.py").write_text("", encoding="utf-8")
    (proj_dir / "core" / "migrations" / "__init__.py").write_text("", encoding="utf-8")

    (proj_dir / "manage.py").write_text(
        "import os, sys\n"
        "os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'enterprise.settings')\n"
        "from django.core.management import execute_from_command_line\n"
        "execute_from_command_line(sys.argv)\n",
        encoding="utf-8",
    )

    (proj_dir / "enterprise" / "settings.py").write_text(
        "import os\n"
        "from pathlib import Path\n"
        "BASE_DIR = Path(__file__).resolve().parent.parent\n"
        "SECRET_KEY = 'enterprise-full-stack-secret'\n"
        "DEBUG = False\n"
        "ALLOWED_HOSTS = ['*']\n"
        "AUTH_USER_MODEL = 'core.EnterpriseUser'\n"
        "INSTALLED_APPS = [\n"
        "    'django.contrib.auth',\n"
        "    'django.contrib.contenttypes',\n"
        "    'django.contrib.sessions',\n"
        "    'osivault.audit',\n"
        "    'osivault.auth',\n"
        "    'osivault.sftp',\n"
        "    'core',\n"
        "]\n"
        "MIDDLEWARE = [\n"
        "    'django.contrib.sessions.middleware.SessionMiddleware',\n"
        "    'django.middleware.common.CommonMiddleware',\n"
        "    'django.middleware.csrf.CsrfViewMiddleware',\n"
        "    'django.contrib.auth.middleware.AuthenticationMiddleware',\n"
        "    'osivault.audit.signals.OSIVaultAuditMiddleware',\n"
        "]\n"
        "TEMPLATES = [{\n"
        "    'BACKEND': 'django.template.backends.django.DjangoTemplates',\n"
        "    'APP_DIRS': True,\n"
        "    'OPTIONS': {'context_processors': [\n"
        "        'django.template.context_processors.request',\n"
        "        'django.contrib.auth.context_processors.auth',\n"
        "    ]},\n"
        "}]\n"
        "DATABASES = {'default': {'ENGINE': 'django.db.backends.sqlite3', 'NAME': BASE_DIR / 'db.sqlite3'}}\n"
        "DEFAULT_AUTO_FIELD = 'django.db.models.BigAutoField'\n"
        "ROOT_URLCONF = 'enterprise.urls'\n"
        "EMAIL_BACKEND = 'django.core.mail.backends.locmem.EmailBackend'\n"
        "USE_TZ = True\n"
        "OSIVAULT_FIELD_KEY = os.environ.get('OSIVAULT_FIELD_KEY')\n"
        "OSIVAULT_SEARCH_SALT = os.environ.get('OSIVAULT_SEARCH_SALT')\n"
        "OSIVAULT_AUDIT_CURRENT_KEY = os.environ.get('OSIVAULT_AUDIT_CURRENT_KEY')\n"
        "OSIVAULT_SFTP_KEY = os.environ.get('OSIVAULT_SFTP_KEY')\n"
        f"OSIVAULT_SFTP_DIRECTORY = {str(vault_dir)!r}\n"
        f"OSIVAULT_WATCHER_DB_PATH = {str(watcher_db)!r}\n"
        "OSIVAULT_AUTH_AUDIT_MODEL = 'core.EnterpriseAuditLog'\n"
        f"OSIVAULT_TOKEN_PRIVATE_KEY = {ed_pem!r}\n"
        "OSIVAULT_TOKEN_KEY_ID = 'ent-ed25519-v1'\n",
        encoding="utf-8",
    )

    (proj_dir / "enterprise" / "urls.py").write_text(
        "from django.urls import path, include\n"
        "urlpatterns = [path('sec/', include('osivault.auth.urls'))]\n",
        encoding="utf-8",
    )

    (proj_dir / "core" / "models.py").write_text(
        "import uuid\n"
        "from django.contrib.auth.models import AbstractBaseUser, BaseUserManager\n"
        "from django.db import models\n"
        "from osivault.fields import EncryptedCharField, EncryptedJSONField, SearchHash\n"
        "from osivault.audit.models import OSIVaultAuditLog\n\n"
        "class EnterpriseUserManager(BaseUserManager):\n"
        "    def create_user(self, email, password=None, **extra):\n"
        "        u = self.model(email=self.normalize_email(email), **extra)\n"
        "        u.set_password(password)\n"
        "        u.save(using=self._db)\n"
        "        return u\n\n"
        "class EnterpriseUser(AbstractBaseUser):\n"
        "    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)\n"
        "    email = models.EmailField(unique=True)\n"
        "    is_active = models.BooleanField(default=True)\n"
        "    USERNAME_FIELD = 'email'\n"
        "    objects = EnterpriseUserManager()\n\n"
        "class EnterpriseAuditLog(OSIVaultAuditLog):\n"
        "    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)\n"
        "    class Meta:\n"
        "        db_table = 'core_enterprise_audit_log'\n\n"
        "class ClinicalRecord(models.Model):\n"
        "    record_id = models.CharField(max_length=32, unique=True)\n"
        "    ssn = EncryptedCharField(max_length=255, context='clinical:ssn', search_hash=True)\n"
        "    ssn_hash = models.CharField(max_length=64, db_index=True, blank=True, default='')\n"
        "    payload = EncryptedJSONField(context='clinical:payload', default=dict)\n\n"
        "    def save(self, *args, **kwargs):\n"
        "        self.ssn_hash = SearchHash(self.ssn) if self.ssn else ''\n"
        "        super().save(*args, **kwargs)\n",
        encoding="utf-8",
    )

    (proj_dir / "core" / "apps.py").write_text(
        "from django.apps import AppConfig\n\n"
        "class CoreConfig(AppConfig):\n"
        "    name = 'core'\n"
        "    def ready(self):\n"
        "        from osivault.audit import register_audit_signal\n"
        "        from core.models import ClinicalRecord, EnterpriseAuditLog\n"
        "        register_audit_signal(ClinicalRecord, EnterpriseAuditLog, tenant_name='ent_hospital')\n",
        encoding="utf-8",
    )


def run() -> None:
    wheel = _find_wheel()
    pkg_dir = Path(tempfile.mkdtemp(prefix="osivault_all_pkg_"))
    proj_dir = Path(tempfile.mkdtemp(prefix="osivault_all_proj_"))
    vault_dir = proj_dir / "vault_files"
    vault_dir.mkdir(parents=True)
    watcher_db = proj_dir / "watcher.db"

    try:
        from cryptography.hazmat.primitives.asymmetric import ed25519
        from cryptography.hazmat.primitives import serialization

        ed_priv = ed25519.Ed25519PrivateKey.generate()
        ed_pem = ed_priv.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode("ascii")

        print(f"1. Installing wheel into isolated target: {wheel.name}")
        subprocess.run(
            [sys.executable, "-m", "pip", "install", "--no-deps", "--target", str(pkg_dir), str(wheel)],
            check=True,
            capture_output=True,
            text=True,
        )

        print("2. Scaffolding unified enterprise Django project with ALL 7 OSIVault modules...")
        _write_full_stack_project(proj_dir, ed_pem, vault_dir, watcher_db)

        env = {k: v for k, v in os.environ.items() if not k.startswith("DJANGO") and not k.startswith("OSIVAULT") and k != "PYTHONIOENCODING"}
        env["PYTHONPATH"] = str(pkg_dir) + os.pathsep + str(proj_dir)
        env["DJANGO_SETTINGS_MODULE"] = "enterprise.settings"
        env["ENVIRONMENT"] = "production"
        env["OSIVAULT_FIELD_KEY"] = "hex:" + ("aa" * 32)
        env["OSIVAULT_SEARCH_SALT"] = "enterprise_prod_salt_2026"
        env["OSIVAULT_AUDIT_CURRENT_KEY"] = "enterprise_audit_key_32_bytes_ok!"
        env["OSIVAULT_SFTP_KEY"] = "hex:" + ("bb" * 32)

        print("3. Running manage.py check, makemigrations, migrate & SFTP CLI commands...")
        subprocess.run([sys.executable, "manage.py", "check"], cwd=str(proj_dir), env=env, check=True, capture_output=True)
        subprocess.run([sys.executable, "manage.py", "makemigrations", "core"], cwd=str(proj_dir), env=env, check=True, capture_output=True)
        subprocess.run([sys.executable, "manage.py", "migrate", "--noinput"], cwd=str(proj_dir), env=env, check=True, capture_output=True)

        (vault_dir / "claim_834.edi").write_bytes(b"ISA*00*          *00*          *ZZ*A*ZZ*B*260101*1200*^*00501*1*0*P*:~NM1*IL*1*VERMA*AMIT****34*111223333~")
        for cmd in [
            ("create_sftp_superuser", "--username", "ent_su", "--email", "su@ent.com", "--mobile", "+15559990000", "--password", "EntPass!23", "--noinput"),
            ("sftp_watch", "register", "--path", str(vault_dir)),
            ("sftp_watch", "run", "--once", "--stability-wait", "0.02"),
            ("sftp_watch", "status"),
        ]:
            r = subprocess.run([sys.executable, "manage.py", *cmd], cwd=str(proj_dir), env=env, capture_output=True, text=True, timeout=25)
            assert r.returncode == 0, f"CLI {cmd} failed: {r.stderr}"

        print("4. Running cross-module E2E verification (fields + audit + auth + sftp + tokens + sign + watch)...")
        probe = f"""
import hashlib, json, sqlite3, struct, django, pyotp
django.setup()
from pathlib import Path
from django.core import mail
from django.contrib.auth import get_user_model
from django.test import Client
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives import hashes, serialization
from webauthn.helpers import bytes_to_base64url

from core.models import ClinicalRecord, EnterpriseAuditLog
from osivault.fields import SearchHash
from osivault.audit import verify_chain, checkpoint, verify_checkpoint
from osivault.auth.models import UserWebAuthnKey
from osivault.sftp import decrypt_file_payload, EDISearchEngine
from osivault.sftp.watcher import resolve_encryption_key
from osivault.tokens import verify as verify_jwt, jwks_document
from osivault.sign import sign as sign_env, verify as verify_env
import osivault.watch as watch

# Verify isolated wheel imports
assert "osivault_all_pkg_" in watch.__file__

# 1) osivault.fields + osivault.audit automatic signal tracking
rec = ClinicalRecord.objects.create(
    record_id="REC-01",
    ssn="777-88-9999",
    payload={{"diagnosis": "Asthma", "rx": "Inhaler"}},
)
con = sqlite3.connect("db.sqlite3")
raw_ssn = con.execute("SELECT ssn FROM core_clinicalrecord WHERE record_id='REC-01'").fetchone()[0]
con.close()
assert raw_ssn.startswith("OSV1$AES-256-GCM$") and "777-88-9999" not in raw_ssn
assert ClinicalRecord.objects.get(ssn_hash=SearchHash("777-88-9999")).id == rec.id
print("[PASS] 1. osivault.fields encrypted DB + SearchHash + automatic audit signal")

# 2) osivault.auth + osivault.tokens (Email-only user, prod OTP, Ed25519 JWT, JWKS, WebAuthn, TOTP, portal)
c = Client()
r_otp = c.post("/sec/api/email-otp/send/", json.dumps({{"email": "dr.verma@ent.com", "purpose": "REGISTRATION"}}), content_type="application/json")
assert r_otp.status_code == 200 and "otp_code" not in r_otp.json()
otp = [t for t in mail.outbox[-1].body.split() if len(t) == 6 and t.isdigit()][0]
r_reg = c.post("/sec/api/user/register/", json.dumps({{"email": "dr.verma@ent.com", "password": "VeryStrongPassword!9", "otp_code": otp}}), content_type="application/json")
assert r_reg.status_code == 201

priv = serialization.load_pem_private_key({ed_pem!r}.encode(), password=None)
jwks = jwks_document([(priv.public_key(), "ent-ed25519-v1", "Ed25519")])
assert verify_jwt(r_reg.json()["token"], jwks)["sub"] == "dr.verma@ent.com"
assert "dr.verma@ent.com" in c.get("/sec/setup/").content.decode("utf-8")

totp_s = c.post("/sec/api/totp/setup/").json()
assert totp_s["qr_code_base64"].startswith("data:image/png;base64,")
assert c.post("/sec/api/totp/verify/", json.dumps({{"code": pyotp.TOTP(totp_s["secret"]).now()}}), content_type="application/json").status_code == 200

priv_ec = ec.generate_private_key(ec.SECP256R1())
nums = priv_ec.public_key().public_numbers()
cose = bytes([0xA5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]) + nums.x.to_bytes(32, "big") + bytes([0x22, 0x58, 0x20]) + nums.y.to_bytes(32, "big")
User = get_user_model()
cid = bytes_to_base64url(b"ent_hw_key_01")
UserWebAuthnKey.objects.create(user=User.objects.get(email="dr.verma@ent.com"), credential_id=cid, public_key=bytes_to_base64url(cose), sign_count=0, is_active=True)
c.logout()
chal = c.get("/sec/api/webauthn/assertion/options/?username=dr.verma@ent.com", HTTP_HOST="ent.corp.com").json()["options"]["challenge"]
auth_d = hashlib.sha256(b"ent.corp.com").digest() + bytes([0x01]) + struct.pack(">I", 4)
cli_d = json.dumps({{"type": "webauthn.get", "challenge": chal, "origin": "https://ent.corp.com"}}).encode()
sig = priv_ec.sign(auth_d + hashlib.sha256(cli_d).digest(), ec.ECDSA(hashes.SHA256()))
assert c.post("/sec/api/webauthn/assertion/verify/", json.dumps({{"credential_id": cid, "email": "dr.verma@ent.com", "response": {{"authenticatorData": bytes_to_base64url(auth_d), "clientDataJSON": bytes_to_base64url(cli_d), "signature": bytes_to_base64url(sig)}}}}), content_type="application/json", HTTP_HOST="ent.corp.com", HTTP_ORIGIN="https://ent.corp.com").status_code == 200
print("[PASS] 2. osivault.auth + osivault.tokens full ceremony & JWKS verified")

# 3) osivault.sign envelope signing & verification
sig_env = sign_env(json.dumps({{"record": "REC-01", "approved_by": "dr.verma@ent.com"}}), key=priv, alg="Ed25519", key_id="ent-ed25519-v1")
assert verify_env(sig_env, public_key=priv.public_key()).key_id == "ent-ed25519-v1"
print("[PASS] 3. osivault.sign Ed25519 envelope verified")

# 4) osivault.sftp encrypted vault + in-memory EDI search
raw_edi = Path({str(vault_dir / 'claim_834.edi')!r}).read_bytes()
assert raw_edi[:4] == b"OSIV"
sftp_key = resolve_encryption_key()
matches, stats = EDISearchEngine.search_vault(str(Path({str(vault_dir)!r})), "member_name", "VERMA", sftp_key)
assert stats["total_files_scanned"] >= 1 and len(matches) == 1
print("[PASS] 4. osivault.sftp OSIV vault & EDI search verified")

# 5) osivault.audit UUID ledger + checkpoint across all clinical & auth events
rep = verify_chain(EnterpriseAuditLog)
assert rep.is_intact and rep.total_count >= 4
cp = checkpoint(EnterpriseAuditLog)
assert verify_checkpoint(cp, EnterpriseAuditLog).is_valid
print(f"[PASS] 5. osivault.audit UUID ledger & checkpoint intact ({{rep.total_count}} events)")

# 6) osivault.watch compliance report
w = watch.report()
assert w["is_compliant"] is True and w["violations_count"] == 0
print("[PASS] 6. osivault.watch production compliance report COMPLIANT")
"""
        res = subprocess.run([sys.executable, "-c", probe], cwd=str(proj_dir), env=env, capture_output=True, text=True, timeout=45)
        print(res.stdout.strip())
        if res.returncode != 0:
            print("STDERR:", res.stderr)
            sys.exit(1)

        print("\n=== FULL-STACK ALL 7 MODULES INTEGRATION TESTING PASSED 100%! ===")
    finally:
        shutil.rmtree(pkg_dir, ignore_errors=True)
        shutil.rmtree(proj_dir, ignore_errors=True)


if __name__ == "__main__":
    run()
