"""
Real-World Developer Integration Test Suite — Module 3: osivault.auth
=======================================================================
Simulates a real developer integrating osivault.auth into a fresh Django
project with an email-only custom AUTH_USER_MODEL (UUID PK), custom URL prefix,
and OSIVAULT_AUTH_AUDIT_MODEL audit integration.

Run from anywhere:
    python integration_testing/03_auth_integration/run_integration_test.py
"""

from __future__ import annotations

import glob
import os
import shutil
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


def _write_django_project(proj_dir: Path, ed25519_pem: str) -> None:
    (proj_dir / "authproj").mkdir(parents=True)
    (proj_dir / "accounts" / "migrations").mkdir(parents=True)
    (proj_dir / "authproj" / "__init__.py").write_text("", encoding="utf-8")
    (proj_dir / "accounts" / "__init__.py").write_text("", encoding="utf-8")
    (proj_dir / "accounts" / "migrations" / "__init__.py").write_text("", encoding="utf-8")

    (proj_dir / "manage.py").write_text(
        "import os, sys\n"
        "os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'authproj.settings')\n"
        "from django.core.management import execute_from_command_line\n"
        "execute_from_command_line(sys.argv)\n",
        encoding="utf-8",
    )

    (proj_dir / "authproj" / "settings.py").write_text(
        "import os\n"
        "from pathlib import Path\n"
        "BASE_DIR = Path(__file__).resolve().parent.parent\n"
        "SECRET_KEY = 'auth-e2e-secret'\n"
        "DEBUG = False\n"
        "ALLOWED_HOSTS = ['*']\n"
        "AUTH_USER_MODEL = 'accounts.EmailUser'\n"
        "INSTALLED_APPS = [\n"
        "    'django.contrib.auth',\n"
        "    'django.contrib.contenttypes',\n"
        "    'django.contrib.sessions',\n"
        "    'osivault.audit',\n"
        "    'osivault.auth',\n"
        "    'accounts',\n"
        "]\n"
        "MIDDLEWARE = [\n"
        "    'django.contrib.sessions.middleware.SessionMiddleware',\n"
        "    'django.middleware.common.CommonMiddleware',\n"
        "    'django.middleware.csrf.CsrfViewMiddleware',\n"
        "    'django.contrib.auth.middleware.AuthenticationMiddleware',\n"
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
        "ROOT_URLCONF = 'authproj.urls'\n"
        "EMAIL_BACKEND = 'django.core.mail.backends.locmem.EmailBackend'\n"
        "USE_TZ = True\n"
        "OSIVAULT_AUDIT_CURRENT_KEY = 'auth_audit_current_32bytes_secret!'\n"
        "OSIVAULT_AUTH_AUDIT_MODEL = 'accounts.AuthAuditLog'\n"
        f"OSIVAULT_TOKEN_PRIVATE_KEY = {ed25519_pem!r}\n",
        encoding="utf-8",
    )

    (proj_dir / "authproj" / "urls.py").write_text(
        "from django.urls import path, include\n"
        "urlpatterns = [path('sec/', include('osivault.auth.urls'))]\n",
        encoding="utf-8",
    )

    (proj_dir / "accounts" / "models.py").write_text(
        "import uuid\n"
        "from django.contrib.auth.models import AbstractBaseUser, BaseUserManager\n"
        "from django.db import models\n"
        "from osivault.audit.models import OSIVaultAuditLog\n\n"
        "class EmailUserManager(BaseUserManager):\n"
        "    def create_user(self, email, password=None, **extra):\n"
        "        u = self.model(email=self.normalize_email(email), **extra)\n"
        "        u.set_password(password)\n"
        "        u.save(using=self._db)\n"
        "        return u\n\n"
        "class EmailUser(AbstractBaseUser):\n"
        "    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)\n"
        "    email = models.EmailField(unique=True)\n"
        "    is_active = models.BooleanField(default=True)\n"
        "    USERNAME_FIELD = 'email'\n"
        "    objects = EmailUserManager()\n\n"
        "class AuthAuditLog(OSIVaultAuditLog):\n"
        "    class Meta:\n"
        "        db_table = 'accounts_auth_audit_log'\n",
        encoding="utf-8",
    )


def run() -> None:
    wheel = _find_wheel()
    pkg_dir = Path(tempfile.mkdtemp(prefix="osivault_auth_pkg_"))
    proj_dir = Path(tempfile.mkdtemp(prefix="osivault_auth_proj_"))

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

        print("2. Scaffolding fresh developer Django project (Email-only UUID User + /sec/ URL prefix)...")
        _write_django_project(proj_dir, ed_pem)

        env = {k: v for k, v in os.environ.items() if not k.startswith("DJANGO") and not k.startswith("OSIVAULT")}
        env["PYTHONPATH"] = str(pkg_dir) + os.pathsep + str(proj_dir)
        env["DJANGO_SETTINGS_MODULE"] = "authproj.settings"
        env["ENVIRONMENT"] = "production"

        print("3. Running Django manage.py check, makemigrations, migrate...")
        subprocess.run([sys.executable, "manage.py", "check"], cwd=str(proj_dir), env=env, check=True, capture_output=True)
        subprocess.run([sys.executable, "manage.py", "makemigrations", "accounts"], cwd=str(proj_dir), env=env, check=True, capture_output=True)
        subprocess.run([sys.executable, "manage.py", "migrate", "--noinput"], cwd=str(proj_dir), env=env, check=True, capture_output=True)

        print("4. Executing start-to-end Auth, OTP, TOTP, WebAuthn, Recovery Codes, UI & Audit checks...")
        probe = """
import hashlib, json, struct, django, pyotp
django.setup()
from django.core import mail
from django.contrib.auth import get_user_model
from django.test import Client
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes
from webauthn.helpers import bytes_to_base64url
import osivault.auth as _amod
from osivault.auth.models import UserWebAuthnKey, UserRecoveryCode
from osivault.tokens import verify as verify_jwt
from osivault.audit import verify_chain
from accounts.models import AuthAuditLog

assert "osivault_auth_pkg_" in _amod.__file__, f"Unexpected import path: {_amod.__file__}"

User = get_user_model()
c = Client()

# A. Production Email OTP privacy + registration + Ed25519 JWT
r_send = c.post(
    "/sec/api/email-otp/send/",
    json.dumps({"email": "devlead@company.com", "purpose": "REGISTRATION"}),
    content_type="application/json",
)
assert r_send.status_code == 200
assert "otp_code" not in r_send.json(), "Production must NOT expose otp_code in JSON response!"
otp_code = [tok for tok in mail.outbox[-1].body.split() if len(tok) == 6 and tok.isdigit()][0]

r_reg = c.post(
    "/sec/api/user/register/",
    json.dumps({"email": "devlead@company.com", "password": "VeryStrongPassword!9", "otp_code": otp_code}),
    content_type="application/json",
)
assert r_reg.status_code == 201 and r_reg.json()["user"]["email_verified"] is True
claims = verify_jwt(r_reg.json()["token"])
assert claims["sub"] == "devlead@company.com"
print("[PASS] A. Production Email OTP privacy, registration & Ed25519 JWT verified")

# B. Built-in Portals & Templates (redirect when logged out, render cleanly when logged in)
c_anon = Client()
assert c_anon.get("/sec/portal/").status_code == 200
assert c_anon.get("/sec/setup/").status_code == 302
adm_html = c_anon.get("/sec/admin-login/").content.decode("utf-8")
assert "/sec/api/user/login/" in adm_html and "/api/auth/login/" not in adm_html

setup_html = c.get("/sec/setup/").content.decode("utf-8")
assert "devlead@company.com" in setup_html and "api.qrserver.com" not in setup_html
print("[PASS] B. Portals, dynamic URL routing, EmailUser template & offline QR verified")

# C. TOTP Setup + Offline PNG QR + Monotonic Replay Guard
totp_setup = c.post("/sec/api/totp/setup/").json()
assert totp_setup["qr_code_base64"].startswith("data:image/png;base64,")
code = pyotp.TOTP(totp_setup["secret"]).now()
v1 = c.post("/sec/api/totp/verify/", json.dumps({"code": code}), content_type="application/json")
assert v1.status_code == 200 and v1.json()["status"] == "success"
v_replay = c.post("/sec/api/totp/verify/", json.dumps({"code": code}), content_type="application/json")
assert v_replay.status_code == 400
print("[PASS] C. TOTP offline QR, verification & monotonic replay guard verified")

# D. Break-Glass Recovery Codes (SHA-256 hashed, single-use, exhausted reject)
rc_gen = c.post("/sec/api/recovery-codes/generate/").json()
codes = rc_gen["codes"]
assert len(codes) == 8
db_hash = UserRecoveryCode.objects.filter(user__email="devlead@company.com").first().code_hash
assert codes[0] not in db_hash and len(db_hash) == 64

rc_ok = c.post("/sec/api/recovery-codes/verify/", json.dumps({"code": codes[0]}), content_type="application/json")
assert rc_ok.status_code == 200 and rc_ok.json()["status"] == "success"
rc_reuse = c.post("/sec/api/recovery-codes/verify/", json.dumps({"code": codes[0]}), content_type="application/json")
assert rc_reuse.status_code == 400
print("[PASS] D. Break-glass recovery codes SHA-256 storage & single-use verified")

# E. Real Unmocked P-256 ECDSA WebAuthn Assertion over HTTP + Clone Counter Guard
priv_ec = ec.generate_private_key(ec.SECP256R1())
nums = priv_ec.public_key().public_numbers()
cose_key = (
    bytes([0xA5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20])
    + nums.x.to_bytes(32, "big")
    + bytes([0x22, 0x58, 0x20])
    + nums.y.to_bytes(32, "big")
)
user = User.objects.get(email="devlead@company.com")
cid = bytes_to_base64url(b"yubikey_hw_slot_01")
UserWebAuthnKey.objects.create(
    user=user,
    credential_id=cid,
    public_key=bytes_to_base64url(cose_key),
    sign_count=0,
    is_active=True,
)
c.logout()

def _run_webauthn_assertion(counter_val: int):
    opts = c.get("/sec/api/webauthn/assertion/options/?username=devlead@company.com", HTTP_HOST="auth.corp.com").json()
    chal = opts["options"]["challenge"]
    rp_id = "auth.corp.com"
    origin = "https://auth.corp.com"
    auth_data = hashlib.sha256(rp_id.encode()).digest() + bytes([0x01]) + struct.pack(">I", counter_val)
    client_data = json.dumps({"type": "webauthn.get", "challenge": chal, "origin": origin}).encode()
    sig = priv_ec.sign(auth_data + hashlib.sha256(client_data).digest(), ec.ECDSA(hashes.SHA256()))
    return c.post(
        "/sec/api/webauthn/assertion/verify/",
        json.dumps({
            "credential_id": cid,
            "email": "devlead@company.com",
            "response": {
                "authenticatorData": bytes_to_base64url(auth_data),
                "clientDataJSON": bytes_to_base64url(client_data),
                "signature": bytes_to_base64url(sig),
            },
        }),
        content_type="application/json",
        HTTP_HOST="auth.corp.com",
        HTTP_ORIGIN="https://auth.corp.com",
    )

res_ok = _run_webauthn_assertion(5)
assert res_ok.status_code == 200 and res_ok.json()["sign_count"] == 5
res_clone = _run_webauthn_assertion(2)
assert res_clone.status_code in (400, 401, 403), f"Clone counter downgrade should fail: {res_clone.status_code}"
print("[PASS] E. Real P-256 ECDSA WebAuthn assertion & clone counter protection verified")

# F. Linked OSIVAULT_AUTH_AUDIT_MODEL Chain Integrity
audit_rep = verify_chain(AuthAuditLog)
assert audit_rep.is_intact and audit_rep.total_count >= 1
print(f"[PASS] F. Linked AuthAuditLog intact ({audit_rep.total_count} chained auth events)")
"""
        res = subprocess.run([sys.executable, "-c", probe], cwd=str(proj_dir), env=env, capture_output=True, text=True, timeout=45)
        print(res.stdout.strip())
        if res.returncode != 0:
            print("STDERR:", res.stderr)
            sys.exit(1)

        print("\n=== MODULE 3 (osivault.auth) INTEGRATION TESTING PASSED 100%! ===")
    finally:
        shutil.rmtree(pkg_dir, ignore_errors=True)
        shutil.rmtree(proj_dir, ignore_errors=True)


if __name__ == "__main__":
    run()
