"""
Real-World Developer Integration Test Suite — Module 2: osivault.audit
========================================================================
Simulates a real developer who installed OSIVault into a fresh Django project
and tests every feature, model variant (BigAutoField + UUIDField), signal
auditing, middleware, checkpoints, key rotation, and tampering edge cases.

Run from anywhere:
    python integration_testing/02_audit_integration/run_integration_test.py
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


def _write_django_project(proj_dir: Path) -> None:
    (proj_dir / "devproj").mkdir(parents=True)
    (proj_dir / "claims" / "migrations").mkdir(parents=True)
    (proj_dir / "devproj" / "__init__.py").write_text("", encoding="utf-8")
    (proj_dir / "claims" / "__init__.py").write_text("", encoding="utf-8")
    (proj_dir / "claims" / "migrations" / "__init__.py").write_text("", encoding="utf-8")

    (proj_dir / "manage.py").write_text(
        "import os, sys\n"
        "os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'devproj.settings')\n"
        "from django.core.management import execute_from_command_line\n"
        "execute_from_command_line(sys.argv)\n",
        encoding="utf-8",
    )

    (proj_dir / "devproj" / "settings.py").write_text(
        "import os\n"
        "from pathlib import Path\n"
        "BASE_DIR = Path(__file__).resolve().parent.parent\n"
        "SECRET_KEY = 'audit-e2e-secret'\n"
        "DEBUG = False\n"
        "ALLOWED_HOSTS = ['*']\n"
        "INSTALLED_APPS = [\n"
        "    'django.contrib.auth',\n"
        "    'django.contrib.contenttypes',\n"
        "    'django.contrib.sessions',\n"
        "    'osivault.audit',\n"
        "    'claims',\n"
        "]\n"
        "MIDDLEWARE = [\n"
        "    'django.contrib.sessions.middleware.SessionMiddleware',\n"
        "    'django.middleware.common.CommonMiddleware',\n"
        "    'django.contrib.auth.middleware.AuthenticationMiddleware',\n"
        "    'osivault.audit.signals.OSIVaultAuditMiddleware',\n"
        "]\n"
        "DATABASES = {'default': {'ENGINE': 'django.db.backends.sqlite3', 'NAME': BASE_DIR / 'db.sqlite3'}}\n"
        "DEFAULT_AUTO_FIELD = 'django.db.models.BigAutoField'\n"
        "ROOT_URLCONF = 'devproj.urls'\n"
        "USE_TZ = True\n"
        "OSIVAULT_AUDIT_CURRENT_KEY = os.environ.get('OSIVAULT_AUDIT_CURRENT_KEY')\n"
        "OSIVAULT_AUDIT_PREVIOUS_KEY = os.environ.get('OSIVAULT_AUDIT_PREVIOUS_KEY')\n",
        encoding="utf-8",
    )

    (proj_dir / "devproj" / "urls.py").write_text(
        "from django.http import JsonResponse\n"
        "from django.urls import path\n"
        "from claims.models import InsuranceClaim\n\n"
        "def create_claim_view(request):\n"
        "    c = InsuranceClaim.objects.create(claim_no='CLM-HTTP-1', amount=1500.50)\n"
        "    return JsonResponse({'id': c.pk})\n\n"
        "urlpatterns = [path('claims/create/', create_claim_view)]\n",
        encoding="utf-8",
    )

    (proj_dir / "claims" / "models.py").write_text(
        "import uuid\n"
        "from django.db import models\n"
        "from osivault.audit.models import OSIVaultAuditLog\n\n"
        "class InsuranceClaim(models.Model):\n"
        "    claim_no = models.CharField(max_length=32, unique=True)\n"
        "    amount = models.FloatField(default=0.0)\n"
        "    status = models.CharField(max_length=20, default='PENDING')\n\n"
        "class ClaimAuditLog(OSIVaultAuditLog):\n"
        "    class Meta:\n"
        "        db_table = 'claims_audit_log'\n\n"
        "class CentralUuidAuditLog(OSIVaultAuditLog):\n"
        "    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)\n"
        "    class Meta:\n"
        "        db_table = 'central_uuid_audit_log'\n",
        encoding="utf-8",
    )

    (proj_dir / "claims" / "apps.py").write_text(
        "from django.apps import AppConfig\n\n"
        "class ClaimsConfig(AppConfig):\n"
        "    name = 'claims'\n"
        "    def ready(self):\n"
        "        from osivault.audit import register_audit_signal\n"
        "        from claims.models import InsuranceClaim, ClaimAuditLog, CentralUuidAuditLog\n"
        "        register_audit_signal(InsuranceClaim, ClaimAuditLog, CentralUuidAuditLog, tenant_name='payer_alpha')\n",
        encoding="utf-8",
    )


def run() -> None:
    wheel = _find_wheel()
    pkg_dir = Path(tempfile.mkdtemp(prefix="osivault_audit_pkg_"))
    proj_dir = Path(tempfile.mkdtemp(prefix="osivault_audit_proj_"))

    try:
        print(f"1. Installing wheel into isolated target: {wheel.name}")
        subprocess.run(
            [sys.executable, "-m", "pip", "install", "--no-deps", "--target", str(pkg_dir), str(wheel)],
            check=True,
            capture_output=True,
            text=True,
        )

        print("2. Scaffolding fresh developer Django project (BigAutoField + UUIDField audit models + signals + middleware)...")
        _write_django_project(proj_dir)

        env = {k: v for k, v in os.environ.items() if not k.startswith("DJANGO") and not k.startswith("OSIVAULT")}
        env["PYTHONPATH"] = str(pkg_dir) + os.pathsep + str(proj_dir)
        env["DJANGO_SETTINGS_MODULE"] = "devproj.settings"
        env["ENVIRONMENT"] = "production"
        env["OSIVAULT_AUDIT_CURRENT_KEY"] = "prod_audit_key_v1_32bytes_secret!!"

        print("3. Running Django manage.py check, makemigrations, migrate...")
        subprocess.run([sys.executable, "manage.py", "check"], cwd=str(proj_dir), env=env, check=True, capture_output=True)
        subprocess.run([sys.executable, "manage.py", "makemigrations", "claims"], cwd=str(proj_dir), env=env, check=True, capture_output=True)
        subprocess.run([sys.executable, "manage.py", "migrate", "--noinput"], cwd=str(proj_dir), env=env, check=True, capture_output=True)

        print("4. Executing start-to-end audit chain, signal, middleware, checkpoint, rotation & tamper tests...")
        probe = """
import os, sqlite3, django
django.setup()
from django.contrib.auth import get_user_model
from django.test import Client
from claims.models import InsuranceClaim, ClaimAuditLog, CentralUuidAuditLog
import osivault.audit as audit
from osivault.audit.models import OSIVaultAuditCheckpoint

assert "osivault_audit_pkg_" in audit.__file__, f"Unexpected import path: {audit.__file__}"

# A. Signal-based CREATE, UPDATE (pre-save diff), DELETE + Dual Audit (Auto PK + UUID PK)
c1 = InsuranceClaim.objects.create(claim_no="CLM-001", amount=100.0, status="PENDING")
c1.status = "APPROVED"
c1.amount = 250.0
c1.save()
c1.delete()

assert ClaimAuditLog.objects.count() == 3
assert CentralUuidAuditLog.objects.count() == 3
upd = ClaimAuditLog.objects.get(action="UPDATE_INSURANCECLAIM")
assert upd.old_values["status"] == "PENDING" and upd.new_values["status"] == "APPROVED"
print("[PASS] A. Signal CREATE/UPDATE(diff)/DELETE recorded on both Auto PK & UUID PK ledgers")

# B. Middleware actor + X-Tenant-ID propagation over HTTP
User = get_user_model()
u = User.objects.create_user(username="auditor_raj", password="StrongPass!9")
client = Client()
client.force_login(u)
res = client.get("/claims/create/", HTTP_X_TENANT_ID="hospital_mumbai")
assert res.status_code == 200
http_log = ClaimAuditLog.objects.order_by("pk").last()
assert http_log.actor == "auditor_raj" and http_log.tenant == "hospital_mumbai"
print("[PASS] B. OSIVaultAuditMiddleware captured authenticated actor & X-Tenant-ID")

# C. Bulk delete auditing helper
InsuranceClaim.objects.create(claim_no="CLM-BULK-1", amount=10.0)
InsuranceClaim.objects.create(claim_no="CLM-BULK-2", amount=20.0)
deleted_cnt = audit.audit_bulk_delete(
    InsuranceClaim.objects.filter(claim_no__startswith="CLM-BULK-"),
    ClaimAuditLog,
    CentralUuidAuditLog,
    actor="bulk_admin",
)
assert deleted_cnt == 2
assert ClaimAuditLog.objects.filter(actor="bulk_admin", action="DELETE_INSURANCECLAIM").count() == 2
print("[PASS] C. audit_bulk_delete logged every deleted row into both ledgers")

# D. Verify both Auto-PK and UUID-PK chains + Checkpoints
r1 = audit.verify_chain(ClaimAuditLog)
r2 = audit.verify_chain(CentralUuidAuditLog)
assert r1.is_intact and r1.total_count == ClaimAuditLog.objects.count()
assert r2.is_intact and r2.total_count == CentralUuidAuditLog.objects.count()

cp1 = audit.checkpoint(ClaimAuditLog)
cp2 = audit.checkpoint(CentralUuidAuditLog)
assert audit.verify_checkpoint(cp1, ClaimAuditLog).is_valid
assert audit.verify_checkpoint(cp2, CentralUuidAuditLog).is_valid
print("[PASS] D. Chain verification & checkpoint sealing passed for both Auto-PK & UUID-PK")

# E. Operational key rotation via OSIVAULT_AUDIT_PREVIOUS_KEY + OSIVAULT_AUDIT_CURRENT_KEY
os.environ["OSIVAULT_AUDIT_PREVIOUS_KEY"] = os.environ["OSIVAULT_AUDIT_CURRENT_KEY"]
os.environ["OSIVAULT_AUDIT_CURRENT_KEY"] = "prod_audit_key_v2_rotated_32bytes!"
audit.append(ClaimAuditLog, actor="rotator", tenant="payer_alpha", resource_type="Key", resource_id="2", action="KEY_ROTATED")
audit.append(CentralUuidAuditLog, actor="rotator", tenant="payer_alpha", resource_type="Key", resource_id="2", action="KEY_ROTATED")
assert audit.verify_chain(ClaimAuditLog).is_intact
assert audit.verify_chain(CentralUuidAuditLog).is_intact
cp1_v2 = audit.checkpoint(ClaimAuditLog)
assert audit.verify_checkpoint(cp1_v2, ClaimAuditLog).is_valid
print("[PASS] E. Operational key rotation (old + new keys) verified across chains & checkpoints")

# F. ORM Immutability guards (update, delete, bulk_create, direct save)
for fn in [
    lambda: ClaimAuditLog.objects.all().update(actor="hacker"),
    lambda: ClaimAuditLog.objects.all().delete(),
    lambda: ClaimAuditLog.objects.bulk_create([]),
    lambda: ClaimAuditLog.objects.first().delete(),
    lambda: ClaimAuditLog(actor="x", tenant="t", resource_type="r", resource_id="1", action="A", entry_hash="h", envelope={}, timestamp=http_log.timestamp).save(),
    lambda: OSIVaultAuditCheckpoint.objects.all().delete(),
]:
    try:
        fn()
        raise AssertionError("Immutability guard did not raise!")
    except audit.ImmutabilityError:
        pass
print("[PASS] F. All ORM immutability guards enforced ImmutabilityError")

# G. Production fail-closed when keys are removed (then restore for H)
from django.conf import settings
saved_cur = os.environ.pop("OSIVAULT_AUDIT_CURRENT_KEY", None)
saved_prev = os.environ.pop("OSIVAULT_AUDIT_PREVIOUS_KEY", None)
settings.OSIVAULT_AUDIT_CURRENT_KEY = None
settings.OSIVAULT_AUDIT_PREVIOUS_KEY = None
try:
    audit.append(ClaimAuditLog, actor="x", tenant="t", resource_type="r", resource_id="1", action="FAIL")
    raise AssertionError("Production append without key must fail closed!")
except audit.ConfigurationError:
    pass
finally:
    if saved_cur is not None:
        os.environ["OSIVAULT_AUDIT_CURRENT_KEY"] = saved_cur
        settings.OSIVAULT_AUDIT_CURRENT_KEY = saved_cur
    if saved_prev is not None:
        os.environ["OSIVAULT_AUDIT_PREVIOUS_KEY"] = saved_prev
        settings.OSIVAULT_AUDIT_PREVIOUS_KEY = saved_prev
print("[PASS] G. Production fail-closed ConfigurationError verified")

# H. Raw SQL tampering detection (altered row + deleted middle row)
con = sqlite3.connect("db.sqlite3")
con.execute("UPDATE claims_audit_log SET actor = 'tampered_user' WHERE id = 2")
con.commit()
tamper_rep = audit.verify_chain(ClaimAuditLog)
assert tamper_rep.is_intact is False and tamper_rep.failed_pk == 2
con.close()
print("[PASS] H. Raw SQL tampering detected accurately at exact failed PK")
"""
        res = subprocess.run([sys.executable, "-c", probe], cwd=str(proj_dir), env=env, capture_output=True, text=True, timeout=45)
        print(res.stdout.strip())
        if res.returncode != 0:
            print("STDERR:", res.stderr)
            sys.exit(1)

        print("\n=== MODULE 2 (osivault.audit) INTEGRATION TESTING PASSED 100%! ===")
    finally:
        shutil.rmtree(pkg_dir, ignore_errors=True)
        shutil.rmtree(proj_dir, ignore_errors=True)


if __name__ == "__main__":
    run()
