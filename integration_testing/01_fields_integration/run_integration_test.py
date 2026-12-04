"""
Real-World Developer Integration Test Suite — Module 1: osivault.fields
=========================================================================
Simulates a real developer who installed OSIVault into a fresh Django project
and tests every feature, Django integration point, and security edge case start-to-end.

Run from anywhere:
    python integration_testing/01_fields_integration/run_integration_test.py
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
    (proj_dir / "developer_app").mkdir(parents=True)
    (proj_dir / "patient_portal" / "migrations").mkdir(parents=True)
    (proj_dir / "developer_app" / "__init__.py").write_text("", encoding="utf-8")
    (proj_dir / "patient_portal" / "__init__.py").write_text("", encoding="utf-8")
    (proj_dir / "patient_portal" / "migrations" / "__init__.py").write_text("", encoding="utf-8")

    (proj_dir / "manage.py").write_text(
        "import os, sys\n"
        "os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'developer_app.settings')\n"
        "from django.core.management import execute_from_command_line\n"
        "execute_from_command_line(sys.argv)\n",
        encoding="utf-8",
    )

    (proj_dir / "developer_app" / "settings.py").write_text(
        "import os\n"
        "from pathlib import Path\n"
        "BASE_DIR = Path(__file__).resolve().parent.parent\n"
        "SECRET_KEY = 'dev-integration-secret-key'\n"
        "DEBUG = False\n"
        "ALLOWED_HOSTS = ['*']\n"
        "INSTALLED_APPS = [\n"
        "    'django.contrib.contenttypes',\n"
        "    'patient_portal',\n"
        "]\n"
        "DATABASES = {'default': {'ENGINE': 'django.db.backends.sqlite3', 'NAME': BASE_DIR / 'db.sqlite3'}}\n"
        "DEFAULT_AUTO_FIELD = 'django.db.models.BigAutoField'\n"
        "ROOT_URLCONF = 'developer_app.urls'\n"
        "OSIVAULT_FIELD_KEY = os.environ.get('OSIVAULT_FIELD_KEY')\n"
        "OSIVAULT_SEARCH_SALT = os.environ.get('OSIVAULT_SEARCH_SALT')\n",
        encoding="utf-8",
    )

    (proj_dir / "developer_app" / "urls.py").write_text("urlpatterns = []\n", encoding="utf-8")

    (proj_dir / "patient_portal" / "models.py").write_text(
        "from django.db import models\n"
        "from osivault.fields import EncryptedCharField, EncryptedTextField, EncryptedJSONField, SearchHash\n\n"
        "class PatientRecord(models.Model):\n"
        "    patient_id = models.CharField(max_length=32, unique=True)\n"
        "    ssn = EncryptedCharField(max_length=255, context='patient:ssn', search_hash=True, null=True, blank=True)\n"
        "    ssn_hash = models.CharField(max_length=64, db_index=True, blank=True, default='')\n"
        "    clinical_notes = EncryptedTextField(context='patient:notes', blank=True, default='')\n"
        "    metadata = EncryptedJSONField(context='patient:meta', null=True, blank=True)\n\n"
        "    def save(self, *args, **kwargs):\n"
        "        self.ssn_hash = SearchHash(self.ssn) if self.ssn else ''\n"
        "        super().save(*args, **kwargs)\n",
        encoding="utf-8",
    )


def run() -> None:
    wheel = _find_wheel()
    pkg_dir = Path(tempfile.mkdtemp(prefix="osivault_fields_pkg_"))
    proj_dir = Path(tempfile.mkdtemp(prefix="osivault_fields_proj_"))

    try:
        print(f"1. Installing wheel into isolated target: {wheel.name}")
        subprocess.run(
            [sys.executable, "-m", "pip", "install", "--no-deps", "--target", str(pkg_dir), str(wheel)],
            check=True,
            capture_output=True,
            text=True,
        )

        print("2. Scaffolding fresh developer Django project...")
        _write_django_project(proj_dir)

        env = {k: v for k, v in os.environ.items() if not k.startswith("DJANGO") and not k.startswith("OSIVAULT")}
        env["PYTHONPATH"] = str(pkg_dir) + os.pathsep + str(proj_dir)
        env["DJANGO_SETTINGS_MODULE"] = "developer_app.settings"
        env["ENVIRONMENT"] = "production"
        env["OSIVAULT_FIELD_KEY"] = "hex:" + ("4a" * 32)
        env["OSIVAULT_SEARCH_SALT"] = "dev_portal_prod_salt_2026"

        print("3. Running Django manage.py check, makemigrations, migrate...")
        subprocess.run([sys.executable, "manage.py", "check"], cwd=str(proj_dir), env=env, check=True, capture_output=True)
        subprocess.run([sys.executable, "manage.py", "makemigrations", "patient_portal"], cwd=str(proj_dir), env=env, check=True, capture_output=True)
        mig_code = (proj_dir / "patient_portal" / "migrations" / "0001_initial.py").read_text(encoding="utf-8")
        assert "context='patient:ssn'" in mig_code or 'context="patient:ssn"' in mig_code
        assert "search_hash=True" in mig_code
        subprocess.run([sys.executable, "manage.py", "migrate", "--noinput"], cwd=str(proj_dir), env=env, check=True, capture_output=True)

        print("4. Executing start-to-end functional, ORM, Form, Crypto & Security edge-case suite...")
        probe = """
import base64, os, sqlite3, django
django.setup()
from django import forms
from patient_portal.models import PatientRecord
from osivault.fields import (
    SearchHash,
    encrypt,
    decrypt,
    rotate_dek,
    FieldEncryptionError,
    LocalKeyringProvider,
)

# Verify we imported from isolated pkg_dir, NOT repo root!
import osivault.fields as _fmod
assert "osivault_fields_pkg_" in _fmod.__file__, f"Unexpected import path: {_fmod.__file__}"

# A. ORM Create + Auto-Encrypt + Auto-SearchHash + Unicode + Nested JSON
rec = PatientRecord.objects.create(
    patient_id="PAT-9001",
    ssn="999-11-2222",
    clinical_notes="मरीज की स्थिति स्थिर है 🔐 / 日本語テスト",
    metadata={"allergies": ["Sulfa", "Penicillin"], "visits": [1, 2, 3], "active": True},
)
rec.refresh_from_db()
assert rec.ssn == "999-11-2222"
assert rec.clinical_notes == "मरीज की स्थिति स्थिर है 🔐 / 日本語テスト"
assert rec.metadata == {"allergies": ["Sulfa", "Penicillin"], "visits": [1, 2, 3], "active": True}
print("[PASS] A. ORM create, refresh_from_db, Unicode & nested JSON roundtrip")

# B. Raw SQLite DB inspection (zero plaintext leakage)
con = sqlite3.connect("db.sqlite3")
raw_ssn, raw_hash, raw_notes, raw_meta = con.execute(
    "SELECT ssn, ssn_hash, clinical_notes, metadata FROM patient_portal_patientrecord WHERE patient_id='PAT-9001'"
).fetchone()
assert raw_ssn.startswith("OSV1$AES-256-GCM$") and "999-11-2222" not in raw_ssn
assert raw_notes.startswith("OSV1$AES-256-GCM$") and "मरीज" not in raw_notes
assert raw_meta.startswith("OSV1$AES-256-GCM$") and "Sulfa" not in raw_meta
assert len(raw_hash) == 64 and raw_hash == SearchHash("999-11-2222")
print("[PASS] B. Raw SQLite inspection confirms zero plaintext stored")

# C. Blind-index query & case sensitivity
assert PatientRecord.objects.get(ssn_hash=SearchHash("999-11-2222")).id == rec.id
assert SearchHash("Alice@Corp.com") != SearchHash("alice@corp.com")
print("[PASS] C. Blind-index SearchHash lookup & case-sensitivity")

# D. Null, Empty String, and 1MB large payload
rec_null = PatientRecord.objects.create(patient_id="PAT-NULL", ssn=None, clinical_notes="", metadata=None)
fetched_null = PatientRecord.objects.get(patient_id="PAT-NULL")
assert fetched_null.ssn is None and fetched_null.clinical_notes == "" and fetched_null.metadata is None
big = "X" * (1024 * 1024)
rec_big = PatientRecord.objects.create(patient_id="PAT-BIG", clinical_notes=big)
assert PatientRecord.objects.get(patient_id="PAT-BIG").clinical_notes == big
print("[PASS] D. Null, empty string, and 1MB payload roundtrip")

# E. ModelForm widget + full_clean + save
class PatientForm(forms.ModelForm):
    class Meta:
        model = PatientRecord
        fields = ["patient_id", "ssn", "clinical_notes"]

form = PatientForm(data={"patient_id": "PAT-FORM", "ssn": "111-22-3333", "clinical_notes": "Form note"})
assert isinstance(form.fields["ssn"].widget, forms.TextInput)
assert isinstance(form.fields["clinical_notes"].widget, forms.Textarea)
assert form.is_valid(), form.errors
saved = form.save()
assert PatientRecord.objects.get(id=saved.id).ssn == "111-22-3333"
print("[PASS] E. ModelForm validation, widgets & save")

# F. Tamper detection: cross-context swap, bit-flip, disallowed algorithm header
con.execute("UPDATE patient_portal_patientrecord SET ssn = ? WHERE patient_id = 'PAT-NULL'", (raw_notes,))
con.commit()
try:
    PatientRecord.objects.get(patient_id="PAT-NULL")
    raise AssertionError("Cross-context swap must fail!")
except FieldEncryptionError:
    pass

con.execute("UPDATE patient_portal_patientrecord SET ssn = ? WHERE patient_id = 'PAT-NULL'", ("OSV1$DES$default$bad",))
con.commit()
try:
    PatientRecord.objects.get(patient_id="PAT-NULL")
    raise AssertionError("Disallowed algorithm must fail!")
except FieldEncryptionError:
    pass
con.close()
print("[PASS] F. Cross-context AAD swap & disallowed algorithm tamper detection")

# G. Key formats (hex:, strict base64, malformed hex: rejection) + rotate_dek
b64_key = base64.b64encode(os.urandom(32)).decode("ascii")
assert len(LocalKeyringProvider(explicit_key=b64_key).get_master_key()) == 32
for bad_hex in ["hex:1234", "hex:" + ("g" * 64)]:
    try:
        LocalKeyringProvider(explicit_key=bad_hex).get_master_key()
        raise AssertionError(f"Should reject malformed key: {bad_hex}")
    except ValueError:
        pass

new_hex = "hex:" + ("9f" * 32)
rotated = rotate_dek(raw_ssn, new_key=new_hex, context="patient:ssn")
assert decrypt(rotated, key=new_hex, context="patient:ssn") == "999-11-2222"
print("[PASS] G. Key format validation & DEK key rotation")

# H. Production fail-closed checks (missing OSIVAULT_FIELD_KEY or OSIVAULT_SEARCH_SALT)
from django.conf import settings
del os.environ["OSIVAULT_FIELD_KEY"]
settings.OSIVAULT_FIELD_KEY = None
try:
    encrypt("should-fail")
    raise AssertionError("Missing OSIVAULT_FIELD_KEY in production must fail!")
except ValueError:
    pass

del os.environ["OSIVAULT_SEARCH_SALT"]
settings.OSIVAULT_SEARCH_SALT = None
try:
    SearchHash("should-fail")
    raise AssertionError("Missing OSIVAULT_SEARCH_SALT in production must fail!")
except ValueError:
    pass
print("[PASS] H. Production fail-closed guards verified")
"""
        res = subprocess.run([sys.executable, "-c", probe], cwd=str(proj_dir), env=env, capture_output=True, text=True, timeout=45)
        print(res.stdout.strip())
        if res.returncode != 0:
            print("STDERR:", res.stderr)
            sys.exit(1)

        print("\n=== MODULE 1 (osivault.fields) INTEGRATION TESTING PASSED 100%! ===")
    finally:
        shutil.rmtree(pkg_dir, ignore_errors=True)
        shutil.rmtree(proj_dir, ignore_errors=True)


if __name__ == "__main__":
    run()
