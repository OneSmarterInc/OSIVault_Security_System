"""
Detailed Real-World Developer Integration Test Suite — Module 8: osivault.pqc
===============================================================================
Simulates a real developer integrating osivault.pqc into a Django REST API
for Post-Quantum & Hybrid signatures (OSV2-PQC$) and KEM encryption (OSV2-KEM$).

Covers:
  - Stateless SLH-DSA-SHA2-128f & SLH-DSA-SHAKE-128f (10+ messages per keypair)
  - Hybrid Ed25519 + SLH-DSA dual signatures (tampering either half fails!)
  - POLICY_POST_ANTHROPIC_STRICT blocking structured-lattice ML-DSA/ML-KEM before key lookup
  - Dynamic key_resolver multi-key rotation (v1 + v2)
  - OSV2-KEM$ seal/unseal with context AAD binding, binary, empty, Unicode & 256KB payloads
  - Optional liboqs fail-closed check (HQC-128, ML-DSA-65, ML-KEM-768)

Run from anywhere:
    python integration_testing/09_pqc_integration/run_integration_test.py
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


def _write_django_project(proj_dir: Path) -> None:
    (proj_dir / "pqcproj").mkdir(parents=True)
    (proj_dir / "pqcproj" / "__init__.py").write_text("", encoding="utf-8")
    (proj_dir / "manage.py").write_text(
        "import os, sys\n"
        "os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'pqcproj.settings')\n"
        "from django.core.management import execute_from_command_line\n"
        "execute_from_command_line(sys.argv)\n",
        encoding="utf-8",
    )
    (proj_dir / "pqcproj" / "settings.py").write_text(
        "SECRET_KEY = 'pqc-e2e-secret'\n"
        "DEBUG = False\n"
        "ALLOWED_HOSTS = ['*']\n"
        "INSTALLED_APPS = ['django.contrib.contenttypes']\n"
        "ROOT_URLCONF = 'pqcproj.urls'\n",
        encoding="utf-8",
    )
    (proj_dir / "pqcproj" / "urls.py").write_text(
        "import json\n"
        "from django.http import JsonResponse\n"
        "from django.urls import path\n"
        "from osivault.pqc import (\n"
        "    POLICY_POST_ANTHROPIC_STRICT,\n"
        "    PQCError,\n"
        "    generate_kem_keypair,\n"
        "    generate_signing_keypair,\n"
        "    seal,\n"
        "    sign,\n"
        "    unseal,\n"
        "    verify,\n"
        ")\n\n"
        "SK_HYB, PK_HYB = generate_signing_keypair('HYBRID-ED25519-SLH-DSA')\n"
        "SK_KEM, PK_KEM = generate_kem_keypair('X25519-AES-256-GCM')\n\n"
        "def sign_view(request):\n"
        "    body = json.loads(request.body.decode('utf-8'))\n"
        "    env = sign(body['payload'], private_key=SK_HYB, key_id='api-hyb-v1', policy=POLICY_POST_ANTHROPIC_STRICT)\n"
        "    return JsonResponse({'envelope': env})\n\n"
        "def verify_view(request):\n"
        "    body = json.loads(request.body.decode('utf-8'))\n"
        "    try:\n"
        "        v = verify(body['envelope'], public_key=PK_HYB, policy=POLICY_POST_ANTHROPIC_STRICT)\n"
        "        return JsonResponse({'valid': True, 'alg': v.sig_alg, 'payload': v.payload.decode('utf-8')})\n"
        "    except PQCError as exc:\n"
        "        return JsonResponse({'valid': False, 'error': str(exc)}, status=400)\n\n"
        "def seal_view(request):\n"
        "    body = json.loads(request.body.decode('utf-8'))\n"
        "    sealed = seal(body['plaintext'], recipient_public_key=PK_KEM, context=body.get('context', ''))\n"
        "    return JsonResponse({'sealed': sealed})\n\n"
        "def unseal_view(request):\n"
        "    body = json.loads(request.body.decode('utf-8'))\n"
        "    try:\n"
        "        pt = unseal(body['sealed'], recipient_private_key=SK_KEM, context=body.get('context', ''))\n"
        "        return JsonResponse({'plaintext': pt.decode('utf-8')})\n"
        "    except PQCError as exc:\n"
        "        return JsonResponse({'error': str(exc)}, status=400)\n\n"
        "urlpatterns = [\n"
        "    path('api/pqc/sign/', sign_view),\n"
        "    path('api/pqc/verify/', verify_view),\n"
        "    path('api/pqc/seal/', seal_view),\n"
        "    path('api/pqc/unseal/', unseal_view),\n"
        "]\n",
        encoding="utf-8",
    )


def run() -> None:
    wheel = _find_wheel()
    pkg_dir = Path(tempfile.mkdtemp(prefix="osivault_pqc_pkg_"))
    proj_dir = Path(tempfile.mkdtemp(prefix="osivault_pqc_proj_"))

    try:
        print(f"1. Installing wheel into isolated target: {wheel.name}")
        subprocess.run(
            [sys.executable, "-m", "pip", "install", "--no-deps", "--target", str(pkg_dir), str(wheel)],
            check=True,
            capture_output=True,
            text=True,
        )

        print("2. Scaffolding fresh developer Django project with osivault.pqc HTTP APIs...")
        _write_django_project(proj_dir)

        env = {k: v for k, v in os.environ.items() if not k.startswith("DJANGO")}
        env["PYTHONPATH"] = str(pkg_dir) + os.pathsep + str(proj_dir)
        env["DJANGO_SETTINGS_MODULE"] = "pqcproj.settings"

        subprocess.run([sys.executable, "manage.py", "check"], cwd=str(proj_dir), env=env, check=True, capture_output=True)

        print("3. Executing detailed HTTP + Crypto + Tamper + Policy + KEM E2E tests...")
        probe = """
import base64, json, django
django.setup()
from django.test import Client
import osivault.pqc as pqc
from osivault.pqc import (
    POLICY_HASH_BASED_PQC,
    POLICY_POST_ANTHROPIC_STRICT,
    PQCAlgorithmError,
    PQCBackendUnavailableError,
    PQCVerificationError,
    generate_kem_keypair,
    generate_signing_keypair,
    seal,
    sign,
    unseal,
    verify,
)

assert "osivault_pqc_pkg_" in pqc.__file__, f"Unexpected import path: {pqc.__file__}"

c = Client()

# A. HTTP Hybrid Sign & Verify under POLICY_POST_ANTHROPIC_STRICT
r_sign = c.post("/api/pqc/sign/", json.dumps({"payload": "Treasury Payout #8812 🔐"}), content_type="application/json")
assert r_sign.status_code == 200
env_str = r_sign.json()["envelope"]
assert env_str.startswith("OSV2-PQC$HYBRID-ED25519-SLH-DSA$api-hyb-v1$")

r_ver = c.post("/api/pqc/verify/", json.dumps({"envelope": env_str}), content_type="application/json")
assert r_ver.status_code == 200 and r_ver.json()["payload"] == "Treasury Payout #8812 🔐"
print("[PASS] A. HTTP Hybrid Ed25519 + SLH-DSA sign & verify API passed")

# B. Tampering EITHER Ed25519 half OR SLH-DSA half independently fails via HTTP
parts = env_str.split("$")
sig_json = json.loads(base64.urlsafe_b64decode(parts[5] + "=" * (-len(parts[5]) % 4)).decode())

bad_ed = sig_json.copy()
bad_ed["ed25519_sig"] = ("00" if not sig_json["ed25519_sig"].startswith("00") else "ff") + sig_json["ed25519_sig"][2:]
parts[5] = base64.urlsafe_b64encode(json.dumps(bad_ed).encode()).decode().rstrip("=")
assert c.post("/api/pqc/verify/", json.dumps({"envelope": "$".join(parts)}), content_type="application/json").status_code == 400

bad_slh = sig_json.copy()
slh_obj = json.loads(sig_json["slh_sig"])
slh_obj["r"] = ("00" if not slh_obj["r"].startswith("00") else "ff") + slh_obj["r"][2:]
bad_slh["slh_sig"] = json.dumps(slh_obj)
parts[5] = base64.urlsafe_b64encode(json.dumps(bad_slh).encode()).decode().rstrip("=")
assert c.post("/api/pqc/verify/", json.dumps({"envelope": "$".join(parts)}), content_type="application/json").status_code == 400
print("[PASS] B. Independent Ed25519-half and SLH-DSA-half tamper attacks rejected")

# C. Stateless SLH-DSA-SHA2-128f & SLH-DSA-SHAKE-128f (10 messages on one keypair)
for alg in ("SLH-DSA-SHA2-128f", "SLH-DSA-SHAKE-128f"):
    sk, pk = generate_signing_keypair(alg)
    for idx in range(10):
        msg = f"stateless-{alg}-{idx}".encode("utf-8")
        e = sign(msg, private_key=sk, alg=alg, key_id="slh-rot", policy=POLICY_HASH_BASED_PQC)
        assert verify(e, public_key=pk, policy=POLICY_HASH_BASED_PQC).payload == msg
print("[PASS] C. Stateless SLH-DSA (SHA2 & SHAKE) signed/verified 10x per keypair")

# D. Dynamic key_resolver rotation + strict policy blocks ML-DSA-65 BEFORE resolver runs
sk1, pk1 = generate_signing_keypair("HYBRID-ED25519-SLH-DSA")
sk2, pk2 = generate_signing_keypair("HYBRID-ED25519-SLH-DSA")
keystore = {"hyb-v1": pk1, "hyb-v2": pk2}
assert verify(sign("v1", private_key=sk1, key_id="hyb-v1"), key_resolver=keystore.get).key_id == "hyb-v1"
assert verify(sign("v2", private_key=sk2, key_id="hyb-v2"), key_resolver=keystore.get).key_id == "hyb-v2"

spy_called = False
def _spy(_kid):
    global spy_called
    spy_called = True
    return pk1

for bad in ["OSV2-PQC$ML-DSA-65$k1$SHA256$abc$def", "OSV2-PQC$none$k1$SHA256$abc$def"]:
    try:
        verify(bad, key_resolver=_spy, policy=POLICY_POST_ANTHROPIC_STRICT)
        raise AssertionError("Should reject before key_resolver!")
    except PQCAlgorithmError:
        pass
assert spy_called is False
print("[PASS] D. key_resolver rotation & pre-crypto policy gate verified")

# E. HTTP KEM seal/unseal + binary, empty, and 256KB payload roundtrips + AAD isolation
r_seal = c.post("/api/pqc/seal/", json.dumps({"plaintext": "Sensitive ePHI", "context": "hosp:1"}), content_type="application/json")
sealed = r_seal.json()["sealed"]
assert c.post("/api/pqc/unseal/", json.dumps({"sealed": sealed, "context": "hosp:1"}), content_type="application/json").json()["plaintext"] == "Sensitive ePHI"
assert c.post("/api/pqc/unseal/", json.dumps({"sealed": sealed, "context": "hosp:2"}), content_type="application/json").status_code == 400

sk_k, pk_k = generate_kem_keypair("X25519-AES-256-GCM")
for raw in [b"", b"\\x00\\x01\\xffBINARY", b"A" * (256 * 1024)]:
    assert unseal(seal(raw, recipient_public_key=pk_k, context="bin"), recipient_private_key=sk_k, context="bin") == raw
print("[PASS] E. HTTP KEM seal/unseal, AAD isolation, empty/binary/256KB payloads verified")

# F. Optional liboqs fail-closed check
if not pqc.has_liboqs():
    for fn in [lambda: generate_signing_keypair("ML-DSA-65"), lambda: generate_kem_keypair("HQC-128"), lambda: generate_kem_keypair("ML-KEM-768")]:
        try:
            fn()
            raise AssertionError("Missing liboqs must fail closed!")
        except PQCBackendUnavailableError:
            pass
print("[PASS] F. Optional liboqs fail-closed guard verified")
"""
        res = subprocess.run([sys.executable, "-c", probe], cwd=str(proj_dir), env=env, capture_output=True, text=True, timeout=45)
        print(res.stdout.strip())
        if res.returncode != 0:
            print("STDERR:", res.stderr)
            sys.exit(1)

        print("\n=== MODULE 8 (osivault.pqc) DETAILED INTEGRATION TESTING PASSED 100%! ===")
    finally:
        shutil.rmtree(pkg_dir, ignore_errors=True)
        shutil.rmtree(proj_dir, ignore_errors=True)


if __name__ == "__main__":
    run()
