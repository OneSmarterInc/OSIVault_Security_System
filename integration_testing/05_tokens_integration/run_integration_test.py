"""
Real-World Developer Integration Test Suite — Module 5: osivault.tokens
=========================================================================
Simulates a real developer integrating osivault.tokens into a fresh Django
API microservice (issuing tokens, exposing /.well-known/jwks.json, verifying
via JWKS, rotating keys with zero downtime, and enforcing production guards).

Run from anywhere:
    python integration_testing/05_tokens_integration/run_integration_test.py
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


def _write_django_project(proj_dir: Path, ed_pem: str) -> None:
    (proj_dir / "tokproj").mkdir(parents=True)
    (proj_dir / "tokproj" / "__init__.py").write_text("", encoding="utf-8")
    (proj_dir / "manage.py").write_text(
        "import os, sys\n"
        "os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'tokproj.settings')\n"
        "from django.core.management import execute_from_command_line\n"
        "execute_from_command_line(sys.argv)\n",
        encoding="utf-8",
    )
    (proj_dir / "tokproj" / "settings.py").write_text(
        "import os\n"
        "SECRET_KEY = 'tokens-e2e-secret'\n"
        "DEBUG = False\n"
        "ALLOWED_HOSTS = ['*']\n"
        "INSTALLED_APPS = ['django.contrib.contenttypes']\n"
        "ROOT_URLCONF = 'tokproj.urls'\n"
        f"OSIVAULT_TOKEN_PRIVATE_KEY = {ed_pem!r}\n"
        "OSIVAULT_TOKEN_KEY_ID = 'prod-ed25519-v1'\n",
        encoding="utf-8",
    )
    (proj_dir / "tokproj" / "urls.py").write_text(
        "from django.http import JsonResponse\n"
        "from django.urls import path\n"
        "from osivault.tokens import issue, verify, jwks_document, rotate\n"
        "from cryptography.hazmat.primitives import serialization\n"
        "from django.conf import settings\n\n"
        "_PRIV = serialization.load_pem_private_key(settings.OSIVAULT_TOKEN_PRIVATE_KEY.encode(), password=None)\n\n"
        "def jwks_view(request):\n"
        "    return JsonResponse(jwks_document([(_PRIV.public_key(), 'prod-ed25519-v1', 'Ed25519')]))\n\n"
        "def issue_view(request):\n"
        "    tok = issue({'sub': 'svc_api', 'iss': 'https://auth.corp.com', 'role': 'admin'})\n"
        "    return JsonResponse({'token': tok})\n\n"
        "urlpatterns = [\n"
        "    path('.well-known/jwks.json', jwks_view),\n"
        "    path('api/token/', issue_view),\n"
        "]\n",
        encoding="utf-8",
    )


def run() -> None:
    wheel = _find_wheel()
    pkg_dir = Path(tempfile.mkdtemp(prefix="osivault_tokens_pkg_"))
    proj_dir = Path(tempfile.mkdtemp(prefix="osivault_tokens_proj_"))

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

        print("2. Scaffolding fresh developer Django JWT + JWKS project...")
        _write_django_project(proj_dir, ed_pem)

        env = {k: v for k, v in os.environ.items() if not k.startswith("DJANGO") and not k.startswith("OSIVAULT")}
        env["PYTHONPATH"] = str(pkg_dir) + os.pathsep + str(proj_dir)
        env["DJANGO_SETTINGS_MODULE"] = "tokproj.settings"
        env["ENVIRONMENT"] = "production"

        subprocess.run([sys.executable, "manage.py", "check"], cwd=str(proj_dir), env=env, check=True, capture_output=True)

        print("3. Executing JWT, JWKS, Rotation, Expiry, Attack & Fail-Closed tests...")
        probe = """
import base64, json, os, time, django
django.setup()
from django.test import Client
from django.conf import settings
import osivault.tokens as tokens
from osivault.tokens import issue, verify, jwks_document, rotate, TokenError

assert "osivault_tokens_pkg_" in tokens.__file__, f"Unexpected import path: {tokens.__file__}"

c = Client()

# A. HTTP /.well-known/jwks.json & /api/token/ with auto-inferred Ed25519
tok = c.get("/api/token/").json()["token"]
jwks = c.get("/.well-known/jwks.json").json()
assert jwks["keys"][0]["kty"] == "OKP" and jwks["keys"][0]["crv"] == "Ed25519"
decoded = verify(tok, jwks, expected_issuer="https://auth.corp.com")
assert decoded["sub"] == "svc_api" and decoded["role"] == "admin"
print("[PASS] A. HTTP /.well-known/jwks.json & auto-inferred Ed25519 JWT verified")

# B. RS256 + Ed25519 mixed JWKS zero-downtime key rotation
rsa_priv, rsa_pub, rsa_kid = rotate("RS256")
ed_priv2, ed_pub2, ed_kid2 = rotate("Ed25519")
mixed_jwks = jwks_document([(rsa_pub, rsa_kid, "RS256"), (ed_pub2, ed_kid2, "Ed25519")])
t_rsa = issue({"sub": "u1"}, private_key=rsa_priv, key_id=rsa_kid, alg="RS256")
t_ed = issue({"sub": "u2"}, private_key=ed_priv2, key_id=ed_kid2, alg="Ed25519")
assert verify(t_rsa, mixed_jwks)["sub"] == "u1"
assert verify(t_ed, mixed_jwks)["sub"] == "u2"
print("[PASS] B. Mixed RS256 + Ed25519 JWKS zero-downtime key rotation verified")

# C. Claims: exp, nbf, issuer mismatch, non-numeric exp guard
t_exp = issue({"sub": "old"}, private_key=rsa_priv, key_id=rsa_kid, ttl_seconds=-5)
t_nbf = issue({"sub": "future", "nbf": int(time.time()) + 120}, private_key=rsa_priv, key_id=rsa_kid)
t_bad_exp = issue({"sub": "badexp", "exp": "not-a-number"}, private_key=rsa_priv, key_id=rsa_kid)
for bad_tok, kw in [
    (t_exp, {}),
    (t_nbf, {}),
    (t_bad_exp, {}),
    (t_rsa, {"expected_issuer": "https://wrong.com"}),
]:
    try:
        verify(bad_tok, mixed_jwks, **kw)
        raise AssertionError("Claim check should have failed!")
    except TokenError:
        pass
print("[PASS] C. Expiry, future nbf, issuer mismatch & malformed exp claims rejected")

# D. Security attacks: alg=none, HS256 confusion, signature tamper, list JSON header
h_none = base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').decode().rstrip("=")
p_b64 = t_rsa.split(".")[1]
list_hdr = base64.urlsafe_b64encode(b'["bad"]').decode().rstrip("=")
for attack_tok in [
    f"{h_none}.{p_b64}.",
    f"{base64.urlsafe_b64encode(b'{\"alg\":\"HS256\"}').decode().rstrip('=')}.{p_b64}.sig",
    t_rsa[:-2] + ("A" if t_rsa[-2:] != "AA" else "BB"),
    f"{list_hdr}.{p_b64}.sig",
]:
    try:
        verify(attack_tok, mixed_jwks)
        raise AssertionError("Attack token must be rejected!")
    except TokenError:
        pass
print("[PASS] D. alg=none, HS256 confusion, tampering & malformed JSON rejected")

# E. Production fail-closed when OSIVAULT_TOKEN_PRIVATE_KEY is missing
settings.OSIVAULT_TOKEN_PRIVATE_KEY = None
os.environ.pop("OSIVAULT_TOKEN_PRIVATE_KEY", None)
try:
    issue({"sub": "fail"})
    raise AssertionError("Production issue() without private key must fail closed!")
except TokenError:
    pass
print("[PASS] E. Production fail-closed guard verified")
"""
        res = subprocess.run([sys.executable, "-c", probe], cwd=str(proj_dir), env=env, capture_output=True, text=True, timeout=45)
        print(res.stdout.strip())
        if res.returncode != 0:
            print("STDERR:", res.stderr)
            sys.exit(1)

        print("\n=== MODULE 5 (osivault.tokens) INTEGRATION TESTING PASSED 100%! ===")
    finally:
        shutil.rmtree(pkg_dir, ignore_errors=True)
        shutil.rmtree(proj_dir, ignore_errors=True)


if __name__ == "__main__":
    run()
