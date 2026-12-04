"""
Real-World Developer Integration Test Suite — Module 6: osivault.sign
=======================================================================
Simulates a real developer integrating osivault.sign into an application
pipeline (signed approvals, dynamic multi-key key_resolver, RS256 & Ed25519,
binary/Unicode payloads, and allowlist-first tamper rejection).

Run from anywhere:
    python integration_testing/06_sign_integration/run_integration_test.py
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


def run() -> None:
    wheel = _find_wheel()
    pkg_dir = Path(tempfile.mkdtemp(prefix="osivault_sign_pkg_"))

    try:
        print(f"1. Installing wheel into isolated target: {wheel.name}")
        subprocess.run(
            [sys.executable, "-m", "pip", "install", "--no-deps", "--target", str(pkg_dir), str(wheel)],
            check=True,
            capture_output=True,
            text=True,
        )

        env = os.environ.copy()
        env["PYTHONPATH"] = str(pkg_dir)

        probe = """
from cryptography.hazmat.primitives.asymmetric import rsa, ed25519
import osivault.sign as sign_mod
from osivault.sign import sign, verify, Envelope, SignatureVerificationError

assert "osivault_sign_pkg_" in sign_mod.__file__, f"Unexpected import path: {sign_mod.__file__}"

# A. Ed25519 & RS256 Document Signing + Envelope Verification
ed_priv = ed25519.Ed25519PrivateKey.generate()
rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)

env_ed = sign("Prescription #RX-9001 approved 🔐", key=ed_priv, alg="Ed25519", key_id="doc-ed-01")
env_rsa = sign(b"\\x00\\x01\\x02BINARY_CLAIM_PAYLOAD", key=rsa_priv, alg="RS256", key_id="doc-rsa-01")

res_ed = verify(env_ed, public_key=ed_priv.public_key())
res_rsa = verify(env_rsa, public_key=rsa_priv.public_key())
assert isinstance(res_ed, Envelope) and res_ed.sig_alg == "Ed25519"
assert res_ed.payload.decode("utf-8") == "Prescription #RX-9001 approved 🔐"
assert res_rsa.sig_alg == "RS256" and res_rsa.payload == b"\\x00\\x01\\x02BINARY_CLAIM_PAYLOAD"
print("[PASS] A. Ed25519 & RS256 string/binary envelope signing & verification")

# B. Dynamic Multi-Key Resolver Callback (key_resolver=...)
keystore = {
    "doc-ed-01": ed_priv.public_key(),
    "doc-rsa-01": rsa_priv.public_key(),
}
assert verify(env_ed, key_resolver=keystore.get).key_id == "doc-ed-01"
assert verify(env_rsa, key_resolver=keystore.get).key_id == "doc-rsa-01"
print("[PASS] B. Dynamic key_resolver multi-key lookup verified")

# C. Allowlist-first rejection BEFORE key_resolver runs
resolver_called = False
def _spy_resolver(kid):
    global resolver_called
    resolver_called = True
    return ed_priv.public_key()

for bad_alg in ["OSV1-SIG$none$doc-ed-01$SHA256$abc$def", "OSV1-SIG$HS256$doc-ed-01$SHA256$abc$def"]:
    try:
        verify(bad_alg, key_resolver=_spy_resolver)
        raise AssertionError("Disallowed algorithm must be rejected!")
    except SignatureVerificationError:
        pass
assert resolver_called is False, "key_resolver must NOT run on disallowed algorithm!"
print("[PASS] C. Allowlist-first defense blocked none/HS256 before key resolution")

# D. Tampered signature, wrong key, and invalid input types
tampered = env_ed[:-2] + ("A" if env_ed[-2:] != "AA" else "BB")
for fn in [
    lambda: verify(tampered, public_key=ed_priv.public_key()),
    lambda: verify(env_ed, public_key=rsa_priv.public_key()),
    lambda: verify("INVALID_ENVELOPE", public_key=ed_priv.public_key()),
    lambda: sign("x", key=ed_priv, alg="HS256"),
]:
    try:
        fn()
        raise AssertionError("Tampered/invalid signature check should fail!")
    except SignatureVerificationError:
        pass
print("[PASS] D. Tampered envelope, mismatched key & malformed envelope rejection verified")
"""
        res = subprocess.run([sys.executable, "-c", probe], env=env, capture_output=True, text=True, timeout=30)
        print(res.stdout.strip())
        if res.returncode != 0:
            print("STDERR:", res.stderr)
            sys.exit(1)

        print("\n=== MODULE 6 (osivault.sign) INTEGRATION TESTING PASSED 100%! ===")
    finally:
        shutil.rmtree(pkg_dir, ignore_errors=True)


if __name__ == "__main__":
    run()
