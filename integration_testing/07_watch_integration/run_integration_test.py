"""
Real-World Developer Integration Test Suite — Module 7: osivault.watch
========================================================================
Simulates a real developer integrating osivault.watch into a compliance
monitoring endpoint/job (inventory, baseline policy, development posture vs
production missing-keys NON-COMPLIANT vs full production COMPLIANT).

Run from anywhere:
    python integration_testing/07_watch_integration/run_integration_test.py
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
    pkg_dir = Path(tempfile.mkdtemp(prefix="osivault_watch_pkg_"))

    try:
        print(f"1. Installing wheel into isolated target: {wheel.name}")
        subprocess.run(
            [sys.executable, "-m", "pip", "install", "--no-deps", "--target", str(pkg_dir), str(wheel)],
            check=True,
            capture_output=True,
            text=True,
        )

        env = {k: v for k, v in os.environ.items() if not k.startswith("DJANGO") and not k.startswith("OSIVAULT") and k != "ENVIRONMENT"}
        env["PYTHONPATH"] = str(pkg_dir)

        probe = """
import os
import osivault.watch as watch

assert "osivault_watch_pkg_" in watch.__file__, f"Unexpected import path: {watch.__file__}"

# A. Inventory structure & baseline policy check
inv = watch.inventory()
assert inv["environment_mode"] == "development"
for mod_key in ("fields_encryption", "audit_trail", "digital_signatures", "tokens", "auth_mfa", "sftp_tunnel"):
    assert mod_key in inv["cryptographic_primitives"]
assert inv["dependencies"]["cryptography"] != "not_installed"

base = watch.baseline()
assert "HS256" not in base["allowed_token_algorithms"]
assert "Ed25519" in base["allowed_token_algorithms"] and "RS256" in base["allowed_token_algorithms"]
base["allowed_token_algorithms"] = ["HACKED"]
assert "HACKED" not in watch.baseline()["allowed_token_algorithms"]
print("[PASS] A. Runtime inventory & immutable security baseline verified")

# B. Development mode report warns on unset keys without failing compliance
dev_rep = watch.report()
assert dev_rep["is_compliant"] is True and dev_rep["summary"] == "COMPLIANT"
assert dev_rep["warnings_count"] >= 4
print("[PASS] B. Development mode posture warnings verified")

# C. Production mode without keys -> NON-COMPLIANT with explicit violations
os.environ["ENVIRONMENT"] = "production"
prod_bad = watch.report()
assert prod_bad["is_compliant"] is False and prod_bad["summary"] == "NON-COMPLIANT"
assert prod_bad["violations_count"] == 4
print("[PASS] C. Production mode missing secrets flagged NON-COMPLIANT")

# D. Production mode with all 4 keys set -> COMPLIANT (0 violations)
os.environ["OSIVAULT_FIELD_KEY"] = "hex:" + ("aa" * 32)
os.environ["OSIVAULT_AUDIT_CURRENT_KEY"] = "audit_secret_32bytes_long_value!!"
os.environ["OSIVAULT_TOKEN_PRIVATE_KEY"] = "-----BEGIN PRIVATE KEY-----\\nTEST\\n-----END PRIVATE KEY-----"
os.environ["OSIVAULT_SFTP_KEY"] = "hex:" + ("bb" * 32)
prod_ok = watch.report()
assert prod_ok["is_compliant"] is True and prod_ok["summary"] == "COMPLIANT"
assert prod_ok["violations_count"] == 0
print("[PASS] D. Full production configuration verified COMPLIANT")
"""
        res = subprocess.run([sys.executable, "-c", probe], env=env, capture_output=True, text=True, timeout=30)
        print(res.stdout.strip())
        if res.returncode != 0:
            print("STDERR:", res.stderr)
            sys.exit(1)

        print("\n=== MODULE 7 (osivault.watch) INTEGRATION TESTING PASSED 100%! ===")
    finally:
        shutil.rmtree(pkg_dir, ignore_errors=True)


if __name__ == "__main__":
    run()
