"""
tests/test_watch.py: Exhaustive test suite for osivault.watch module.
Validates:
1. inventory() returns accurate machine-readable statements of cryptographic primitives and versions.
2. baseline() provides the approved security posture baselines.
3. report() executes automated compliance audits comparing active environment vs baseline.
4. Edge cases: missing packages, fallback warnings, legacy Python versions.
"""

import sys
import datetime
from unittest.mock import patch
import pytest

from osivault.watch import inventory, baseline, report
from osivault.watch.collector import _get_package_version, SECURITY_BASELINE


def test_watch_inventory_structure():
    """Verify inventory() returns comprehensive structured dictionary with all expected keys."""
    inv = inventory()
    assert isinstance(inv, dict)
    assert "timestamp" in inv
    assert "osivault_version" in inv
    assert "python_version" in inv
    assert "platform" in inv
    assert "system" in inv
    assert "cryptographic_primitives" in inv
    assert "dependencies" in inv
    assert inv["osivault_version"] == "0.1.0"


def test_watch_inventory_primitives_mapped():
    """Verify all 5 core cryptographic modules are present in primitives inventory."""
    inv = inventory()
    prims = inv["cryptographic_primitives"]
    expected_modules = ["fields_encryption", "audit_trail", "digital_signatures", "tokens", "auth_mfa"]
    for mod in expected_modules:
        assert mod in prims, f"Missing primitive module: {mod}"
        assert "primitive" in prims[mod]
        assert "module" in prims[mod]
        assert prims[mod]["module"].startswith("osivault.")


def test_watch_inventory_dependencies_keys():
    """Verify inventory dependencies lists all core libraries."""
    inv = inventory()
    deps = inv["dependencies"]
    for dep in ["cryptography", "django", "webauthn", "pyotp"]:
        assert dep in deps
        assert deps[dep] != "not_installed", f"{dep} is required and should be installed"


def test_watch_baseline_specification():
    """Verify baseline() returns official approved cryptographic baselines."""
    base = baseline()
    assert isinstance(base, dict)
    assert base["format_version"] == 1
    assert base["min_rsa_key_bits"] >= 2048
    assert "SHA-256" in base["allowed_hash_algorithms"]
    assert "HMAC-SHA-256" in base["allowed_mac_algorithms"]
    assert "AES-256-GCM" in base["allowed_cipher_algorithms"]
    assert "RS256" in base["allowed_token_algorithms"]
    assert "WebAuthn / FIDO2" in base["required_mfa_protocols"]


def test_watch_baseline_is_immutable_copy():
    """Verify mutating the returned baseline dict does not mutate SECURITY_BASELINE."""
    base = baseline()
    base["min_rsa_key_bits"] = 1024
    base["new_unapproved_field"] = True
    assert SECURITY_BASELINE["min_rsa_key_bits"] == 2048
    assert "new_unapproved_field" not in SECURITY_BASELINE


def test_watch_report_structure():
    """Verify report() returns all required scorecard and compliance audit fields."""
    rep = report()
    assert isinstance(rep, dict)
    assert "is_compliant" in rep
    assert "timestamp" in rep
    assert "summary" in rep
    assert "passed_checks_count" in rep
    assert "warnings_count" in rep
    assert "violations_count" in rep
    assert "passed_checks" in rep
    assert "warnings" in rep
    assert "violations" in rep
    assert "inventory" in rep


def test_watch_report_compliance_in_current_env():
    """Verify report() in the current configured environment passes compliance checks."""
    rep = report()
    assert rep["is_compliant"] is True
    assert rep["summary"] == "COMPLIANT"
    assert rep["passed_checks_count"] >= 5
    assert rep["violations_count"] == 0
    assert len(rep["violations"]) == 0


def test_watch_report_violations_when_cryptography_missing():
    """Simulate missing cryptography package to verify report detects non-compliance."""
    def mock_version(pkg):
        if pkg == "cryptography":
            return "not_installed"
        return "1.0.0"

    with patch("osivault.watch.collector._get_package_version", side_effect=mock_version):
        rep = report()
        assert rep["is_compliant"] is False
        assert rep["summary"] == "NON-COMPLIANT"
        assert rep["violations_count"] >= 1
        assert any("Cryptography package is missing" in v for v in rep["violations"])


def test_watch_report_warnings_when_psycopg2_missing():
    """Simulate missing psycopg2 package to verify warning is issued without failing compliance."""
    def mock_version(pkg):
        if pkg in ("psycopg2", "psycopg2-binary"):
            return "not_installed"
        return "1.0.0"

    with patch("osivault.watch.collector._get_package_version", side_effect=mock_version):
        rep = report()
        assert any("psycopg2 package is missing" in w for w in rep["warnings"])


def test_watch_report_warnings_when_webauthn_missing():
    """Simulate missing webauthn package to verify warning is issued."""
    def mock_version(pkg):
        if pkg == "webauthn":
            return "not_installed"
        return "1.0.0"

    with patch("osivault.watch.collector._get_package_version", side_effect=mock_version):
        rep = report()
        assert any("webauthn package is missing" in w for w in rep["warnings"])


def test_watch_report_old_python_version_warning():
    """Simulate Python 3.9 runtime to verify version warning is issued."""
    with patch("sys.version_info", (3, 9, 7)):
        rep = report()
        assert any("older than recommended" in w for w in rep["warnings"])


def test_watch_get_package_version_error_handling():
    """Verify _get_package_version returns 'not_installed' on exception."""
    with patch("importlib.metadata.version", side_effect=Exception("Metadata not found")):
        assert _get_package_version("some_non_existent_package_xyz") == "not_installed"


def test_watch_inventory_timestamp_iso8601_format():
    """Verify timestamp in inventory is valid ISO 8601 format."""
    inv = inventory()
    ts = inv["timestamp"]
    parsed = datetime.datetime.fromisoformat(ts)
    assert parsed.tzinfo is not None


def test_watch_report_passed_checks_contains_primitives():
    """Verify passed checks include validations for field encryption, audit, and tokens."""
    rep = report()
    checks_str = " ".join(rep["passed_checks"])
    assert "Field Encryption (AES-256-GCM)" in checks_str
    assert "Audit Trail (HMAC-SHA-256 Merkle Chain)" in checks_str
    assert "Tokens (RS256 JWT + JWKS)" in checks_str



def test_watch_baseline_no_hs256_and_includes_ed25519():
    """Verify baseline reflects actual asymmetric token allowlist (RS256 + Ed25519, never HS256)."""
    base = baseline()
    assert "RS256" in base["allowed_token_algorithms"]
    assert "Ed25519" in base["allowed_token_algorithms"]
    assert "HS256" not in base["allowed_token_algorithms"]
    inv = inventory()
    assert "sftp_tunnel" in inv["cryptographic_primitives"]


def test_watch_report_flags_missing_keys_in_production(monkeypatch):
    """Verify report() catches missing secret keys as compliance violations when ENVIRONMENT=production."""
    for key in ("OSIVAULT_FIELD_KEY", "OSIVAULT_AUDIT_CURRENT_KEY", "OSIVAULT_TOKEN_PRIVATE_KEY", "OSIVAULT_SFTP_KEY"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("ENVIRONMENT", "production")
    rep = report()
    assert rep["is_compliant"] is False
    assert rep["summary"] == "NON-COMPLIANT"
    assert rep["violations_count"] >= 4
