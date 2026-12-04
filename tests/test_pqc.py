"""
tests/test_pqc.py: Comprehensive test suite for osivault.pqc (Post-Quantum & Hybrid Cryptography).
"""

import json
import pytest
from unittest.mock import patch

from osivault.pqc import (
    ALGORITHM_CATALOG,
    POLICY_HASH_BASED_PQC,
    POLICY_POST_ANTHROPIC_STRICT,
    PQCAlgorithmError,
    PQCBackendUnavailableError,
    PQCEnvelope,
    PQCPolicy,
    PQCVerificationError,
    generate_kem_keypair,
    generate_signing_keypair,
    has_liboqs,
    seal,
    sign,
    unseal,
    verify,
)


def test_slh_dsa_stateless_multi_message_roundtrip():
    """Stateless SLH-DSA (SHA2 and SHAKE) signs multiple independent messages on one keypair."""
    for alg in ("SLH-DSA-SHA2-128f", "SLH-DSA-SHAKE-128f"):
        sk, pk = generate_signing_keypair(alg)
        for i in range(4):
            msg = f"stateless message #{i} 🔒".encode("utf-8")
            env = sign(msg, private_key=sk, alg=alg, key_id="slh-v1")
            assert env.startswith(f"OSV2-PQC${alg}$slh-v1$")
            verified = verify(env, public_key=pk)
            assert isinstance(verified, PQCEnvelope)
            assert verified.sig_alg == alg
            assert verified.payload == msg


def test_hybrid_ed25519_slh_dsa_both_halves_enforced():
    """Hybrid signature requires BOTH Ed25519 AND SLH-DSA halves to verify."""
    sk, pk = generate_signing_keypair("HYBRID-ED25519-SLH-DSA")
    env = sign("Critical Medical Authorization #4401", private_key=sk, alg="HYBRID-ED25519-SLH-DSA", key_id="hyb-1")
    verified = verify(env, public_key=pk, policy=POLICY_POST_ANTHROPIC_STRICT)
    assert verified.sig_alg == "HYBRID-ED25519-SLH-DSA"
    assert verified.payload == b"Critical Medical Authorization #4401"

    # Tamper ONLY Ed25519 half inside signature JSON -> must fail!
    import base64
    parts = env.split("$")
    sig_b64 = parts[5]
    sig_json = json.loads(base64.urlsafe_b64decode(sig_b64 + "=" * (-len(sig_b64) % 4)).decode("utf-8"))

    bad_ed = sig_json.copy()
    bad_ed["ed25519_sig"] = ("00" if not sig_json["ed25519_sig"].startswith("00") else "ff") + sig_json["ed25519_sig"][2:]
    parts[5] = base64.urlsafe_b64encode(json.dumps(bad_ed).encode()).decode().rstrip("=")
    with pytest.raises(PQCVerificationError):
        verify("$".join(parts), public_key=pk)

    # Tamper ONLY SLH-DSA half -> must also fail!
    bad_slh = sig_json.copy()
    slh_obj = json.loads(sig_json["slh_sig"])
    slh_obj["r"] = ("00" if not slh_obj["r"].startswith("00") else "ff") + slh_obj["r"][2:]
    bad_slh["slh_sig"] = json.dumps(slh_obj)
    parts[5] = base64.urlsafe_b64encode(json.dumps(bad_slh).encode()).decode().rstrip("=")
    with pytest.raises(PQCVerificationError):
        verify("$".join(parts), public_key=pk)


def test_allowlist_and_post_anthropic_policy_enforcement():
    """Allowlist and PQCPolicy reject disallowed or structured-lattice algorithms before key resolution."""
    resolver_called = False

    def spy_resolver(_kid):
        nonlocal resolver_called
        resolver_called = True
        return b"unused"

    with pytest.raises(PQCAlgorithmError):
        verify("OSV2-PQC$none$k1$SHA256$abc$def", key_resolver=spy_resolver)
    assert resolver_called is False

    with pytest.raises(PQCAlgorithmError):
        verify("OSV2-PQC$ML-DSA-65$k1$SHA256$abc$def", key_resolver=spy_resolver, policy=POLICY_POST_ANTHROPIC_STRICT)
    assert resolver_called is False

    sk, _ = generate_signing_keypair("SLH-DSA-SHA2-128f")
    with pytest.raises(PQCAlgorithmError, match="hybrid"):
        sign("hello", private_key=sk, alg="SLH-DSA-SHA2-128f", policy=POLICY_POST_ANTHROPIC_STRICT)

    # Hash-based policy allows non-hybrid SLH-DSA
    assert POLICY_HASH_BASED_PQC.validate("SLH-DSA-SHA2-128f").lattice_free is True


def test_key_resolver_and_wrong_key_rejected():
    """Dynamic key_resolver works and mismatched public keys are rejected."""
    sk1, pk1 = generate_signing_keypair("HYBRID-ED25519-SLH-DSA")
    _, pk2 = generate_signing_keypair("HYBRID-ED25519-SLH-DSA")
    env = sign(b"\x01\x02\x03", private_key=sk1, key_id="key-alpha")

    store = {"key-alpha": pk1}
    assert verify(env, key_resolver=store.get).key_id == "key-alpha"

    with pytest.raises(PQCVerificationError):
        verify(env, public_key=pk2)


def test_kem_seal_and_unseal_with_context_aad():
    """KEM seal/unseal encrypts with ephemeral X25519 + HKDF-SHA-256 + AES-256-GCM."""
    sk, pk = generate_kem_keypair("X25519-AES-256-GCM")
    sk_wrong, _ = generate_kem_keypair("X25519-AES-256-GCM")

    sealed = seal("Top secret patient bundle 🚀", recipient_public_key=pk, key_id="kem-1", context="tenant:hosp-a")
    assert sealed.startswith("OSV2-KEM$X25519-AES-256-GCM$kem-1$")
    assert unseal(sealed, recipient_private_key=sk, context="tenant:hosp-a") == b"Top secret patient bundle \xf0\x9f\x9a\x80"

    # Wrong context AAD fails
    with pytest.raises(PQCVerificationError):
        unseal(sealed, recipient_private_key=sk, context="tenant:hosp-b")

    # Wrong private key fails
    with pytest.raises(PQCVerificationError):
        unseal(sealed, recipient_private_key=sk_wrong, context="tenant:hosp-a")


def test_external_liboqs_algorithms_fail_closed_when_uninstalled():
    """Algorithms requiring liboqs fail closed instead of silently downgrading."""
    if not has_liboqs():
        with pytest.raises(PQCBackendUnavailableError):
            generate_signing_keypair("ML-DSA-65")
        with pytest.raises(PQCBackendUnavailableError):
            generate_kem_keypair("HQC-128")
        with pytest.raises(PQCBackendUnavailableError):
            generate_kem_keypair("HYBRID-X25519-ML-KEM-768")


def test_catalog_classifies_lattice_free_accurately():
    """Catalog flags hash-based and code-based algorithms as lattice_free=True and ML-KEM/ML-DSA as False."""
    assert ALGORITHM_CATALOG["SLH-DSA-SHA2-128f"].lattice_free is True
    assert ALGORITHM_CATALOG["HYBRID-ED25519-SLH-DSA"].lattice_free is True
    assert ALGORITHM_CATALOG["HQC-128"].lattice_free is True
    assert ALGORITHM_CATALOG["ML-DSA-65"].lattice_free is False
    assert ALGORITHM_CATALOG["ML-KEM-768"].lattice_free is False
