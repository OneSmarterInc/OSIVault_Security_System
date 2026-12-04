"""
osivault.pqc: Post-Quantum & Hybrid Cryptography Module (SLH-DSA, Hybrid Ed25519+SLH-DSA, KEM & Policies).
"""

from osivault.pqc.algorithms import (
    ALGORITHM_CATALOG,
    ALLOWED_PQC_KEM_ALGORITHMS,
    ALLOWED_PQC_SIGNATURE_ALGORITHMS,
    AlgorithmSpec,
    PQCAlgorithmError,
    PQCBackendUnavailableError,
    PQCError,
    PQCVerificationError,
    get_algorithm_spec,
)
from osivault.pqc.backends import has_liboqs
from osivault.pqc.envelopes import (
    PQCEnvelope,
    PQC_SIG_HEADER_PREFIX,
    generate_signing_keypair,
    sign,
    verify,
)
from osivault.pqc.kem import (
    PQC_KEM_HEADER_PREFIX,
    generate_kem_keypair,
    seal,
    unseal,
)
from osivault.pqc.policy import (
    POLICY_HASH_BASED_PQC,
    POLICY_POST_ANTHROPIC_STRICT,
    PQCPolicy,
)

__all__ = [
    "ALGORITHM_CATALOG",
    "ALLOWED_PQC_KEM_ALGORITHMS",
    "ALLOWED_PQC_SIGNATURE_ALGORITHMS",
    "AlgorithmSpec",
    "PQCAlgorithmError",
    "PQCBackendUnavailableError",
    "PQCError",
    "PQCVerificationError",
    "get_algorithm_spec",
    "has_liboqs",
    "PQCEnvelope",
    "PQC_SIG_HEADER_PREFIX",
    "generate_signing_keypair",
    "sign",
    "verify",
    "PQC_KEM_HEADER_PREFIX",
    "generate_kem_keypair",
    "seal",
    "unseal",
    "PQCPolicy",
    "POLICY_POST_ANTHROPIC_STRICT",
    "POLICY_HASH_BASED_PQC",
]
