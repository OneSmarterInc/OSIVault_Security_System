"""
osivault.pqc.algorithms: Crypto-agile algorithm registry, allowlists, and error types.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, FrozenSet


class PQCError(Exception):
    """Base exception for all osivault.pqc operations."""


class PQCAlgorithmError(PQCError):
    """Raised when an algorithm is disallowed, unknown, or violates active PQCPolicy."""


class PQCBackendUnavailableError(PQCError):
    """Raised when an external PQC backend (e.g. liboqs) is required but not installed."""


class PQCVerificationError(PQCError):
    """Raised when signature verification, decapsulation, or envelope parsing fails."""


@dataclass(frozen=True)
class AlgorithmSpec:
    name: str
    kind: str  # "signature" | "kem"
    family: str  # "hash-based" | "code-based" | "structured-lattice" | "hybrid" | "classical-ecdh"
    nist_standard: str
    lattice_free: bool
    is_hybrid: bool
    quantum_security_bits: int
    builtin: bool


ALGORITHM_CATALOG: Dict[str, AlgorithmSpec] = {
    "SLH-DSA-SHA2-128f": AlgorithmSpec(
        name="SLH-DSA-SHA2-128f",
        kind="signature",
        family="hash-based",
        nist_standard="FIPS 205",
        lattice_free=True,
        is_hybrid=False,
        quantum_security_bits=128,
        builtin=True,
    ),
    "SLH-DSA-SHAKE-128f": AlgorithmSpec(
        name="SLH-DSA-SHAKE-128f",
        kind="signature",
        family="hash-based",
        nist_standard="FIPS 205",
        lattice_free=True,
        is_hybrid=False,
        quantum_security_bits=128,
        builtin=True,
    ),
    "HYBRID-ED25519-SLH-DSA": AlgorithmSpec(
        name="HYBRID-ED25519-SLH-DSA",
        kind="signature",
        family="hybrid",
        nist_standard="RFC 8032 + FIPS 205",
        lattice_free=True,
        is_hybrid=True,
        quantum_security_bits=128,
        builtin=True,
    ),
    "ML-DSA-65": AlgorithmSpec(
        name="ML-DSA-65",
        kind="signature",
        family="structured-lattice",
        nist_standard="FIPS 204",
        lattice_free=False,
        is_hybrid=False,
        quantum_security_bits=192,
        builtin=False,
    ),
    "HYBRID-ED25519-ML-DSA-65": AlgorithmSpec(
        name="HYBRID-ED25519-ML-DSA-65",
        kind="signature",
        family="hybrid",
        nist_standard="RFC 8032 + FIPS 204",
        lattice_free=False,
        is_hybrid=True,
        quantum_security_bits=192,
        builtin=False,
    ),
    "X25519-AES-256-GCM": AlgorithmSpec(
        name="X25519-AES-256-GCM",
        kind="kem",
        family="classical-ecdh",
        nist_standard="RFC 7748 + NIST SP 800-38D",
        lattice_free=True,
        is_hybrid=False,
        quantum_security_bits=0,
        builtin=True,
    ),
    "HQC-128": AlgorithmSpec(
        name="HQC-128",
        kind="kem",
        family="code-based",
        nist_standard="NIST Round 4 Backup Standard",
        lattice_free=True,
        is_hybrid=False,
        quantum_security_bits=128,
        builtin=False,
    ),
    "HYBRID-X25519-HQC-128": AlgorithmSpec(
        name="HYBRID-X25519-HQC-128",
        kind="kem",
        family="hybrid",
        nist_standard="RFC 7748 + NIST HQC",
        lattice_free=True,
        is_hybrid=True,
        quantum_security_bits=128,
        builtin=False,
    ),
    "ML-KEM-768": AlgorithmSpec(
        name="ML-KEM-768",
        kind="kem",
        family="structured-lattice",
        nist_standard="FIPS 203",
        lattice_free=False,
        is_hybrid=False,
        quantum_security_bits=192,
        builtin=False,
    ),
    "HYBRID-X25519-ML-KEM-768": AlgorithmSpec(
        name="HYBRID-X25519-ML-KEM-768",
        kind="kem",
        family="hybrid",
        nist_standard="RFC 7748 + FIPS 203",
        lattice_free=False,
        is_hybrid=True,
        quantum_security_bits=192,
        builtin=False,
    ),
}

ALLOWED_PQC_SIGNATURE_ALGORITHMS: FrozenSet[str] = frozenset(
    name for name, spec in ALGORITHM_CATALOG.items() if spec.kind == "signature"
)

ALLOWED_PQC_KEM_ALGORITHMS: FrozenSet[str] = frozenset(
    name for name, spec in ALGORITHM_CATALOG.items() if spec.kind == "kem"
)


def get_algorithm_spec(alg: str, expected_kind: str | None = None) -> AlgorithmSpec:
    """Validate algorithm against allowlist and return its AlgorithmSpec."""
    spec = ALGORITHM_CATALOG.get(alg)
    if spec is None:
        raise PQCAlgorithmError(f"Allowlist check failed: PQC algorithm '{alg}' is disallowed or unknown.")
    if expected_kind and spec.kind != expected_kind:
        raise PQCAlgorithmError(f"Algorithm '{alg}' is a '{spec.kind}' algorithm, expected '{expected_kind}'.")
    return spec
