"""
osivault.pqc.policy: Crypto-agility policy enforcement (lattice-free, hybrid, and quantum bit floors).
"""

from __future__ import annotations

from dataclasses import dataclass
from osivault.pqc.algorithms import AlgorithmSpec, PQCAlgorithmError, get_algorithm_spec


@dataclass(frozen=True)
class PQCPolicy:
    """Declarative cryptographic policy enforced prior to signing, verification, or KEM."""

    min_quantum_bits: int = 128
    lattice_free_only: bool = False
    require_hybrid: bool = False

    def validate(self, alg: str, expected_kind: str | None = None) -> AlgorithmSpec:
        spec = get_algorithm_spec(alg, expected_kind=expected_kind)
        if self.lattice_free_only and not spec.lattice_free:
            raise PQCAlgorithmError(
                f"Policy violation: Algorithm '{alg}' ({spec.family}) uses structured lattices; "
                "active PQCPolicy requires lattice_free_only=True."
            )
        if self.require_hybrid and not spec.is_hybrid:
            raise PQCAlgorithmError(
                f"Policy violation: Algorithm '{alg}' is not a hybrid classical+PQC construction."
            )
        if spec.quantum_security_bits < self.min_quantum_bits:
            raise PQCAlgorithmError(
                f"Policy violation: Algorithm '{alg}' offers {spec.quantum_security_bits}-bit quantum "
                f"security, below required minimum {self.min_quantum_bits}-bit."
            )
        return spec


POLICY_POST_ANTHROPIC_STRICT = PQCPolicy(
    min_quantum_bits=128,
    lattice_free_only=True,
    require_hybrid=True,
)

POLICY_HASH_BASED_PQC = PQCPolicy(
    min_quantum_bits=128,
    lattice_free_only=True,
    require_hybrid=False,
)
