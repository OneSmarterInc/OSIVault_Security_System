"""
osivault.pqc.envelopes: Self-describing OSV2-PQC$ signature envelopes with allowlist-first verification.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
from typing import Callable, Optional, Tuple

from osivault.pqc.algorithms import (
    ALLOWED_PQC_SIGNATURE_ALGORITHMS,
    PQCAlgorithmError,
    PQCVerificationError,
)
from osivault.pqc.backends import get_backend
from osivault.pqc.policy import PQCPolicy

PQC_SIG_HEADER_PREFIX = "OSV2-PQC"


@dataclass(frozen=True)
class PQCEnvelope:
    """Verified OSV2-PQC signature envelope metadata and payload."""

    sig_alg: str
    fmt_ver: int
    hash_alg: str
    key_id: str
    payload: bytes
    signature: bytes


def _b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _b64u_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def generate_signing_keypair(alg: str = "HYBRID-ED25519-SLH-DSA") -> Tuple[bytes, bytes]:
    """Generate a PQC or Hybrid signing keypair (private_key_bytes, public_key_bytes)."""
    if alg not in ALLOWED_PQC_SIGNATURE_ALGORITHMS:
        raise PQCAlgorithmError(f"Allowlist check failed: Signature algorithm '{alg}' is disallowed.")
    backend = get_backend(alg)
    return backend.generate_signature_keypair(alg)


def sign(
    payload: bytes | str,
    private_key: bytes,
    alg: str = "HYBRID-ED25519-SLH-DSA",
    key_id: str = "default",
    hash_alg: str = "SHA256",
    policy: Optional[PQCPolicy] = None,
) -> str:
    """
    Sign payload bytes or string into a self-describing OSV2-PQC$ envelope.
    Default algorithm is HYBRID-ED25519-SLH-DSA (lattice-free hybrid classical + FIPS 205 hash-based).
    """
    if policy is not None:
        policy.validate(alg, expected_kind="signature")
    elif alg not in ALLOWED_PQC_SIGNATURE_ALGORITHMS:
        raise PQCAlgorithmError(f"Allowlist check failed: Signature algorithm '{alg}' is disallowed.")

    if isinstance(payload, str):
        payload_bytes = payload.encode("utf-8")
    elif isinstance(payload, bytes):
        payload_bytes = payload
    else:
        raise TypeError(f"Payload must be bytes or str, got {type(payload)}")

    if not isinstance(private_key, bytes):
        raise TypeError("private_key must be bytes returned by generate_signing_keypair()")

    kid = key_id or "default"
    backend = get_backend(alg)
    signature = backend.sign(alg, private_key, payload_bytes)
    return f"{PQC_SIG_HEADER_PREFIX}${alg}${kid}${hash_alg}${_b64u_encode(payload_bytes)}${_b64u_encode(signature)}"


def verify(
    envelope_str: str,
    public_key: Optional[bytes] = None,
    key_resolver: Optional[Callable[[str], Optional[bytes]]] = None,
    policy: Optional[PQCPolicy] = None,
) -> PQCEnvelope:
    """
    Verify OSV2-PQC$ signature envelope with allowlist-first and optional PQCPolicy enforcement.
    Checks algorithm and policy strictly BEFORE resolving keys or running cryptography.
    """
    if not isinstance(envelope_str, str):
        raise PQCVerificationError(f"Envelope must be str, got {type(envelope_str)}")

    parts = envelope_str.split("$")
    if len(parts) != 6 or parts[0] != PQC_SIG_HEADER_PREFIX:
        raise PQCVerificationError("Invalid OSV2-PQC envelope header format")

    _, alg, key_id, hash_alg, b64_payload, b64_sig = parts

    if policy is not None:
        policy.validate(alg, expected_kind="signature")
    elif alg not in ALLOWED_PQC_SIGNATURE_ALGORITHMS:
        raise PQCAlgorithmError(f"Allowlist check failed: Signature algorithm '{alg}' is disallowed.")

    key = public_key
    if key is None and key_resolver is not None:
        key = key_resolver(key_id)
    if key is None:
        raise PQCVerificationError(f"No public key available for key_id '{key_id}'")

    try:
        payload_bytes = _b64u_decode(b64_payload)
        sig_bytes = _b64u_decode(b64_sig)
    except Exception as exc:
        raise PQCVerificationError(f"Corrupted base64 payload or signature: {exc}") from exc

    backend = get_backend(alg)
    if not backend.verify(alg, key, payload_bytes, sig_bytes):
        raise PQCVerificationError("PQC signature verification failed: invalid signature or tampered payload.")

    return PQCEnvelope(
        sig_alg=alg,
        fmt_ver=2,
        hash_alg=hash_alg,
        key_id=key_id,
        payload=payload_bytes,
        signature=sig_bytes,
    )
