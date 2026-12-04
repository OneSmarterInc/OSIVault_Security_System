"""
osivault.pqc.kem: Key Encapsulation + HKDF-SHA-256 + AES-256-GCM authenticated encryption (OSV2-KEM$).
"""

from __future__ import annotations

import base64
import json
import os
from typing import Optional, Tuple

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from osivault.pqc.algorithms import ALLOWED_PQC_KEM_ALGORITHMS, PQCAlgorithmError, PQCVerificationError
from osivault.pqc.backends import kem_decapsulate, kem_encapsulate, kem_generate_keypair
from osivault.pqc.policy import PQCPolicy

PQC_KEM_HEADER_PREFIX = "OSV2-KEM"


def _derive_aead_key(shared_secret: bytes, alg: str, context: str) -> bytes:
    info = f"OSV2-KEM|{alg}|{context}".encode("utf-8")
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=info,
    ).derive(shared_secret)


def generate_kem_keypair(alg: str = "X25519-AES-256-GCM") -> Tuple[bytes, bytes]:
    """Generate KEM keypair (private_key_bytes, public_key_bytes)."""
    if alg not in ALLOWED_PQC_KEM_ALGORITHMS:
        raise PQCAlgorithmError(f"Allowlist check failed: KEM algorithm '{alg}' is disallowed.")
    return kem_generate_keypair(alg)


def seal(
    plaintext: bytes | str,
    recipient_public_key: bytes,
    alg: str = "X25519-AES-256-GCM",
    key_id: str = "default",
    context: str = "",
    policy: Optional[PQCPolicy] = None,
) -> str:
    """Encapsulate an ephemeral shared secret and encrypt payload with AES-256-GCM."""
    if policy is not None:
        policy.validate(alg, expected_kind="kem")
    elif alg not in ALLOWED_PQC_KEM_ALGORITHMS:
        raise PQCAlgorithmError(f"Allowlist check failed: KEM algorithm '{alg}' is disallowed.")

    data_bytes = plaintext.encode("utf-8") if isinstance(plaintext, str) else plaintext
    if not isinstance(data_bytes, bytes):
        raise TypeError(f"Plaintext must be str or bytes, got {type(plaintext)}")

    kem_hdr, shared_secret = kem_encapsulate(alg, recipient_public_key)
    aead_key = _derive_aead_key(shared_secret, alg, context)
    nonce = os.urandom(12)
    aad = f"{PQC_KEM_HEADER_PREFIX}|{alg}|{context}".encode("utf-8")
    ct = AESGCM(aead_key).encrypt(nonce, data_bytes, aad)

    body = {
        "v": 2,
        "kem": kem_hdr.decode("utf-8"),
        "iv": base64.b64encode(nonce).decode("ascii"),
        "ct": base64.b64encode(ct).decode("ascii"),
    }
    b64_body = base64.urlsafe_b64encode(json.dumps(body, separators=(",", ":")).encode("utf-8")).decode("ascii").rstrip("=")
    kid = key_id or "default"
    return f"{PQC_KEM_HEADER_PREFIX}${alg}${kid}${b64_body}"


def unseal(
    envelope_str: str,
    recipient_private_key: bytes,
    context: str = "",
    policy: Optional[PQCPolicy] = None,
) -> bytes:
    """Verify allowlist/policy, decapsulate shared secret, and decrypt OSV2-KEM$ payload."""
    if not isinstance(envelope_str, str):
        raise PQCVerificationError(f"Envelope must be str, got {type(envelope_str)}")

    parts = envelope_str.split("$")
    if len(parts) != 4 or parts[0] != PQC_KEM_HEADER_PREFIX:
        raise PQCVerificationError("Invalid OSV2-KEM envelope header format")

    _, alg, _, b64_body = parts
    if policy is not None:
        policy.validate(alg, expected_kind="kem")
    elif alg not in ALLOWED_PQC_KEM_ALGORITHMS:
        raise PQCAlgorithmError(f"Allowlist check failed: KEM algorithm '{alg}' is disallowed.")

    try:
        pad = "=" * (-len(b64_body) % 4)
        body = json.loads(base64.urlsafe_b64decode(b64_body + pad).decode("utf-8"))
        kem_hdr = body["kem"].encode("utf-8")
        nonce = base64.b64decode(body["iv"])
        ct = base64.b64decode(body["ct"])
    except Exception as exc:
        raise PQCVerificationError(f"Corrupted OSV2-KEM envelope: {exc}") from exc

    shared_secret = kem_decapsulate(alg, recipient_private_key, kem_hdr)
    aead_key = _derive_aead_key(shared_secret, alg, context)
    aad = f"{PQC_KEM_HEADER_PREFIX}|{alg}|{context}".encode("utf-8")
    try:
        return AESGCM(aead_key).decrypt(nonce, ct, aad)
    except Exception as exc:
        raise PQCVerificationError(f"Decryption or authentication failed: {exc}") from exc
