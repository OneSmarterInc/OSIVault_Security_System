"""
osivault.pqc.backends: Pluggable cryptographic backend providers for PQC & Hybrid modes.
"""

from __future__ import annotations

import importlib.util
import json
from abc import ABC, abstractmethod
from typing import Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519

from osivault.pqc import slh_dsa
from osivault.pqc.algorithms import PQCBackendUnavailableError, PQCVerificationError


def has_liboqs() -> bool:
    """Return True if optional python-oqs (liboqs) package is installed."""
    return importlib.util.find_spec("oqs") is not None


class PQCBackend(ABC):
    """Abstract interface for PQC and hybrid signature/KEM backends."""

    @abstractmethod
    def supports(self, alg: str) -> bool:
        pass

    @abstractmethod
    def generate_signature_keypair(self, alg: str) -> Tuple[bytes, bytes]:
        pass

    @abstractmethod
    def sign(self, alg: str, private_key: bytes, message: bytes) -> bytes:
        pass

    @abstractmethod
    def verify(self, alg: str, public_key: bytes, message: bytes, signature: bytes) -> bool:
        pass


class BuiltinPQCBackend(PQCBackend):
    """
    Zero-external-C-dependency backend implementing:
      - SLH-DSA-SHA2-128f / SLH-DSA-SHAKE-128f (pure-Python stateless hash-based signatures)
      - HYBRID-ED25519-SLH-DSA (dual Ed25519 + SLH-DSA-SHA2-128f signature)
      - X25519-AES-256-GCM (ECDH KEM helper)
    """

    _SIG_ALGS = frozenset({"SLH-DSA-SHA2-128f", "SLH-DSA-SHAKE-128f", "HYBRID-ED25519-SLH-DSA"})

    def supports(self, alg: str) -> bool:
        return alg in self._SIG_ALGS or alg == "X25519-AES-256-GCM"

    def generate_signature_keypair(self, alg: str) -> Tuple[bytes, bytes]:
        if alg in ("SLH-DSA-SHA2-128f", "SLH-DSA-SHAKE-128f"):
            return slh_dsa.generate_keypair(variant=alg)

        if alg == "HYBRID-ED25519-SLH-DSA":
            ed_priv = ed25519.Ed25519PrivateKey.generate()
            ed_priv_raw = ed_priv.private_bytes(
                serialization.Encoding.Raw,
                serialization.PrivateFormat.Raw,
                serialization.NoEncryption(),
            )
            ed_pub_raw = ed_priv.public_key().public_bytes(
                serialization.Encoding.Raw,
                serialization.PublicFormat.Raw,
            )
            slh_priv, slh_pub = slh_dsa.generate_keypair(variant="SLH-DSA-SHA2-128f")
            priv_bundle = json.dumps(
                {
                    "v": 1,
                    "alg": alg,
                    "ed25519_sk": ed_priv_raw.hex(),
                    "slh_sk": slh_priv.decode("utf-8"),
                },
                separators=(",", ":"),
            ).encode("utf-8")
            pub_bundle = json.dumps(
                {
                    "v": 1,
                    "alg": alg,
                    "ed25519_pk": ed_pub_raw.hex(),
                    "slh_pk": slh_pub.decode("utf-8"),
                },
                separators=(",", ":"),
            ).encode("utf-8")
            return priv_bundle, pub_bundle

        raise PQCBackendUnavailableError(f"Algorithm '{alg}' is not a built-in signature algorithm.")

    def sign(self, alg: str, private_key: bytes, message: bytes) -> bytes:
        if alg in ("SLH-DSA-SHA2-128f", "SLH-DSA-SHAKE-128f"):
            return slh_dsa.sign(private_key, message, variant=alg)

        if alg == "HYBRID-ED25519-SLH-DSA":
            bundle = json.loads(private_key.decode("utf-8"))
            ed_priv = ed25519.Ed25519PrivateKey.from_private_bytes(bytes.fromhex(bundle["ed25519_sk"]))
            ed_sig = ed_priv.sign(message)
            slh_sig = slh_dsa.sign(bundle["slh_sk"].encode("utf-8"), message, variant="SLH-DSA-SHA2-128f")
            return json.dumps(
                {
                    "v": 1,
                    "alg": alg,
                    "ed25519_sig": ed_sig.hex(),
                    "slh_sig": slh_sig.decode("utf-8"),
                },
                separators=(",", ":"),
            ).encode("utf-8")

        raise PQCBackendUnavailableError(f"Algorithm '{alg}' is not supported by BuiltinPQCBackend.")

    def verify(self, alg: str, public_key: bytes, message: bytes, signature: bytes) -> bool:
        if alg in ("SLH-DSA-SHA2-128f", "SLH-DSA-SHAKE-128f"):
            return slh_dsa.verify(public_key, message, signature, variant=alg)

        if alg == "HYBRID-ED25519-SLH-DSA":
            try:
                pub_bundle = json.loads(public_key.decode("utf-8"))
                sig_bundle = json.loads(signature.decode("utf-8"))
                ed_pub = ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_bundle["ed25519_pk"]))
                ed_sig = bytes.fromhex(sig_bundle["ed25519_sig"])
                ed_pub.verify(ed_sig, message)
                slh_ok = slh_dsa.verify(
                    pub_bundle["slh_pk"].encode("utf-8"),
                    message,
                    sig_bundle["slh_sig"].encode("utf-8"),
                    variant="SLH-DSA-SHA2-128f",
                )
                return bool(slh_ok)
            except (InvalidSignature, Exception):
                return False

        raise PQCBackendUnavailableError(f"Algorithm '{alg}' is not supported by BuiltinPQCBackend.")


class LibOQSBackend(PQCBackend):
    """Optional liboqs-python (oqs) backend enabling ML-DSA-65, ML-KEM-768, HQC-128, and hybrids."""

    _OQS_MAP = {
        "ML-DSA-65": "ML-DSA-65",
        "HQC-128": "HQC-128",
        "ML-KEM-768": "ML-KEM-768",
    }

    def supports(self, alg: str) -> bool:
        if not has_liboqs():
            return False
        base = alg.replace("HYBRID-ED25519-", "").replace("HYBRID-X25519-", "")
        return base in self._OQS_MAP

    def generate_signature_keypair(self, alg: str) -> Tuple[bytes, bytes]:
        if not has_liboqs():
            raise PQCBackendUnavailableError(f"Install 'liboqs-python' (oqs) to use '{alg}'.")
        import oqs  # type: ignore

        is_hybrid = alg.startswith("HYBRID-ED25519-")
        oqs_name = alg.replace("HYBRID-ED25519-", "")
        with oqs.Signature(oqs_name) as signer:
            pqc_pk = signer.generate_keypair()
            pqc_sk = signer.export_secret_key()

        if not is_hybrid:
            return json.dumps({"v": 1, "alg": alg, "pqc_sk": pqc_sk.hex()}).encode(), json.dumps({"v": 1, "alg": alg, "pqc_pk": pqc_pk.hex()}).encode()

        ed_priv = ed25519.Ed25519PrivateKey.generate()
        return (
            json.dumps({
                "v": 1,
                "alg": alg,
                "ed25519_sk": ed_priv.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()).hex(),
                "pqc_sk": pqc_sk.hex(),
            }).encode(),
            json.dumps({
                "v": 1,
                "alg": alg,
                "ed25519_pk": ed_priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex(),
                "pqc_pk": pqc_pk.hex(),
            }).encode(),
        )

    def sign(self, alg: str, private_key: bytes, message: bytes) -> bytes:
        if not has_liboqs():
            raise PQCBackendUnavailableError(f"Install 'liboqs-python' (oqs) to use '{alg}'.")
        import oqs  # type: ignore

        sk = json.loads(private_key.decode("utf-8"))
        is_hybrid = alg.startswith("HYBRID-ED25519-")
        oqs_name = alg.replace("HYBRID-ED25519-", "")
        with oqs.Signature(oqs_name, secret_key=bytes.fromhex(sk["pqc_sk"])) as signer:
            pqc_sig = signer.sign(message)

        out = {"v": 1, "alg": alg, "pqc_sig": pqc_sig.hex()}
        if is_hybrid:
            ed_priv = ed25519.Ed25519PrivateKey.from_private_bytes(bytes.fromhex(sk["ed25519_sk"]))
            out["ed25519_sig"] = ed_priv.sign(message).hex()
        return json.dumps(out, separators=(",", ":")).encode("utf-8")

    def verify(self, alg: str, public_key: bytes, message: bytes, signature: bytes) -> bool:
        if not has_liboqs():
            raise PQCBackendUnavailableError(f"Install 'liboqs-python' (oqs) to use '{alg}'.")
        import oqs  # type: ignore

        try:
            pk = json.loads(public_key.decode("utf-8"))
            sig = json.loads(signature.decode("utf-8"))
            if alg.startswith("HYBRID-ED25519-"):
                ed_pub = ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(pk["ed25519_pk"]))
                ed_pub.verify(bytes.fromhex(sig["ed25519_sig"]), message)
            oqs_name = alg.replace("HYBRID-ED25519-", "")
            with oqs.Signature(oqs_name) as verifier:
                return bool(verifier.verify(message, bytes.fromhex(sig["pqc_sig"]), bytes.fromhex(pk["pqc_pk"])))
        except Exception:
            return False


_BUILTIN_BACKEND = BuiltinPQCBackend()
_LIBOQS_BACKEND = LibOQSBackend()


def get_backend(alg: str) -> PQCBackend:
    """Resolve active backend for algorithm, failing closed when external liboqs is missing."""
    if _BUILTIN_BACKEND.supports(alg):
        return _BUILTIN_BACKEND
    if _LIBOQS_BACKEND.supports(alg):
        return _LIBOQS_BACKEND
    raise PQCBackendUnavailableError(
        f"Algorithm '{alg}' requires the optional 'liboqs-python' (oqs) backend, which is not installed."
    )


def kem_generate_keypair(alg: str = "X25519-AES-256-GCM") -> Tuple[bytes, bytes]:
    """Generate KEM private/public keypair for built-in X25519 or optional liboqs (HQC-128 / ML-KEM-768)."""
    if alg == "X25519-AES-256-GCM":
        priv = x25519.X25519PrivateKey.generate()
        return (
            json.dumps({
                "v": 1,
                "alg": alg,
                "x25519_sk": priv.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()).hex(),
            }).encode("utf-8"),
            json.dumps({
                "v": 1,
                "alg": alg,
                "x25519_pk": priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex(),
            }).encode("utf-8"),
        )

    if not has_liboqs():
        raise PQCBackendUnavailableError(f"KEM algorithm '{alg}' requires optional 'liboqs-python' (oqs).")
    import oqs  # type: ignore

    is_hybrid = alg.startswith("HYBRID-X25519-")
    oqs_name = alg.replace("HYBRID-X25519-", "")
    with oqs.KeyEncapsulation(oqs_name) as kem:
        pqc_pk = kem.generate_keypair()
        pqc_sk = kem.export_secret_key()

    sk_d = {"v": 1, "alg": alg, "pqc_sk": pqc_sk.hex()}
    pk_d = {"v": 1, "alg": alg, "pqc_pk": pqc_pk.hex()}
    if is_hybrid:
        priv = x25519.X25519PrivateKey.generate()
        sk_d["x25519_sk"] = priv.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()).hex()
        pk_d["x25519_pk"] = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
    return json.dumps(sk_d).encode("utf-8"), json.dumps(pk_d).encode("utf-8")


def kem_encapsulate(alg: str, public_key: bytes) -> Tuple[bytes, bytes]:
    """Encapsulate returning (kem_header_bytes, raw_shared_secret)."""
    pk = json.loads(public_key.decode("utf-8"))
    if alg == "X25519-AES-256-GCM":
        eph_priv = x25519.X25519PrivateKey.generate()
        peer_pub = x25519.X25519PublicKey.from_public_bytes(bytes.fromhex(pk["x25519_pk"]))
        shared = eph_priv.exchange(peer_pub)
        eph_pub_hex = eph_priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
        return json.dumps({"eph_pk": eph_pub_hex}).encode("utf-8"), shared

    if not has_liboqs():
        raise PQCBackendUnavailableError(f"KEM algorithm '{alg}' requires optional 'liboqs-python' (oqs).")
    import oqs  # type: ignore

    is_hybrid = alg.startswith("HYBRID-X25519-")
    oqs_name = alg.replace("HYBRID-X25519-", "")
    with oqs.KeyEncapsulation(oqs_name) as kem:
        pqc_ct, pqc_ss = kem.encap_secret(bytes.fromhex(pk["pqc_pk"]))
    hdr = {"pqc_ct": pqc_ct.hex()}
    if not is_hybrid:
        return json.dumps(hdr).encode("utf-8"), pqc_ss
    eph_priv = x25519.X25519PrivateKey.generate()
    peer_pub = x25519.X25519PublicKey.from_public_bytes(bytes.fromhex(pk["x25519_pk"]))
    ec_ss = eph_priv.exchange(peer_pub)
    hdr["eph_pk"] = eph_priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
    return json.dumps(hdr).encode("utf-8"), ec_ss + pqc_ss


def kem_decapsulate(alg: str, private_key: bytes, kem_header: bytes) -> bytes:
    """Decapsulate returning raw shared secret."""
    try:
        sk = json.loads(private_key.decode("utf-8"))
        hdr = json.loads(kem_header.decode("utf-8"))
    except Exception as exc:
        raise PQCVerificationError(f"Corrupted KEM key or header: {exc}") from exc

    if alg == "X25519-AES-256-GCM":
        priv = x25519.X25519PrivateKey.from_private_bytes(bytes.fromhex(sk["x25519_sk"]))
        eph_pub = x25519.X25519PublicKey.from_public_bytes(bytes.fromhex(hdr["eph_pk"]))
        return priv.exchange(eph_pub)

    if not has_liboqs():
        raise PQCBackendUnavailableError(f"KEM algorithm '{alg}' requires optional 'liboqs-python' (oqs).")
    import oqs  # type: ignore

    is_hybrid = alg.startswith("HYBRID-X25519-")
    oqs_name = alg.replace("HYBRID-X25519-", "")
    with oqs.KeyEncapsulation(oqs_name, secret_key=bytes.fromhex(sk["pqc_sk"])) as kem:
        pqc_ss = kem.decap_secret(bytes.fromhex(hdr["pqc_ct"]))
    if not is_hybrid:
        return pqc_ss
    priv = x25519.X25519PrivateKey.from_private_bytes(bytes.fromhex(sk["x25519_sk"]))
    eph_pub = x25519.X25519PublicKey.from_public_bytes(bytes.fromhex(hdr["eph_pk"]))
    return priv.exchange(eph_pub) + pqc_ss
