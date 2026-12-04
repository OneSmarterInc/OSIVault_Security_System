"""
JWT session and service token issuance, verification, and JWKS endpoint generator.
Wrapped behind osivault.sign for crypto-agility and allowlist-first verification.
"""

import os
import time
import json
import uuid
import base64
from typing import Any
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ed25519
from osivault.sign import sign, verify as sign_verify, Envelope, SignatureVerificationError, ALLOWED_SIGNATURE_ALGORITHMS


class TokenError(Exception):
    """Raised when token issuance, verification, or JWKS parsing fails."""
    pass


def _int_to_base64url(val: int) -> str:
    """Helper to convert positive integer to base64url string (RFC 7518)."""
    b = val.to_bytes((val.bit_length() + 7) // 8, byteorder="big")
    return base64.urlsafe_b64encode(b).decode("ascii").rstrip("=")


def _base64url_to_int(b64_str: str) -> int:
    """Helper to convert base64url string back to integer (RFC 7518)."""
    padding = "=" * (-len(b64_str) % 4)
    b = base64.urlsafe_b64decode(b64_str + padding)
    return int.from_bytes(b, byteorder="big")


def jwks_document(keys: list[tuple[Any, str, str]]) -> dict[str, list[dict[str, str]]]:
    """
    Generate an RFC 7517 compliant JWKS JSON dictionary from a list of (public_key, key_id, alg) tuples.
    """
    jwks_keys = []
    for entry in keys:
        pub_key, kid, alg = entry
        if isinstance(pub_key, rsa.RSAPublicKey):
            numbers = pub_key.public_numbers()
            n_b64 = _int_to_base64url(numbers.n)
            e_b64 = _int_to_base64url(numbers.e)
            jwks_keys.append({
                "kty": "RSA",
                "use": "sig",
                "alg": alg,
                "kid": kid,
                "n": n_b64,
                "e": e_b64,
            })
        elif hasattr(pub_key, "public_bytes_raw"):
            # RFC 8037 compliant Ed25519 OKP representation
            raw_bytes = pub_key.public_bytes_raw()
            x_b64 = base64.urlsafe_b64encode(raw_bytes).decode("ascii").rstrip("=")
            jwks_keys.append({
                "kty": "OKP",
                "crv": "Ed25519",
                "use": "sig",
                "alg": alg,
                "kid": kid,
                "x": x_b64,
            })
        else:
            # Fallback for other key types
            jwks_keys.append({
                "kty": "OKP",
                "crv": "Ed25519",
                "use": "sig",
                "alg": alg,
                "kid": kid,
            })

    return {"keys": jwks_keys}


_DEFAULT_SYSTEM_KEY: Any = None
_DEFAULT_SYSTEM_KID: str = "default"
_ENV_KEY_CACHE: dict[str, tuple[str, Any, str]] = {}


def _get_django_setting(name: str, default: Any = None) -> Any:
    try:
        from django.conf import settings
        if settings.configured:
            return getattr(settings, name, default)
    except Exception:
        pass
    return default


def _read_pem_value(raw_val: Any) -> bytes:
    if isinstance(raw_val, bytes):
        return raw_val
    val = str(raw_val).strip()
    if val.startswith("file://"):
        val = val[7:]
    if "-----BEGIN" not in val and os.path.exists(val):
        with open(val, "rb") as f:
            return f.read()
    return val.replace("\\n", "\n").encode("utf-8")


def _load_configured_private_key() -> tuple[Any, str] | None:
    raw_val = os.environ.get("OSIVAULT_TOKEN_PRIVATE_KEY") or _get_django_setting("OSIVAULT_TOKEN_PRIVATE_KEY")
    if not raw_val:
        return None
    kid = (
        os.environ.get("OSIVAULT_TOKEN_KEY_ID")
        or _get_django_setting("OSIVAULT_TOKEN_KEY_ID")
        or "env-key"
    )
    cache_marker = f"{raw_val!r}:{kid}"
    cached = _ENV_KEY_CACHE.get("priv")
    if cached and cached[0] == cache_marker:
        return cached[1], cached[2]
    passphrase = os.environ.get("OSIVAULT_TOKEN_KEY_PASSPHRASE") or _get_django_setting("OSIVAULT_TOKEN_KEY_PASSPHRASE")
    pwd_bytes = passphrase.encode("utf-8") if isinstance(passphrase, str) and passphrase else None
    key_obj = serialization.load_pem_private_key(_read_pem_value(raw_val), password=pwd_bytes)
    _ENV_KEY_CACHE["priv"] = (cache_marker, key_obj, str(kid))
    return key_obj, str(kid)


def _load_configured_public_key() -> Any | None:
    raw_pub = os.environ.get("OSIVAULT_TOKEN_PUBLIC_KEY") or _get_django_setting("OSIVAULT_TOKEN_PUBLIC_KEY")
    if raw_pub:
        cache_marker = f"pub:{raw_pub!r}"
        cached = _ENV_KEY_CACHE.get("pub")
        if cached and cached[0] == cache_marker:
            return cached[1]
        pub_obj = serialization.load_pem_public_key(_read_pem_value(raw_pub))
        _ENV_KEY_CACHE["pub"] = (cache_marker, pub_obj, "")
        return pub_obj
    priv_pair = _load_configured_private_key()
    if priv_pair is not None:
        return priv_pair[0].public_key()
    return None


def _get_default_private_key() -> tuple[Any, str]:
    global _DEFAULT_SYSTEM_KEY, _DEFAULT_SYSTEM_KID
    configured = _load_configured_private_key()
    if configured is not None:
        return configured

    env_mode = (os.environ.get("ENVIRONMENT") or str(_get_django_setting("ENVIRONMENT", "") or "")).strip().lower()
    if env_mode in ("production", "prod"):
        raise TokenError(
            "Production fails closed: set OSIVAULT_TOKEN_PRIVATE_KEY or pass explicit private_key to issue()."
        )

    if _DEFAULT_SYSTEM_KEY is None:
        _DEFAULT_SYSTEM_KEY, _, _DEFAULT_SYSTEM_KID = rotate()
    return _DEFAULT_SYSTEM_KEY, _DEFAULT_SYSTEM_KID


def issue(
    claims: dict[str, Any],
    private_key: Any = None,
    key_id: str = "default",
    ttl_seconds: int = 3600,
    alg: str | None = None,
) -> str:
    """
    Issue a signed JWT token wrapping claims and expiration timestamps behind osivault.sign.
    When `alg` is omitted, infers 'Ed25519' for Ed25519 private keys or defaults to 'RS256'.
    """
    if alg is not None and alg not in ALLOWED_SIGNATURE_ALGORITHMS:
        raise TokenError(f"Allowlist check failed: Algorithm '{alg}' is disallowed.")

    if private_key is None:
        private_key, auto_kid = _get_default_private_key()
        if key_id == "default":
            key_id = auto_kid

    if alg is None:
        alg = "Ed25519" if isinstance(private_key, ed25519.Ed25519PrivateKey) else "RS256"
    elif alg not in ALLOWED_SIGNATURE_ALGORITHMS:
        raise TokenError(f"Allowlist check failed: Algorithm '{alg}' is disallowed.")

    now = int(time.time())
    token_claims = claims.copy()
    token_claims.setdefault("iat", now)
    token_claims.setdefault("exp", now + ttl_seconds)
    token_claims.setdefault("jti", uuid.uuid4().hex)

    header = {
        "alg": alg,
        "typ": "JWT",
        "kid": key_id,
    }

    header_json = json.dumps(header, separators=(",", ":")).encode("utf-8")
    payload_json = json.dumps(token_claims, separators=(",", ":")).encode("utf-8")

    header_b64 = base64.urlsafe_b64encode(header_json).decode("ascii").rstrip("=")
    payload_b64 = base64.urlsafe_b64encode(payload_json).decode("ascii").rstrip("=")

    signing_input = f"{header_b64}.{payload_b64}"

    # Sign using osivault.sign
    try:
        sig_envelope_str = sign(signing_input, key=private_key, alg=alg, key_id=key_id)
        parts = sig_envelope_str.split("$")
        sig_b64 = parts[5]
    except Exception as e:
        raise TokenError(f"Token signing failed: {str(e)}") from e

    return f"{header_b64}.{payload_b64}.{sig_b64}"


def verify(
    token: str,
    public_key_or_jwks: Any = None,
    expected_issuer: str | None = None,
) -> dict[str, Any]:
    """
    Verify JWT token signature, expiration, and claims.
    Uses allowlist-first verification via osivault.sign.
    """
    if not isinstance(token, str):
        raise TokenError(f"Token must be str, got {type(token)}")

    parts = token.split(".")
    if len(parts) != 3:
        raise TokenError("Invalid JWT token format (expected header.payload.signature)")

    header_b64, payload_b64, sig_b64 = parts

    try:
        header_padding = "=" * (-len(header_b64) % 4)
        header_bytes = base64.urlsafe_b64decode(header_b64 + header_padding)
        header = json.loads(header_bytes.decode("utf-8"))

        payload_padding = "=" * (-len(payload_b64) % 4)
        payload_bytes = base64.urlsafe_b64decode(payload_b64 + payload_padding)
        payload = json.loads(payload_bytes.decode("utf-8"))
        if not isinstance(header, dict) or not isinstance(payload, dict):
            raise ValueError("JWT header and payload must decode to JSON objects")
    except Exception as e:
        raise TokenError(f"Corrupted base64 or JSON structure in token: {str(e)}") from e

    alg = header.get("alg")
    kid = header.get("kid", "default")

    if alg not in ALLOWED_SIGNATURE_ALGORITHMS:
        raise TokenError(f"Allowlist check failed: Token algorithm '{alg}' is disallowed.")

    # Resolve public key
    public_key = None
    if isinstance(public_key_or_jwks, dict) and "keys" in public_key_or_jwks:
        for k in public_key_or_jwks["keys"]:
            if k.get("kid") == kid or len(public_key_or_jwks["keys"]) == 1:
                if k.get("kty") == "RSA" and "n" in k and "e" in k:
                    n = _base64url_to_int(k["n"])
                    e = _base64url_to_int(k["e"])
                    public_key = rsa.RSAPublicNumbers(e, n).public_key()
                    break
                elif k.get("kty") == "OKP" and k.get("crv") == "Ed25519" and "x" in k:
                    from cryptography.hazmat.primitives.asymmetric import ed25519
                    x_pad = "=" * (-len(k["x"]) % 4)
                    raw_bytes = base64.urlsafe_b64decode(k["x"] + x_pad)
                    public_key = ed25519.Ed25519PublicKey.from_public_bytes(raw_bytes)
                    break
        if public_key is None:
            raise TokenError(f"Unable to resolve verification key for key_id '{kid}' from provided JWKS.")
    elif public_key_or_jwks is not None:
        public_key = public_key_or_jwks
    else:
        public_key = _load_configured_public_key()
        if public_key is None and _DEFAULT_SYSTEM_KEY is not None:
            public_key = _DEFAULT_SYSTEM_KEY.public_key()
        if public_key is None:
            raise TokenError(f"Unable to resolve verification key for key_id '{kid}'")

    signing_input = f"{header_b64}.{payload_b64}"
    envelope_str = f"OSV1-SIG${alg}${kid}$SHA256${base64.urlsafe_b64encode(signing_input.encode('utf-8')).decode('ascii').rstrip('=')}${sig_b64}"

    try:
        sign_verify(envelope_str, public_key=public_key)
    except SignatureVerificationError as e:
        raise TokenError(f"Token signature verification failed: {str(e)}") from e

    # Claims Validation
    now = int(time.time())
    exp = payload.get("exp")
    if exp is not None and (isinstance(exp, bool) or not isinstance(exp, (int, float))):
        raise TokenError(f"Invalid 'exp' claim type: {type(exp)}")
    if exp is not None and now >= exp:
        raise TokenError(f"Token has expired (exp: {exp}, now: {now})")

    nbf = payload.get("nbf")
    if nbf is not None and (isinstance(nbf, bool) or not isinstance(nbf, (int, float))):
        raise TokenError(f"Invalid 'nbf' claim type: {type(nbf)}")
    if nbf is not None and now < nbf:
        raise TokenError(f"Token not valid yet (nbf: {nbf}, now: {now})")

    if expected_issuer is not None:
        iss = payload.get("iss")
        if iss != expected_issuer:
            raise TokenError(f"Issuer mismatch: expected '{expected_issuer}', got '{iss}'")

    return payload


def rotate(alg: str = "RS256") -> tuple[Any, Any, str]:
    """
    Generate a fresh token signing keypair (RS256 RSA-2048 or Ed25519) and key identifier.
    """
    if alg == "RS256":
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    elif alg == "Ed25519":
        private_key = ed25519.Ed25519PrivateKey.generate()
    else:
        raise TokenError(f"Allowlist check failed: Unsupported key rotation algorithm '{alg}'.")
    public_key = private_key.public_key()
    kid = f"key-{uuid.uuid4().hex[:8]}"
    return private_key, public_key, kid
