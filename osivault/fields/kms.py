"""
KMS Key Management Provider interface and implementations for OSIVault fields.
"""

import os
import base64
import logging
from abc import ABC, abstractmethod

logger = logging.getLogger(__name__)


def _get_django_setting(name: str, default=None):
    """Safely read an attribute from Django settings only when Django is configured."""
    try:
        from django.conf import settings
        if settings.configured:
            return getattr(settings, name, default)
    except Exception:
        pass
    return default


def _is_production_env() -> bool:
    """Detect production via ENVIRONMENT env var or configured Django settings.ENVIRONMENT."""
    env_name = os.environ.get("ENVIRONMENT", "").strip().lower()
    if not env_name:
        env_val = _get_django_setting("ENVIRONMENT", "")
        env_name = str(env_val).strip().lower() if env_val is not None else ""
    return env_name in ("production", "prod")


class BaseKMSProvider(ABC):
    """
    Abstract Base Class for Key Management System (KMS) providers.
    """

    @abstractmethod
    def get_master_key(self, key_id: str | None = None) -> bytes:
        """Return 32-byte raw master key for field encryption."""
        pass


class LocalKeyringProvider(BaseKMSProvider):
    """
    Local environment keyring provider for development and testing.
    Priority order: explicit caller key -> OSIVAULT_FIELD_KEY env var ->
    Django settings.OSIVAULT_FIELD_KEY -> fallback_key -> dev default (fails closed in prod).
    """

    def __init__(self, fallback_key: bytes | str | None = None, explicit_key: bytes | str | None = None):
        self.fallback_key = fallback_key
        self.explicit_key = explicit_key

    def get_master_key(self, key_id: str | None = None) -> bytes:
        if self.explicit_key is not None:
            return self._format_key(self.explicit_key)

        env_key = os.environ.get("OSIVAULT_FIELD_KEY")
        if env_key:
            return self._format_key(env_key)

        settings_key = _get_django_setting("OSIVAULT_FIELD_KEY")
        if settings_key:
            return self._format_key(settings_key)

        if self.fallback_key is not None:
            return self._format_key(self.fallback_key)

        # Fail closed in production, fallback in dev with warning
        if _is_production_env():
            raise ValueError("OSIVAULT_FIELD_KEY environment variable is missing in production environment!")

        logger.warning("OSIVAULT_FIELD_KEY is unconfigured. Using dev/test deterministic fallback key.")
        return b"osivault-dev-local-master-key-32b!"[:32]

    def _format_key(self, key: bytes | str) -> bytes:
        if isinstance(key, bytes):
            if len(key) == 32:
                return key
            return key.ljust(32, b"\0")[:32]
        if isinstance(key, str):
            # Support explicit hex:<64-hex> format for full 256-bit keys; reject malformed hex: values
            if key.startswith("hex:"):
                if len(key) != 68:
                    raise ValueError("Invalid 'hex:' master key length; expected 'hex:' followed by 64 hex characters.")
                try:
                    return bytes.fromhex(key[4:])
                except ValueError as e:
                    raise ValueError("Invalid 'hex:' master key characters; expected valid hexadecimal.") from e
            # Try strict base64 (reject strings with non-base64 characters)
            try:
                decoded = base64.b64decode(key, validate=True)
                if len(decoded) == 32:
                    return decoded
            except Exception:
                pass
            raw = key.encode("utf-8")
            return raw.ljust(32, b"\0")[:32]
        raise TypeError(f"Invalid key type: {type(key)}")


class AWSKMSProvider(BaseKMSProvider):
    """
    AWS KMS provider for production envelope encryption.
    """

    def __init__(self, aws_region: str | None = None, default_key_id: str | None = None):
        self.aws_region = aws_region or os.environ.get("AWS_DEFAULT_REGION", "us-east-1")
        self.default_key_id = default_key_id or os.environ.get("AWS_KMS_KEY_ID")

    def get_master_key(self, key_id: str | None = None) -> bytes:
        target_key_id = key_id or self.default_key_id
        if not target_key_id:
            raise ValueError("AWS KMS key_id must be provided or set via AWS_KMS_KEY_ID")

        try:
            import boto3
            client = boto3.client("kms", region_name=self.aws_region)
            response = client.generate_data_key(
                KeyId=target_key_id,
                KeySpec="AES_256"
            )
            return response["Plaintext"]
        except ImportError:
            raise RuntimeError("boto3 package is required to use AWSKMSProvider")
        except Exception as e:
            raise RuntimeError(f"AWS KMS DataKey generation failed: {str(e)}") from e
