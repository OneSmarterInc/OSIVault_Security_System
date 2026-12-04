"""
Django model field subclasses for encrypted text and encrypted JSON storage.
"""

import json
from django import forms
from django.db import models
from osivault.fields.crypto import encrypt, decrypt, HEADER_PREFIX


def _is_encrypted_envelope(value) -> bool:
    """Return True if value looks like an OSIVault field encryption envelope."""
    return isinstance(value, str) and value.startswith(f"{HEADER_PREFIX}$")


class _BaseEncryptedMixin:
    """Shared mixin for OSIVault encrypted Django model fields with migration deconstruction."""

    def __init__(self, *args, key=None, context=None, **kwargs):
        self.key = key
        self.context = context
        super().__init__(*args, **kwargs)

    def deconstruct(self):
        name, path, args, kwargs = super().deconstruct()
        # Preserve AAD context in migrations; never serialize raw secret key into migration files.
        if self.context is not None:
            kwargs["context"] = self.context
        return name, path, args, kwargs


class EncryptedTextField(_BaseEncryptedMixin, models.TextField):
    """
    Django TextField subclass that automatically encrypts text on save and decrypts on retrieve.
    """

    def get_prep_value(self, value):
        prep_value = super().get_prep_value(value)
        if prep_value is None:
            return None
        if _is_encrypted_envelope(prep_value):
            return prep_value
        return encrypt(str(prep_value), key=self.key, context=self.context)

    def from_db_value(self, value, expression, connection):
        if value is None:
            return None
        if _is_encrypted_envelope(value):
            return decrypt(value, key=self.key, context=self.context)
        return value

    def to_python(self, value):
        if value is None:
            return None
        if _is_encrypted_envelope(value):
            try:
                return decrypt(value, key=self.key, context=self.context)
            except Exception:
                return value
        return super().to_python(value)


class EncryptedCharField(EncryptedTextField):
    """
    Django CharField-compatible encrypted field stored as TEXT with optional blind-index flag.
    """

    def __init__(self, *args, search_hash=False, **kwargs):
        self.search_hash = search_hash
        super().__init__(*args, **kwargs)

    def deconstruct(self):
        name, path, args, kwargs = super().deconstruct()
        if self.search_hash:
            kwargs["search_hash"] = self.search_hash
        return name, path, args, kwargs

    def formfield(self, **kwargs):
        defaults = {"widget": forms.TextInput}
        defaults.update(kwargs)
        return super().formfield(**defaults)


class EncryptedJSONField(_BaseEncryptedMixin, models.JSONField):
    """
    Django model field for encrypting JSON data structures at rest.
    Subclasses models.JSONField for DRF/Form JSON compatibility while storing TEXT ciphertext.
    """

    def get_internal_type(self):
        return "TextField"

    def get_prep_value(self, value):
        if value is None:
            return None
        if _is_encrypted_envelope(value):
            return value
        json_str = json.dumps(value, allow_nan=False)
        return encrypt(json_str, key=self.key, context=self.context)

    def get_db_prep_save(self, value, connection, prepared=False):
        if prepared:
            return value
        return self.get_prep_value(value)

    def from_db_value(self, value, expression, connection):
        if value is None:
            return None
        if _is_encrypted_envelope(value):
            decrypted_str = decrypt(value, key=self.key, context=self.context)
            return json.loads(decrypted_str)
        if isinstance(value, str):
            try:
                return json.loads(value)
            except Exception:
                return value
        return value

    def to_python(self, value):
        if value is None or isinstance(value, (dict, list)):
            return value
        if _is_encrypted_envelope(value):
            try:
                decrypted_str = decrypt(value, key=self.key, context=self.context)
                return json.loads(decrypted_str)
            except Exception:
                return value
        if isinstance(value, str):
            try:
                return json.loads(value)
            except Exception:
                return value
        return super().to_python(value)
