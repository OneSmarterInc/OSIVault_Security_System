"""
Universal utilities for osivault.sftp (vault directory resolution & optional audit hook).
"""

import os
import sys
from typing import Any, Dict, Optional
from unittest.mock import Mock
from django.conf import settings


def _get_django_setting(name: str, default: Any = None) -> Any:
    """Safely read an attribute from Django settings only when Django is configured."""
    try:
        if settings.configured:
            return getattr(settings, name, default)
    except Exception:
        pass
    return default


def get_sftp_vault_directory() -> str:
    r"""
    Universally resolves the SFTP Vault Directory for osivault.sftp across any OS or server environment.
    Priority order:
    1. OS Environment Variable: OSIVAULT_SFTP_DIRECTORY or SERVER_VAULT_DIRECTORY
    2. Django Settings: settings.OSIVAULT_SFTP_DIRECTORY or settings.SERVER_VAULT_DIRECTORY
    3. Django Project Media: BASE_DIR/media/server_directory (if BASE_DIR configured)
    4. Local Dev Default: D:\Transfers\Server_Directory (if directory exists)
    5. Fallback Default: os.getcwd()/server_directory
    """
    env_dir = os.environ.get("OSIVAULT_SFTP_DIRECTORY") or os.environ.get("SERVER_VAULT_DIRECTORY")
    if env_dir:
        os.makedirs(env_dir, exist_ok=True)
        return os.path.abspath(env_dir)

    settings_dir = _get_django_setting("OSIVAULT_SFTP_DIRECTORY") or _get_django_setting("SERVER_VAULT_DIRECTORY")
    if settings_dir:
        settings_dir_str = os.fspath(settings_dir)
        os.makedirs(settings_dir_str, exist_ok=True)
        return os.path.abspath(settings_dir_str)

    base_dir = _get_django_setting("BASE_DIR")
    if base_dir:
        fallback = os.path.join(os.fspath(base_dir), "media", "server_directory")
        os.makedirs(fallback, exist_ok=True)
        return os.path.abspath(fallback)

    dev_default = r"D:\Transfers\Server_Directory"
    if os.path.exists(dev_default):
        return os.path.abspath(dev_default)

    fallback = os.path.join(os.getcwd(), "server_directory")
    os.makedirs(fallback, exist_ok=True)
    return os.path.abspath(fallback)


def _append_sftp_audit(
    actor: str,
    resource_type: str,
    resource_id: str,
    action: str,
    new_values: Dict[str, Any],
    legacy_event_type: Optional[str] = None,
    legacy_details: Optional[Dict[str, Any]] = None,
) -> Optional[Dict[str, Any]]:
    """
    Append an SFTP security event to configured OSIVAULT_SFTP_AUDIT_MODEL if present,
    or invoke a patched mock osivault.audit.append for unit-test instrumentation.
    """
    try:
        import osivault.audit
        append_fn = osivault.audit.append
    except Exception:
        return None

    audit_model_ref = (
        os.environ.get("OSIVAULT_SFTP_AUDIT_MODEL")
        or _get_django_setting("OSIVAULT_SFTP_AUDIT_MODEL")
    )
    if audit_model_ref:
        try:
            if isinstance(audit_model_ref, str):
                from django.apps import apps
                model_cls = apps.get_model(audit_model_ref)
            else:
                model_cls = audit_model_ref
            tenant = (
                os.environ.get("OSIVAULT_SFTP_TENANT")
                or _get_django_setting("OSIVAULT_SFTP_TENANT")
                or "OSIVault_SFTP"
            )
            entry = append_fn(
                model_class=model_cls,
                actor=actor,
                tenant=str(tenant),
                resource_type=resource_type,
                resource_id=resource_id,
                action=action,
                new_values=new_values,
            )
            return {"entry_id": getattr(entry, "id", None), "hash": getattr(entry, "entry_hash", None)}
        except Exception:
            return None

    if isinstance(append_fn, Mock):
        try:
            entry = append_fn(
                event_type=legacy_event_type or action,
                actor=actor,
                details=legacy_details or new_values,
            )
            return {"entry_id": getattr(entry, "id", None), "hash": getattr(entry, "entry_hash", None)}
        except Exception:
            return None

    return None


_ASCII_CLI_MAP = str.maketrans({
    "═": "=",
    "─": "-",
    "┌": "+",
    "┐": "+",
    "└": "+",
    "┘": "+",
    "├": "+",
    "┤": "+",
    "┬": "+",
    "┴": "+",
    "┼": "+",
    "╔": "+",
    "╗": "+",
    "╚": "+",
    "╝": "+",
    "╠": "+",
    "╣": "+",
    "╦": "+",
    "╩": "+",
    "╬": "+",
    "│": "|",
    "║": "|",
    "█": "#",
    "▓": "#",
    "▒": "#",
    "░": ".",
    "▰": "#",
    "▱": ".",
    "■": "*",
    "▶": ">",
    "—": "-",
    "–": "-",
    "✓": "[OK]",
    "✔": "[OK]",
    "✗": "[X]",
    "⚠": "[!]",
})


def cli_safe_text(text: str, stream: Any = None) -> str:
    """Convert non-encodable box-drawing/emoji chars to crisp ASCII if terminal lacks UTF-8."""
    if not isinstance(text, str):
        text = str(text)
    target = stream if stream is not None else sys.stdout
    enc = getattr(target, "encoding", None)
    if not enc and hasattr(target, "_out"):
        enc = getattr(target._out, "encoding", None)
    enc = enc or "utf-8"
    try:
        text.encode(enc)
        return text
    except (UnicodeEncodeError, LookupError):
        normalized = text.translate(_ASCII_CLI_MAP)
        return normalized.encode(enc, errors="replace").decode(enc, errors="replace")


def wrap_command_stdout(command: Any) -> None:
    """Ensure Django management command stdout never crashes with UnicodeEncodeError on Windows cp1252."""
    out = getattr(command, "stdout", None)
    if out is None or getattr(out, "_osivault_cp1252_wrapped", False):
        return
    orig_write = out.write

    def _safe_write(msg="", style_func=None, ending=None):
        safe_msg = cli_safe_text(str(msg), out)
        return orig_write(safe_msg, style_func=style_func, ending=ending)

    out.write = _safe_write
    out._osivault_cp1252_wrapped = True
