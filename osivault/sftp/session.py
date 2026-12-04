"""
osivault.sftp.session: Modular Hardware-Gated Inspection Session Manager.
Enables privileged superusers to authenticate once via YubiKey to establish a time-bounded,
tamper-evident inspection session for reviewing multiple ciphertext files without repeated hardware taps.
"""

import os
import json
import time
import hmac
import uuid
import hashlib
import tempfile
from typing import Optional, Dict, Any
from django.conf import settings


SESSION_FILE_PATH = os.path.join(tempfile.gettempdir(), ".osivault_sftp_session.ticket")


def get_session_file_path() -> str:
    """Resolve per-project SFTP session ticket path or default SESSION_FILE_PATH."""
    env_path = os.environ.get("OSIVAULT_SFTP_SESSION_FILE", "").strip()
    if env_path:
        return env_path
    try:
        if settings.configured:
            cfg_path = getattr(settings, "OSIVAULT_SFTP_SESSION_FILE", None)
            if cfg_path:
                return os.fspath(cfg_path)
    except Exception:
        pass
    return SESSION_FILE_PATH


def _get_signing_key() -> bytes:
    """Retrieve or derive HMAC secret key for session ticket integrity."""
    raw_key = os.environ.get("OSIVAULT_SFTP_SESSION_SECRET", "").strip()
    if not raw_key:
        try:
            if settings.configured:
                raw_key = getattr(settings, "OSIVAULT_SFTP_SESSION_SECRET", None) or getattr(settings, "SECRET_KEY", None)
        except Exception:
            raw_key = None
    if not raw_key:
        raw_key = "osivault_sftp_session_secret_key_default"
    return hashlib.sha256(str(raw_key).encode("utf-8")).digest()


def _compute_ticket_signature(data: Dict[str, Any]) -> str:
    """Generate SHA-256 HMAC over canonical session ticket payload."""
    payload_copy = {k: v for k, v in data.items() if k != "signature"}
    canonical = json.dumps(payload_copy, sort_keys=True, separators=(",", ":"))
    key = _get_signing_key()
    return hmac.new(key, canonical.encode("utf-8"), hashlib.sha256).hexdigest()


def create_session(
    superuser: Any,
    yubikey: Any,
    duration_minutes: int = 60
) -> Dict[str, Any]:
    """
    Establish a new cryptographically signed inspection session after verified YubiKey touch.
    """
    now = time.time()
    expires_at = now + (duration_minutes * 60)
    session_id = f"OSIV-SESS-{uuid.uuid4().hex[:12].upper()}"

    ticket_data = {
        "session_id": session_id,
        "superuser_id": superuser.id,
        "username": superuser.username,
        "email": superuser.email,
        "yubikey_id": yubikey.id,
        "yubikey_label": yubikey.key_label,
        "yubikey_slot": yubikey.slot_type,
        "created_at": now,
        "expires_at": expires_at,
        "duration_minutes": duration_minutes,
        "files_viewed_count": 0,
    }

    ticket_data["signature"] = _compute_ticket_signature(ticket_data)

    session_path = get_session_file_path()
    os.makedirs(os.path.dirname(os.path.abspath(session_path)), exist_ok=True)
    with open(session_path, "w", encoding="utf-8") as f:
        json.dump(ticket_data, f, indent=2)

    try:
        os.chmod(session_path, 0o600)
    except Exception:
        pass

    from osivault.sftp.utils import _append_sftp_audit
    _append_sftp_audit(
        actor=superuser.username,
        resource_type="SFTPSession",
        resource_id=session_id,
        action="SECURITY_SFTP_SESSION_ACTIVATED",
        new_values={
            "session_id": session_id,
            "duration_minutes": duration_minutes,
            "expires_at": expires_at,
            "yubikey_slot": yubikey.slot_type,
        },
        legacy_event_type="SECURITY_SFTP_SESSION_ACTIVATED",
    )

    return ticket_data


def get_active_session() -> Optional[Dict[str, Any]]:
    """
    Validate and return the currently active session ticket if valid and unexpired.
    Returns None if no session exists, if expired, or if tampered with.
    """
    session_path = get_session_file_path()
    if not os.path.exists(session_path):
        return None

    try:
        with open(session_path, "r", encoding="utf-8") as f:
            ticket = json.load(f)
    except Exception:
        _shred_session_file()
        return None

    # Validate HMAC signature
    stored_sig = ticket.get("signature")
    expected_sig = _compute_ticket_signature(ticket)
    if not stored_sig or not hmac.compare_digest(stored_sig, expected_sig):
        _shred_session_file()
        return None

    # Validate expiration
    now = time.time()
    if now >= ticket.get("expires_at", 0):
        _shred_session_file()
        return None

    # Attach computed remaining time
    ticket["remaining_seconds"] = max(0, int(ticket["expires_at"] - now))
    ticket["remaining_minutes"] = max(0, int(ticket["remaining_seconds"] / 60))

    return ticket


def record_session_file_view(filename: str, sha256_hash: str) -> Optional[int]:
    """
    Increment the file view counter in the active session ticket and update the signature.
    """
    session = get_active_session()
    if not session:
        return None

    session["files_viewed_count"] = session.get("files_viewed_count", 0) + 1
    session.pop("remaining_seconds", None)
    session.pop("remaining_minutes", None)
    session["signature"] = _compute_ticket_signature(session)

    try:
        with open(get_session_file_path(), "w", encoding="utf-8") as f:
            json.dump(session, f, indent=2)
    except Exception:
        pass

    return session["files_viewed_count"]


def _shred_session_file():
    """Securely overwrite and remove session ticket file."""
    session_path = get_session_file_path()
    if os.path.exists(session_path):
        try:
            file_len = os.path.getsize(session_path)
            with open(session_path, "wb") as f:
                f.write(b"\x00" * max(file_len, 256))
            os.remove(session_path)
        except Exception:
            try:
                os.remove(session_path)
            except Exception:
                pass


def deactivate_session(superuser: Optional[Any] = None) -> bool:
    """
    Deactivate and shred the current active inspection session ticket.
    """
    session = get_active_session()
    session_id = session.get("session_id") if session else "UNKNOWN"
    actor_name = superuser.username if superuser else (session.get("username") if session else "SYSTEM")

    _shred_session_file()

    from osivault.sftp.utils import _append_sftp_audit
    _append_sftp_audit(
        actor=actor_name,
        resource_type="SFTPSession",
        resource_id=str(session_id),
        action="SECURITY_SFTP_SESSION_DEACTIVATED",
        new_values={"session_id": session_id, "status": "TERMINATED"},
        legacy_event_type="SECURITY_SFTP_SESSION_DEACTIVATED",
    )

    return True
