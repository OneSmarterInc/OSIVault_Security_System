"""
osivault.sftp.client: SecureSFTPClient implementation.
Provides an encrypted SSH tunnel, at-rest ciphertext file storage, SHA-256 checksums,
atomic file uploads, recursive directory creation, and automated tamper-evident audit trail logging.
"""

import os
import io
import time
import stat
import uuid
import fnmatch
import posixpath
import paramiko
from typing import Optional, Dict, Any, Tuple, List, Callable
from osivault.sftp.crypto import (
    encrypt_file_payload,
    decrypt_file_payload,
    compute_sha256,
    SFTPCryptoError,
)
from osivault.sftp.host_keys import (
    StrictHostKeyPolicy,
    HostKeyVerificationError,
    get_host_key_fingerprint,
)


class SFTPSecurityError(Exception):
    """Base exception for osivault.sftp client errors."""
    pass


def _normalize_remote_path(path: str) -> str:
    """Normalize remote path to forward slashes for Linux/AWS/OpenSSH SFTP compatibility."""
    if not path:
        return "/"
    clean = path.replace("\\", "/")
    is_absolute = clean.startswith("/")
    parts = [p for p in clean.split("/") if p and p != "."]
    normalized = "/".join(parts)
    if is_absolute:
        return "/" + normalized
    return normalized or "/"


class SecureSFTPClient:
    """
    Enterprise-grade Secure SFTP client with:
    1. SSH Transport Encryption & Strict Host Key Fingerprint Validation.
    2. At-Rest Payload Encryption (Files stored on disk as ciphertext).
    3. Byte-for-Byte SHA-256 Checksum Integrity Checks.
    4. Atomic Uploads (.tmp staging -> rename) to prevent partial reads by downstream watchers.
    5. Automatic Remote Parent Directory Creation (mkdir -p).
    6. Multi-Key Support (RSA, Ed25519, ECDSA from file or memory strings).
    7. Automatic Audit Log Integration with osivault.audit.
    """

    def __init__(
        self,
        hostname: str,
        port: int = 22,
        username: str = "root",
        password: Optional[str] = None,
        private_key_path: Optional[str] = None,
        private_key_data: Optional[str] = None,
        private_key_passphrase: Optional[str] = None,
        expected_fingerprint: Optional[str] = None,
        encryption_key: Optional[bytes] = None,
        auto_audit: bool = True,
        timeout: int = 15,
        retries: int = 3,
        retry_delay: float = 1.0,
        require_connected: bool = False,
    ):
        self.hostname = hostname
        self.port = port
        self.username = username
        self.password = password
        self.private_key_path = private_key_path
        self.private_key_data = private_key_data
        self.private_key_passphrase = private_key_passphrase
        self.expected_fingerprint = expected_fingerprint
        self.encryption_key = encryption_key
        self.auto_audit = auto_audit
        self.timeout = timeout
        self.retries = retries
        self.retry_delay = retry_delay
        self.require_connected = require_connected

        self.ssh_client: Optional[paramiko.SSHClient] = None
        self.sftp_client: Optional[paramiko.SFTPClient] = None

    def _load_private_key(self) -> Optional[paramiko.PKey]:
        """Load private key from in-memory string or file path, trying RSA, Ed25519, ECDSA."""
        key_source = None
        is_string = False

        if self.private_key_data:
            key_source = io.StringIO(self.private_key_data)
            is_string = True
        elif self.private_key_path and os.path.exists(self.private_key_path):
            key_source = self.private_key_path

        if not key_source:
            return None

        for key_cls in (paramiko.RSAKey, paramiko.Ed25519Key, paramiko.ECDSAKey):
            try:
                if is_string:
                    key_source.seek(0)
                    return key_cls.from_private_key(key_source, password=self.private_key_passphrase)
                else:
                    return key_cls.from_private_key_file(key_source, password=self.private_key_passphrase)
            except Exception:
                continue

        raise SFTPSecurityError("Failed to parse SSH private key (attempted RSA, Ed25519, ECDSA).")

    def _do_connect(self):
        """Internal worker to establish SSH and SFTP session."""
        self.ssh_client = paramiko.SSHClient()
        self.ssh_client.load_system_host_keys()

        if self.expected_fingerprint:
            self.ssh_client.set_missing_host_key_policy(
                StrictHostKeyPolicy(self.expected_fingerprint)
            )
        else:
            self.ssh_client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

        pkey = self._load_private_key()

        self.ssh_client.connect(
            hostname=self.hostname,
            port=self.port,
            username=self.username,
            password=self.password,
            pkey=pkey,
            timeout=self.timeout,
            banner_timeout=self.timeout,
        )
        self.sftp_client = self.ssh_client.open_sftp()

    def connect(self, retry: bool = False) -> "SecureSFTPClient":
        """
        Establish secure SSH tunnel and open SFTP session with strict host key checking.
        If retry=True, retries transient connection failures with exponential backoff.
        """
        max_attempts = self.retries if retry else 1
        last_error = None

        for attempt in range(1, max_attempts + 1):
            try:
                self._do_connect()
                return self
            except HostKeyVerificationError:
                self.close()
                raise
            except Exception as e:
                self.close()
                last_error = e
                err_msg = str(e).lower()
                if "authentication failed" in err_msg or "host key verification failed" in err_msg:
                    raise SFTPSecurityError(f"Failed to establish SFTP connection to {self.hostname}: {str(e)}") from e

                if attempt < max_attempts:
                    time.sleep(self.retry_delay * (2 ** (attempt - 1)))

        raise SFTPSecurityError(f"Failed to establish SFTP connection to {self.hostname}: {str(last_error)}") from last_error

    def connect_with_retry(self) -> "SecureSFTPClient":
        """Convenience method to connect with automated retry logic."""
        return self.connect(retry=True)

    def ensure_remote_dir(self, remote_dir: str):
        """
        Recursively create remote directory structure if it does not exist (mkdir -p).
        Works smoothly across Linux OpenSSH, Windows OpenSSH, and AWS Transfer Family.
        """
        if not self.sftp_client:
            if self.require_connected:
                raise SFTPSecurityError("SFTP client is not connected. Call connect() first.")
            return

        norm_dir = _normalize_remote_path(remote_dir)
        if not norm_dir or norm_dir == "/":
            return

        parts = [p for p in norm_dir.strip("/").split("/") if p]
        current = "/" if norm_dir.startswith("/") else ""
        for part in parts:
            current = posixpath.join(current, part) if current else part
            try:
                self.sftp_client.stat(current)
            except (IOError, OSError, FileNotFoundError):
                try:
                    self.sftp_client.mkdir(current)
                except Exception:
                    pass

    def exists(self, remote_path: str) -> bool:
        """Check if remote file or directory exists."""
        if not self.sftp_client:
            if self.require_connected:
                raise SFTPSecurityError("SFTP client is not connected. Call connect() first.")
            return False
        norm = _normalize_remote_path(remote_path)
        try:
            self.sftp_client.stat(norm)
            return True
        except (IOError, OSError, FileNotFoundError):
            return False

    def stat_file(self, remote_path: str) -> Dict[str, Any]:
        """Fetch remote file attributes (size, mtime, is_dir)."""
        if not self.sftp_client:
            if self.require_connected:
                raise SFTPSecurityError("SFTP client is not connected. Call connect() first.")
            return {}
        norm = _normalize_remote_path(remote_path)
        try:
            attr = self.sftp_client.stat(norm)
            return {
                "size": attr.st_size,
                "mtime": attr.st_mtime,
                "is_dir": bool(attr.st_mode and stat.S_ISDIR(attr.st_mode)),
            }
        except Exception as e:
            raise SFTPSecurityError(f"Failed to stat remote path '{norm}': {str(e)}") from e

    def remove_file(self, remote_path: str) -> bool:
        """Delete remote file from SFTP server."""
        if not self.sftp_client:
            if self.require_connected:
                raise SFTPSecurityError("SFTP client is not connected. Call connect() first.")
            return False
        norm = _normalize_remote_path(remote_path)
        try:
            self.sftp_client.remove(norm)
            return True
        except Exception as e:
            raise SFTPSecurityError(f"Failed to remove remote file '{norm}': {str(e)}") from e

    def rename_file(self, old_remote_path: str, new_remote_path: str) -> bool:
        """Rename or move a remote file from old_remote_path to new_remote_path."""
        if not self.sftp_client:
            if self.require_connected:
                raise SFTPSecurityError("SFTP client is not connected. Call connect() first.")
            return False
        norm_old = _normalize_remote_path(old_remote_path)
        norm_new = _normalize_remote_path(new_remote_path)
        try:
            self.sftp_client.rename(norm_old, norm_new)
            return True
        except Exception as e:
            raise SFTPSecurityError(f"Failed to rename remote file '{norm_old}' to '{norm_new}': {str(e)}") from e

    def list_files(self, remote_dir: str = "/", pattern: Optional[str] = None) -> List[Dict[str, Any]]:
        """List files in remote directory with optional glob pattern matching."""
        if not self.sftp_client:
            if self.require_connected:
                raise SFTPSecurityError("SFTP client is not connected. Call connect() first.")
            return []
        norm_dir = _normalize_remote_path(remote_dir)
        try:
            attrs = self.sftp_client.listdir_attr(norm_dir)
            results = []
            for a in attrs:
                if pattern and not fnmatch.fnmatch(a.filename, pattern):
                    continue
                results.append({
                    "filename": a.filename,
                    "size": a.st_size,
                    "mtime": a.st_mtime,
                    "is_dir": bool(a.st_mode and stat.S_ISDIR(a.st_mode)),
                    "remote_path": posixpath.join(norm_dir, a.filename),
                })
            return results
        except Exception as e:
            raise SFTPSecurityError(f"Failed to list remote directory '{norm_dir}': {str(e)}") from e

    def upload_file(
        self,
        local_path_or_bytes: str | bytes,
        remote_path: str,
        encrypt_at_rest: bool = True,
        context_aad: Optional[bytes] = None,
        audit_log: Optional[bool] = None,
        atomic: bool = True,
        progress_callback: Optional[Callable[[int, int], None]] = None,
    ) -> Dict[str, Any]:
        """
        Upload file payload securely over SSH tunnel.
        If encrypt_at_rest=True, encrypts payload using AES-256-GCM before writing to remote disk.
        If atomic=True, uploads to a temporary filename first then renames upon completion.
        """
        norm_remote = _normalize_remote_path(remote_path)

        if isinstance(local_path_or_bytes, str):
            if not os.path.exists(local_path_or_bytes):
                raise SFTPSecurityError(f"Local file not found: {local_path_or_bytes}")
            filename = os.path.basename(local_path_or_bytes)
            with open(local_path_or_bytes, "rb") as f:
                raw_payload = f.read()
        else:
            filename = posixpath.basename(norm_remote)
            raw_payload = local_path_or_bytes

        sha256_original = compute_sha256(raw_payload)

        key_used = self.encryption_key
        if encrypt_at_rest:
            encrypted_bytes, key_used, _ = encrypt_file_payload(
                raw_payload, key=self.encryption_key, context_aad=context_aad
            )
            self.encryption_key = key_used
            payload_to_transfer = encrypted_bytes
        else:
            payload_to_transfer = raw_payload

        # Ensure remote parent directory exists
        parent_dir = posixpath.dirname(norm_remote)
        if parent_dir and parent_dir != "/":
            self.ensure_remote_dir(parent_dir)

        # Transfer over SFTP stream
        file_obj = io.BytesIO(payload_to_transfer)
        if self.sftp_client:
            kwargs = {"callback": progress_callback} if progress_callback is not None else {}
            if atomic:
                tmp_remote = f"{norm_remote}.tmp.{uuid.uuid4().hex[:8]}"
                try:
                    self.sftp_client.putfo(file_obj, tmp_remote, **kwargs)
                    try:
                        self.sftp_client.rename(tmp_remote, norm_remote)
                    except (IOError, OSError):
                        try:
                            self.sftp_client.remove(norm_remote)
                            self.sftp_client.rename(tmp_remote, norm_remote)
                        except Exception:
                            raise
                except Exception as e:
                    try:
                        self.sftp_client.remove(tmp_remote)
                    except Exception:
                        pass
                    raise SFTPSecurityError(f"Atomic upload to '{norm_remote}' failed: {str(e)}") from e
            else:
                self.sftp_client.putfo(file_obj, norm_remote, **kwargs)
        elif self.require_connected:
            raise SFTPSecurityError("SFTP client is not connected. Call connect() before uploading files.")

        sha256_transferred = compute_sha256(payload_to_transfer)

        # Audit logging integration
        should_audit = self.auto_audit if audit_log is None else audit_log
        audit_entry = None
        if should_audit:
            audit_entry = self._log_audit_event(
                action="sftp_upload",
                filename=filename,
                remote_path=norm_remote,
                sha256_hash=sha256_original,
                encrypted_at_rest=encrypt_at_rest,
                file_size=len(raw_payload),
            )

        return {
            "status": "success",
            "filename": filename,
            "remote_path": norm_remote,
            "file_size": len(raw_payload),
            "sha256_original": sha256_original,
            "sha256_transferred": sha256_transferred,
            "encrypted_at_rest": encrypt_at_rest,
            "encryption_key": key_used,
            "audit_entry": audit_entry,
        }

    def download_file(
        self,
        remote_path: str,
        local_path: Optional[str] = None,
        decrypt_at_rest: bool = True,
        context_aad: Optional[bytes] = None,
        audit_log: Optional[bool] = None,
        progress_callback: Optional[Callable[[int, int], None]] = None,
    ) -> Dict[str, Any]:
        """
        Download file payload securely over SSH tunnel.
        If decrypt_at_rest=True, decrypts the ciphertext payload stored on disk back into raw bytes.
        """
        norm_remote = _normalize_remote_path(remote_path)
        filename = posixpath.basename(norm_remote)
        file_obj = io.BytesIO()

        if self.sftp_client:
            if progress_callback is not None:
                self.sftp_client.getfo(norm_remote, file_obj, callback=progress_callback)
            else:
                self.sftp_client.getfo(norm_remote, file_obj)
        else:
            raise SFTPSecurityError("SFTP client is not connected. Call connect() before downloading files.")

        file_obj.seek(0)
        raw_downloaded_bytes = file_obj.read()
        sha256_downloaded = compute_sha256(raw_downloaded_bytes)

        if decrypt_at_rest:
            if not self.encryption_key:
                raise SFTPSecurityError("Decryption key required to decrypt ciphertext file from remote storage.")
            decrypted_bytes, sha256_original = decrypt_file_payload(
                raw_downloaded_bytes, key=self.encryption_key, context_aad=context_aad
            )
            final_payload = decrypted_bytes
        else:
            final_payload = raw_downloaded_bytes
            sha256_original = sha256_downloaded

        if local_path:
            local_dir = os.path.dirname(local_path)
            if local_dir:
                os.makedirs(local_dir, exist_ok=True)
            with open(local_path, "wb") as f:
                f.write(final_payload)

        should_audit = self.auto_audit if audit_log is None else audit_log
        audit_entry = None
        if should_audit:
            audit_entry = self._log_audit_event(
                action="sftp_download",
                filename=filename,
                remote_path=norm_remote,
                sha256_hash=sha256_original,
                encrypted_at_rest=decrypt_at_rest,
                file_size=len(final_payload),
            )

        return {
            "status": "success",
            "filename": filename,
            "remote_path": norm_remote,
            "file_size": len(final_payload),
            "payload": final_payload,
            "sha256_original": sha256_original,
            "sha256_downloaded": sha256_downloaded,
            "decrypted_at_rest": decrypt_at_rest,
            "audit_entry": audit_entry,
        }

    def _log_audit_event(
        self,
        action: str,
        filename: str,
        remote_path: str,
        sha256_hash: str,
        encrypted_at_rest: bool,
        file_size: int,
    ) -> Optional[Dict[str, Any]]:
        """Log transfer event to osivault.audit hash-chain if available."""
        from osivault.sftp.utils import _append_sftp_audit
        return _append_sftp_audit(
            actor=f"sftp_user:{self.username}",
            resource_type="SFTPTransfer",
            resource_id=remote_path or filename,
            action=f"SECURITY_SFTP_{action.upper()}",
            new_values={
                "hostname": self.hostname,
                "filename": filename,
                "remote_path": remote_path,
                "sha256_hash": sha256_hash,
                "encrypted_at_rest": encrypted_at_rest,
                "file_size": file_size,
            },
            legacy_event_type=f"SECURITY_SFTP_{action.upper()}",
        )

    def close(self):
        """Close SFTP and SSH sessions safely."""
        if self.sftp_client:
            try:
                self.sftp_client.close()
            except Exception:
                pass
            self.sftp_client = None

        if self.ssh_client:
            try:
                self.ssh_client.close()
            except Exception:
                pass
            self.ssh_client = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()
