"""
osivault.sftp.watcher: 24/7 Auto-Encrypt Directory Watcher Engine.

Monitors registered directories (200-300+ across C:, D:, E:, or POSIX paths) on the server
and automatically encrypts every newly arrived plaintext EDI file using AES-256-GCM
(osivault.sftp.crypto).

Design Principles:
    - ATOMIC REPLACE: Encrypt -> write to .osivtmp.<uuid> -> fsync -> os.replace.
      If ANY step fails, the original plaintext is NEVER touched and temp files are cleaned up.
    - IDEMPOTENT & ZERO-I/O RE-SCAN: Uses DirEntry.stat() + 4-byte magic check + thread-safe
      EncryptedFileCache keyed by (size, mtime_ns) so already-encrypted OSIV files are skipped
      without reopening or re-reading them on subsequent sweeps.
    - WRITE-STABLE: Enforces an actual stability hold duration (`stability_poll_interval`) with
      unchanged (size, mtime_ns) PLUS Windows exclusive write-lock verification before encrypting.
    - CONCURRENT: Reuses a persistent ThreadPoolExecutor across sweeps for fast scanning across
      hundreds of directories without thread/SQLite connection churn.
    - ZERO NEW DEPS: Pure Python stdlib + existing osivault.sftp.crypto.
    - MODULAR & REMOVABLE: Completely decoupled from core osivault.sftp transport/CLI modules.
"""

from __future__ import annotations

import logging
import os
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable, Dict, List, Optional, Set, Tuple

from osivault.sftp.crypto import encrypt_file_payload, compute_sha256, SFTPCryptoError
from osivault.sftp import registry as _reg

logger = logging.getLogger("osivault.sftp.watcher")

# ---------------------------------------------------------------------------
# Key Resolution (shared with sftp_session / sftp_view_file fallback)
# ---------------------------------------------------------------------------
_FALLBACK_KEY = b"osivault_sftp_secret_key_32bytes"


def resolve_encryption_key(key_override: Optional[bytes] = None) -> bytes:
    """
    Resolve the AES-256 encryption key to use (32 bytes).

    Resolution order (first wins):
        1. key_override argument (32 bytes)
        2. Environment variable  OSIVAULT_SFTP_KEY  (64 hex chars, hex:<64 hex>, or 32 raw bytes)
        3. Django settings.OSIVAULT_SFTP_KEY
        4. Fallback b"osivault_sftp_secret_key_32bytes" (dev/test only; fails closed in production)
    """
    if key_override and len(key_override) == 32:
        return key_override

    env_key = os.environ.get("OSIVAULT_SFTP_KEY", "").strip()
    if env_key:
        if env_key.startswith("hex:"):
            env_key = env_key[4:]
        raw = bytes.fromhex(env_key) if len(env_key) == 64 else env_key.encode()
        if len(raw) == 32:
            return raw

    try:
        from django.conf import settings as _s
        if _s.configured:
            dj_key = getattr(_s, "OSIVAULT_SFTP_KEY", None)
            if dj_key:
                if isinstance(dj_key, str) and dj_key.startswith("hex:"):
                    dj_key = dj_key[4:]
                raw = (
                    bytes.fromhex(dj_key) if (isinstance(dj_key, str) and len(dj_key) == 64)
                    else (dj_key.encode() if isinstance(dj_key, str) else dj_key)
                )
                if len(raw) == 32:
                    return raw
    except Exception:
        pass

    env_mode = os.environ.get("ENVIRONMENT", "").strip().lower()
    if not env_mode:
        try:
            from django.conf import settings as _s
            if _s.configured:
                env_mode = str(getattr(_s, "ENVIRONMENT", "") or "").strip().lower()
        except Exception:
            pass
    if env_mode in ("production", "prod"):
        raise ValueError(
            "Production fails closed: OSIVAULT_SFTP_KEY must be configured (32 raw bytes or 64-char hex)."
        )

    return _FALLBACK_KEY


# ---------------------------------------------------------------------------
# Skip-List: extensions / filenames that are never plaintext EDI
# ---------------------------------------------------------------------------
_SKIP_EXTENSIONS: frozenset[str] = frozenset({
    ".tmp", ".part", ".filepart", ".crdownload",
    ".swp", ".swo", ".bak", ".lock", ".lck",
    ".db", ".db-wal", ".db-shm",
    ".log",
})

_SKIP_FILENAMES: frozenset[str] = frozenset({
    "thumbs.db", ".ds_store", "desktop.ini", ".gitkeep", ".gitignore",
})

_OSIVTMP_PREFIX = ".osivtmp."


def _should_skip_file(path: str) -> bool:
    """Return True if the file extension or filename should be ignored."""
    name = os.path.basename(path).lower()
    if name in _SKIP_FILENAMES or name.startswith(_OSIVTMP_PREFIX):
        return True
    _, ext = os.path.splitext(name)
    return ext in _SKIP_EXTENSIONS


def _stat_tuple(path: str) -> Optional[Tuple[int, int]]:
    """Return (st_size, st_mtime_ns) or None if unreachable."""
    try:
        st = os.stat(path)
        return st.st_size, st.st_mtime_ns
    except OSError:
        return None


def _has_osiv_header(path: str) -> Optional[bool]:
    """
    Peek ONLY the first 4 bytes in read-only mode to check for the 'OSIV' magic header.
    Returns True if encrypted, False if not OSIV, None if file could not be read.
    """
    try:
        with open(path, "rb") as fh:
            return fh.read(4) == b"OSIV"
    except OSError:
        return None


def _cleanup_temp(tmp_path: str) -> None:
    """Best-effort cleanup of staging temp file."""
    try:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)
    except OSError:
        pass


# ---------------------------------------------------------------------------
# Encrypted File Metadata Cache (Zero-I/O skip for already-encrypted files)
# ---------------------------------------------------------------------------

class EncryptedFileCache:
    """
    Thread-safe cache mapping verified OSIV file path -> (st_size, st_mtime_ns).

    Eliminates repeated file opens/reads across 200-300+ directories when thousands of
    already-encrypted files sit at rest, while still automatically re-checking if a file's
    size or modification timestamp changes (e.g. overwritten with new plaintext).
    """

    def __init__(self) -> None:
        self._known: Dict[str, Tuple[int, int]] = {}
        self._lock = threading.Lock()

    def is_cached(self, path: str, snap: Tuple[int, int]) -> bool:
        with self._lock:
            return self._known.get(path) == snap

    def mark(self, path: str, snap: Tuple[int, int]) -> None:
        with self._lock:
            self._known[path] = snap

    def forget(self, path: str) -> None:
        with self._lock:
            self._known.pop(path, None)

    def purge_missing(self, known_paths: Set[str]) -> None:
        with self._lock:
            gone = set(self._known.keys()) - known_paths
            for p in gone:
                del self._known[p]

    def __len__(self) -> int:
        with self._lock:
            return len(self._known)

    def __bool__(self) -> bool:
        return True


# ---------------------------------------------------------------------------
# Write-Stability Checker
# ---------------------------------------------------------------------------

class FileStabilityChecker:
    """
    Tracks (size, mtime_ns, stable_since_monotonic) across sweeps to ensure a file
    has stopped growing and is no longer write-locked before encryption.

    A file is considered STABLE when:
        1. It exists and its (size, mtime_ns) matches the previous observation.
        2. At least `poll_interval` seconds have elapsed since `(size, mtime_ns)` stabilized.
        3. Exclusive write access check (`open(..., "rb+")`) succeeds (Windows lock check).
    """

    def __init__(self, poll_interval: float = 1.0):
        self._poll_interval = max(0.0, float(poll_interval))
        # {abs_path: (size, mtime_ns, stable_since_monotonic)}
        self._snapshots: Dict[str, Tuple[int, int, float]] = {}
        self._lock = threading.Lock()

    @property
    def poll_interval(self) -> float:
        return self._poll_interval

    def _is_write_locked(self, path: str) -> bool:
        """
        Attempt to open the file for read/write (`rb+`).
        On Windows, active writers holding exclusive/write-deny locks trigger PermissionError.
        """
        try:
            with open(path, "rb+"):
                pass
            return False
        except (PermissionError, OSError):
            return True

    def is_stable(self, path: str, snap: Optional[Tuple[int, int]] = None) -> bool:
        """
        Return True only after `(size, mtime_ns)` remains unchanged for `poll_interval`
        seconds AND the file passes the write-lock check.
        """
        current = snap if snap is not None else _stat_tuple(path)
        if current is None:
            return False

        now = time.monotonic()
        size, mtime_ns = current

        with self._lock:
            prev = self._snapshots.get(path)
            if prev is None or prev[0] != size or prev[1] != mtime_ns:
                self._snapshots[path] = (size, mtime_ns, now)
                return False
            stable_since = prev[2]

        if (now - stable_since) < self._poll_interval:
            return False

        return not self._is_write_locked(path)

    def has_pending(self) -> bool:
        """Return True if at least one file is currently waiting to stabilize."""
        with self._lock:
            return len(self._snapshots) > 0

    def forget(self, path: str) -> None:
        with self._lock:
            self._snapshots.pop(path, None)

    def purge_missing(self, known_paths: Set[str]) -> None:
        with self._lock:
            gone = set(self._snapshots.keys()) - known_paths
            for p in gone:
                del self._snapshots[p]


# ---------------------------------------------------------------------------
# Atomic Encrypt-and-Replace
# ---------------------------------------------------------------------------

def encrypt_stable_file(
    path: str,
    key_bytes: bytes,
    *,
    dry_run: bool = False,
    watch_path: str = "",
) -> dict:
    """
    Atomically encrypt a plaintext file in-place using AES-256-GCM.

    SAFETY GUARANTEE:
        Writes ciphertext to `<dir>/.osivtmp.<uuid>` -> flush -> os.fsync -> os.replace.
        If ANY step fails, `os.replace` never runs, the original plaintext remains intact,
        and the staging temp file is cleaned up.
    """
    result: dict = {
        "path": path,
        "status": "SKIPPED",
        "sha256_original": "",
        "sha256_encrypted": "",
        "file_size_bytes": 0,
        "error": None,
        "dry_run": dry_run,
    }

    try:
        with open(path, "rb") as fh:
            plaintext = fh.read()
    except OSError as exc:
        result["status"] = "FAILED"
        result["error"] = f"Read error: {exc}"
        _write_audit_log(
            file_path=path, sha256_original="", sha256_encrypted="",
            file_size_bytes=0, watch_path=watch_path,
            status="FAILED", error_message=result["error"],
        )
        return result

    result["file_size_bytes"] = len(plaintext)

    if plaintext[:4] == b"OSIV":
        result["status"] = "SKIPPED_ALREADY_ENCRYPTED"
        return result

    if dry_run:
        result["sha256_original"] = compute_sha256(plaintext)
        result["sha256_encrypted"] = "DRY_RUN_NO_WRITE"
        result["status"] = "DRY_RUN"
        return result

    try:
        encrypted_bytes, _key_used, sha256_original = encrypt_file_payload(
            plaintext, key=key_bytes
        )
    except (SFTPCryptoError, Exception) as exc:
        prefix = "Encryption error" if isinstance(exc, SFTPCryptoError) else "Unexpected encryption error"
        result["status"] = "FAILED"
        result["error"] = f"{prefix}: {exc}"
        _write_audit_log(
            file_path=path, sha256_original=compute_sha256(plaintext), sha256_encrypted="",
            file_size_bytes=len(plaintext), watch_path=watch_path,
            status="FAILED", error_message=result["error"],
        )
        return result

    sha256_encrypted = compute_sha256(encrypted_bytes)
    tmp_path = os.path.join(os.path.dirname(path), f"{_OSIVTMP_PREFIX}{uuid.uuid4().hex}")

    try:
        with open(tmp_path, "wb") as tmp_fh:
            tmp_fh.write(encrypted_bytes)
            tmp_fh.flush()
            os.fsync(tmp_fh.fileno())

        os.replace(tmp_path, path)
    except Exception as exc:
        _cleanup_temp(tmp_path)
        result["status"] = "FAILED"
        result["error"] = f"Write/replace error: {exc}"
        _write_audit_log(
            file_path=path, sha256_original=sha256_original, sha256_encrypted="",
            file_size_bytes=len(plaintext), watch_path=watch_path,
            status="FAILED", error_message=result["error"],
        )
        return result

    result["status"] = "SUCCESS"
    result["sha256_original"] = sha256_original
    result["sha256_encrypted"] = sha256_encrypted

    _write_audit_log(
        file_path=path,
        sha256_original=sha256_original,
        sha256_encrypted=sha256_encrypted,
        file_size_bytes=len(plaintext),
        watch_path=watch_path,
        status="SUCCESS",
    )

    return result


def _write_audit_log(
    *,
    file_path: str,
    sha256_original: str,
    sha256_encrypted: str,
    file_size_bytes: int,
    watch_path: str,
    status: str,
    error_message: Optional[str] = None,
) -> None:
    """Record watcher event in SQLite registry, optional SFTPFileAccessLog, and optional osivault.audit."""
    try:
        _reg.log_encrypted_file(
            file_path=file_path,
            sha256_original=sha256_original,
            sha256_encrypted=sha256_encrypted,
            file_size_bytes=file_size_bytes,
            watch_path=watch_path,
            status=status,
            error_message=error_message,
        )
    except Exception as exc:
        logger.warning("Registry audit log failed: %s", exc)

    try:
        from osivault.sftp.models import SFTPFileAccessLog
        SFTPFileAccessLog.objects.create(
            superuser=None,
            file_path=file_path,
            filename=os.path.basename(file_path),
            action="AUTO_ENCRYPT_WATCHER",
            sha256_hash=sha256_original,
            is_success=(status == "SUCCESS"),
        )
    except Exception:
        pass

    try:
        from osivault.audit import append as audit_append
        audit_append(
            event_type="SECURITY_SFTP_WATCHER_ENCRYPT",
            actor="osivault.sftp.watcher",
            details={
                "file_path": file_path,
                "filename": os.path.basename(file_path),
                "watch_path": watch_path,
                "status": status,
                "sha256_original": sha256_original,
                "sha256_encrypted": sha256_encrypted,
                "file_size_bytes": file_size_bytes,
                "error": error_message,
            },
        )
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Single Directory Sweep
# ---------------------------------------------------------------------------

def sweep_directory(
    watch_path: str,
    key_bytes: bytes,
    stability_checker: FileStabilityChecker,
    *,
    dry_run: bool = False,
    file_filter: Optional[Callable[[str], bool]] = None,
    encrypted_cache: Optional[EncryptedFileCache] = None,
    skip_empty_files: bool = True,
) -> Tuple[List[dict], Set[str]]:
    """
    Scan a single directory for plaintext files and atomically encrypt stable ones.

    Returns consistently: (results, seen_paths).
    """
    results: List[dict] = []
    seen_paths: Set[str] = set()

    if not os.path.isdir(watch_path):
        logger.warning("Watch path not found on disk: %s", watch_path)
        return results, seen_paths

    try:
        with os.scandir(watch_path) as it:
            entries = list(it)
    except OSError as exc:
        logger.error("Unable to scan %s: %s", watch_path, exc)
        return results, seen_paths

    for entry in entries:
        try:
            if not entry.is_file(follow_symlinks=False):
                continue
            path = entry.path
            st = entry.stat(follow_symlinks=False)
            snap = (st.st_size, st.st_mtime_ns)
        except OSError:
            continue

        seen_paths.add(path)

        if _should_skip_file(path):
            continue

        if file_filter and not file_filter(path):
            continue

        # Fast-path skip for already-encrypted OSIV files cached by (size, mtime_ns)
        if encrypted_cache is not None and encrypted_cache.is_cached(path, snap):
            continue

        # Avoid opening 0-byte empty stubs created before streaming payload arrives
        if skip_empty_files and snap[0] == 0:
            stability_checker.forget(path)
            continue

        # Cheap 4-byte header peek BEFORE write-lock/stability checks so encrypted
        # files at rest are cached immediately without ever being read in full
        if snap[0] >= 4:
            is_osiv = _has_osiv_header(path)
            if is_osiv is None:
                continue  # unreadable/locked right now -> retry next sweep
            if is_osiv:
                if encrypted_cache is not None:
                    encrypted_cache.mark(path, snap)
                stability_checker.forget(path)
                continue

        if not stability_checker.is_stable(path, snap=snap):
            continue

        res = encrypt_stable_file(path, key_bytes, dry_run=dry_run, watch_path=watch_path)
        stability_checker.forget(path)

        if res["status"] in ("SUCCESS", "SKIPPED_ALREADY_ENCRYPTED") and encrypted_cache is not None:
            new_snap = _stat_tuple(path)
            if new_snap is not None:
                encrypted_cache.mark(path, new_snap)

        if res["status"] not in ("SKIPPED", "SKIPPED_ALREADY_ENCRYPTED"):
            results.append(res)
            _log_result(res)

    return results, seen_paths


def _log_result(res: dict) -> None:
    status = res["status"]
    path = res["path"]
    if status == "SUCCESS":
        logger.info("[ENCRYPTED] %s  sha256=%s", path, res["sha256_original"][:16] + "...")
    elif status == "DRY_RUN":
        logger.info("[DRY-RUN]   %s  sha256=%s", path, res["sha256_original"][:16] + "...")
    elif status == "FAILED":
        logger.error("[FAILED]    %s  error=%s", path, res["error"])


# ---------------------------------------------------------------------------
# WatcherEngine: Multi-Directory, Persistent ThreadPool, Continuous Daemon
# ---------------------------------------------------------------------------

class WatcherEngine:
    """
    Enterprise-grade 24/7 Auto-Encrypt Watcher across 200-300+ directories.

    Usage (daemon mode — auto-refreshes directory registry & recursive subfolders):
        with WatcherEngine(key_bytes=resolve_encryption_key()) as engine:
            engine.watch_forever()

    Usage (verified single sweep — waits stability_poll_interval if candidates exist):
        with WatcherEngine(key_bytes=resolve_encryption_key()) as engine:
            results = engine.sweep_once_verified()
    """

    def __init__(
        self,
        *,
        key_bytes: Optional[bytes] = None,
        max_workers: int = 16,
        poll_interval: float = 2.0,
        stability_poll_interval: float = 1.0,
        subdir_sync_interval: float = 15.0,
        dry_run: bool = False,
        skip_empty_files: bool = True,
        file_filter: Optional[Callable[[str], bool]] = None,
    ):
        self.key_bytes = resolve_encryption_key(key_bytes)
        self.max_workers = max(1, int(max_workers))
        self.poll_interval = max(0.05, float(poll_interval))
        self.subdir_sync_interval = max(1.0, float(subdir_sync_interval))
        self.dry_run = dry_run
        self.skip_empty_files = skip_empty_files
        self.file_filter = file_filter

        self._stability = FileStabilityChecker(poll_interval=stability_poll_interval)
        self._encrypted_cache = EncryptedFileCache()
        self._stop_event = threading.Event()
        self._pool: Optional[ThreadPoolExecutor] = None
        self._pool_lock = threading.Lock()

    def __enter__(self) -> "WatcherEngine":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()

    def _get_pool(self) -> ThreadPoolExecutor:
        with self._pool_lock:
            if self._pool is None:
                self._pool = ThreadPoolExecutor(
                    max_workers=self.max_workers,
                    thread_name_prefix="osiv-watch",
                )
            return self._pool

    def close(self) -> None:
        """Shutdown persistent thread pool cleanly."""
        with self._pool_lock:
            if self._pool is not None:
                self._pool.shutdown(wait=True)
                self._pool = None

    def stop(self) -> None:
        """Signal the daemon loop to exit gracefully."""
        self._stop_event.set()

    def sweep_once(self, watch_paths: Optional[List[str]] = None) -> List[dict]:
        """
        Perform one parallel sweep across all watch paths.
        First observation records stability baselines; subsequent sweep after
        `stability_poll_interval` encrypts verified unchanged & unlocked files.
        """
        if not _reg.is_watcher_enabled():
            logger.info("[OSIVAULT WATCHER] Disabled via OSIVAULT_ENABLE_WATCHER setting.")
            return []

        paths = watch_paths if watch_paths is not None else _reg.get_all_watch_paths()
        if not paths:
            logger.warning("No watch paths registered. Use: python manage.py sftp_watch register --path <dir>")
            return []

        pool = self._get_pool()
        all_results: List[dict] = []
        all_seen_paths: Set[str] = set()

        futures = {
            pool.submit(
                sweep_directory,
                p,
                self.key_bytes,
                self._stability,
                dry_run=self.dry_run,
                file_filter=self.file_filter,
                encrypted_cache=self._encrypted_cache,
                skip_empty_files=self.skip_empty_files,
            ): p
            for p in paths
        }

        for future in as_completed(futures):
            p = futures[future]
            try:
                results, seen = future.result()
                all_results.extend(results)
                all_seen_paths.update(seen)
            except Exception as exc:
                logger.error("Sweep failed for %s: %s", p, exc)

        self._stability.purge_missing(all_seen_paths)
        self._encrypted_cache.purge_missing(all_seen_paths)
        return all_results

    def sweep_once_verified(
        self,
        watch_paths: Optional[List[str]] = None,
        stability_wait: Optional[float] = None,
    ) -> List[dict]:
        """
        Single-command verified sweep (used by CLI `--once` and Task Scheduler):
          1. Scan all watch paths and record baseline snapshots for candidate files.
          2. If any candidate files exist, sleep `stability_wait` seconds and re-sweep
             so stability + lock checks actually complete in one invocation.
        """
        paths = watch_paths if watch_paths is not None else _reg.get_all_watch_paths(sync_recursive=True)
        if not paths:
            return []

        # Pass 1: record baselines (skips cached/OSIV files immediately)
        results = self.sweep_once(watch_paths=paths)
        if not self._stability.has_pending():
            return results

        wait_secs = (
            float(stability_wait)
            if stability_wait is not None
            else (self._stability.poll_interval + 0.1)
        )
        _interruptible_sleep(max(0.05, wait_secs), self._stop_event)
        if self._stop_event.is_set():
            return results

        # Pass 2: encrypt files whose size/mtime remained identical & unlocked
        results.extend(self.sweep_once(watch_paths=paths))
        return results

    def watch_forever(
        self,
        watch_paths: Optional[List[str]] = None,
        on_sweep_complete: Optional[Callable[[List[dict]], None]] = None,
    ) -> None:
        """
        Run continuous 24/7 sweeps until stop() is called or SIGTERM/KeyboardInterrupt.

        When `watch_paths` is None, automatically reloads newly registered/unregistered
        directories on every sweep and discovers new recursive subdirectories periodically.
        """
        logger.info(
            "[OSIVAULT WATCHER] Starting 24/7 auto-encrypt watcher | interval=%.1fs | "
            "stability_wait=%.1fs | workers=%d | dry_run=%s",
            self.poll_interval, self._stability.poll_interval, self.max_workers, self.dry_run,
        )
        self._stop_event.clear()
        last_subdir_sync = 0.0
        last_path_count: Optional[int] = None

        try:
            while not self._stop_event.is_set():
                if not _reg.is_watcher_enabled():
                    _interruptible_sleep(self.poll_interval, self._stop_event)
                    continue

                sweep_start = time.monotonic()

                if watch_paths is not None:
                    paths = watch_paths
                else:
                    do_sync = (sweep_start - last_subdir_sync) >= self.subdir_sync_interval
                    paths = _reg.get_all_watch_paths(sync_recursive=do_sync)
                    if do_sync:
                        last_subdir_sync = sweep_start
                    if last_path_count is not None and len(paths) != last_path_count:
                        logger.info(
                            "[OSIVAULT WATCHER] Active watched directories updated: %d -> %d",
                            last_path_count, len(paths),
                        )
                    last_path_count = len(paths)

                results = self.sweep_once(paths)

                if results and on_sweep_complete:
                    try:
                        on_sweep_complete(results)
                    except Exception as exc:
                        logger.warning("on_sweep_complete callback error: %s", exc)

                elapsed = time.monotonic() - sweep_start
                sleep_secs = max(0.0, self.poll_interval - elapsed)
                _interruptible_sleep(sleep_secs, self._stop_event)

        except KeyboardInterrupt:
            logger.info("[OSIVAULT WATCHER] KeyboardInterrupt received — shutting down.")
        finally:
            self.close()
            logger.info("[OSIVAULT WATCHER] Watcher stopped.")


def _interruptible_sleep(total_seconds: float, stop_event: threading.Event, chunk: float = 0.25) -> None:
    """Sleep in small chunks, returning early when stop_event is set."""
    deadline = time.monotonic() + total_seconds
    while time.monotonic() < deadline:
        if stop_event.is_set():
            return
        time.sleep(min(chunk, deadline - time.monotonic()))


# ---------------------------------------------------------------------------
# Convenience module-level shortcuts
# ---------------------------------------------------------------------------

def run_watcher_once(
    *,
    key_bytes: Optional[bytes] = None,
    watch_paths: Optional[List[str]] = None,
    dry_run: bool = False,
    stability_poll_interval: float = 1.0,
) -> List[dict]:
    """Verified single-sweep helper (for cron / Task Scheduler)."""
    with WatcherEngine(
        key_bytes=key_bytes,
        dry_run=dry_run,
        stability_poll_interval=stability_poll_interval,
    ) as engine:
        return engine.sweep_once_verified(watch_paths=watch_paths)


def run_watcher_daemon(
    *,
    key_bytes: Optional[bytes] = None,
    watch_paths: Optional[List[str]] = None,
    poll_interval: float = 2.0,
    stability_poll_interval: float = 1.0,
    dry_run: bool = False,
    max_workers: int = 16,
) -> None:
    """Daemon helper — blocks until stopped."""
    with WatcherEngine(
        key_bytes=key_bytes,
        poll_interval=poll_interval,
        stability_poll_interval=stability_poll_interval,
        dry_run=dry_run,
        max_workers=max_workers,
    ) as engine:
        engine.watch_forever(watch_paths=watch_paths)
