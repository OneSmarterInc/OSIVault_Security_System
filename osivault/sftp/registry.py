"""
osivault.sftp.registry: Zero-setup SQLite-backed Directory Registry for the Auto-Encrypt Watcher.

Auto-creates osivault_watcher.db (inside the osivault/sftp/ package folder) on first use.
No Django ORM — pure stdlib sqlite3 so this module works standalone before Django is fully loaded,
and deleting the watcher files leaves zero orphan Django migrations or broken foreign keys.

Tables:
    drives                  — Master drive index (C:, D:, E:, ...) with directory counts.
    registered_directories  — Exact paths linked to their drive, with optional recursion flag.
    subdirectories          — Explicit nested subdirectory trees (deep nesting supported).
    encrypted_files_log     — Immutable audit record for every file encrypted by the watcher.

Public API:
    is_watcher_enabled()                    -> bool (global feature toggle)
    get_db_path()                           -> str  (resolved path to the .db file)
    init_db()                               -> None (idempotent schema creation)
    register_directory(path, recursive)     -> dict
    register_directories_bulk(entries)      -> dict (single-transaction bulk upsert for 200-300+ dirs)
    unregister_directory(path)              -> bool
    list_registered_directories()           -> list[dict]
    sync_recursive_subdirectories()         -> int  (discovers new subfolders under recursive roots)
    get_all_watch_paths(sync_recursive)     -> list[str]
    log_encrypted_file(...)                 -> int  (row id)
    get_encrypted_file_log(limit)           -> list[dict]
    is_path_registered(path)                -> bool
"""

from __future__ import annotations

import logging
import os
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple, Union

logger = logging.getLogger("osivault.sftp.registry")

_FALSE_VALUES = frozenset({"0", "false", "no", "off", "disabled"})
_TRUE_VALUES = frozenset({"1", "true", "yes", "on", "enabled"})


def is_watcher_enabled() -> bool:
    """
    Modular feature switch for the entire auto-encrypt watcher subsystem.

    Resolution order:
        1. Env var OSIVAULT_ENABLE_WATCHER ('0'/'false' disables; '1'/'true' enables)
        2. Django settings.OSIVAULT_ENABLE_WATCHER (bool)
        3. Default: True
    """
    env_val = os.environ.get("OSIVAULT_ENABLE_WATCHER", "").strip().lower()
    if env_val in _FALSE_VALUES:
        return False
    if env_val in _TRUE_VALUES:
        return True

    try:
        from django.conf import settings as _dj_settings
        if _dj_settings.configured and hasattr(_dj_settings, "OSIVAULT_ENABLE_WATCHER"):
            return bool(getattr(_dj_settings, "OSIVAULT_ENABLE_WATCHER"))
    except Exception:
        pass

    return True


# ---------------------------------------------------------------------------
# DB Path Resolution
# ---------------------------------------------------------------------------

def get_db_path() -> str:
    """
    Resolve the path to osivault_watcher.db.

    Resolution order (first wins):
      1. Environment variable  OSIVAULT_WATCHER_DB_PATH
      2. Django settings.OSIVAULT_WATCHER_DB_PATH  (optional, guarded import)
      3. Default: <package_dir>/osivault_watcher.db (or temp dir if package_dir is read-only)
    """
    env_path = os.environ.get("OSIVAULT_WATCHER_DB_PATH", "").strip()
    if env_path:
        return env_path

    try:
        from django.conf import settings as _dj_settings
        if _dj_settings.configured:
            db_path = getattr(_dj_settings, "OSIVAULT_WATCHER_DB_PATH", None)
            if db_path:
                return str(db_path)
    except Exception:
        pass

    pkg_dir = Path(__file__).parent
    if os.access(pkg_dir, os.W_OK):
        return str(pkg_dir / "osivault_watcher.db")

    import tempfile
    return str(Path(tempfile.gettempdir()) / "osivault_watcher.db")


# ---------------------------------------------------------------------------
# Schema DDL
# ---------------------------------------------------------------------------

_SCHEMA_SQL = """
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS drives (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    drive_letter    TEXT    NOT NULL UNIQUE,   -- e.g. 'C', 'D', 'E', or '/' for Linux
    total_dirs      INTEGER NOT NULL DEFAULT 0,
    created_at      TEXT    NOT NULL,
    updated_at      TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS registered_directories (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    path            TEXT    NOT NULL UNIQUE,   -- absolute, normalised path
    drive_id        INTEGER REFERENCES drives(id) ON DELETE SET NULL,
    recursive       INTEGER NOT NULL DEFAULT 0, -- 0 = flat, 1 = watch all subdirs recursively
    is_active       INTEGER NOT NULL DEFAULT 1,
    registered_at   TEXT    NOT NULL,
    notes           TEXT
);

CREATE TABLE IF NOT EXISTS subdirectories (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    parent_dir_id   INTEGER NOT NULL REFERENCES registered_directories(id) ON DELETE CASCADE,
    path            TEXT    NOT NULL UNIQUE,
    depth           INTEGER NOT NULL DEFAULT 1,
    discovered_at   TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS encrypted_files_log (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    file_path       TEXT    NOT NULL,
    filename        TEXT    NOT NULL,
    sha256_original TEXT    NOT NULL,  -- SHA-256 of PLAINTEXT before encryption
    sha256_encrypted TEXT   NOT NULL,  -- SHA-256 of ciphertext written to disk
    file_size_bytes INTEGER NOT NULL,
    status          TEXT    NOT NULL DEFAULT 'SUCCESS', -- SUCCESS | FAILED | SKIPPED
    error_message   TEXT,
    encrypted_at    TEXT    NOT NULL,
    watch_path      TEXT                -- which registered directory triggered this
);
"""

# ---------------------------------------------------------------------------
# Thread-safe connection pool & serialized writer lock
# ---------------------------------------------------------------------------

_local = threading.local()
_init_lock = threading.Lock()
_write_lock = threading.Lock()
_schema_created = False
_initialized_db_paths: set[str] = set()


def _get_conn() -> sqlite3.Connection:
    """Return a per-thread SQLite connection; auto-init schema on first use or path change."""
    global _schema_created
    db_path = get_db_path()
    norm_db = os.path.abspath(db_path)

    existing_conn: Optional[sqlite3.Connection] = getattr(_local, "conn", None)
    existing_path: Optional[str] = getattr(_local, "db_path", None)

    if existing_conn is not None and existing_path != norm_db:
        try:
            existing_conn.close()
        except sqlite3.Error:
            pass
        _local.conn = None
        existing_conn = None

    if existing_conn is None:
        os.makedirs(os.path.dirname(norm_db), exist_ok=True)
        conn = sqlite3.connect(norm_db, check_same_thread=False, timeout=30)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 30000")
        conn.execute("PRAGMA synchronous = NORMAL")
        conn.execute("PRAGMA foreign_keys = ON")
        _local.conn = conn
        _local.db_path = norm_db

    if not _schema_created or norm_db not in _initialized_db_paths:
        with _init_lock:
            if not _schema_created or norm_db not in _initialized_db_paths:
                with _write_lock:
                    _local.conn.executescript(_SCHEMA_SQL)
                    _local.conn.commit()
                _schema_created = True
                _initialized_db_paths.add(norm_db)

    return _local.conn


# ---------------------------------------------------------------------------
# Public Helpers
# ---------------------------------------------------------------------------

def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _normalise_path(path: str) -> str:
    """Resolve, normalise, and return an absolute path string."""
    return str(Path(path).resolve())


def _extract_drive(path: str) -> str:
    """Extract drive letter (Windows: 'C', 'D', ...) or '/' for Linux/POSIX."""
    p = Path(path)
    if p.drive:
        return p.drive.rstrip(":").upper()
    return "/"


def _walk_subdirs_scandir(root: str) -> List[Tuple[str, int]]:
    """
    Recursively collect (subdir_path, depth) using os.scandir only (skips files).
    Much faster than Path.rglob('*') when directories hold thousands of EDI files.
    """
    discovered: List[Tuple[str, int]] = []
    stack: List[Tuple[str, int]] = [(root, 0)]

    while stack:
        current, depth = stack.pop()
        try:
            with os.scandir(current) as it:
                for entry in it:
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            child_depth = depth + 1
                            discovered.append((entry.path, child_depth))
                            stack.append((entry.path, child_depth))
                    except OSError:
                        continue
        except OSError:
            continue

    return discovered


def _get_or_create_drive(conn: sqlite3.Connection, drive_letter: str) -> int:
    """Return drive.id, creating the row if needed (caller holds _write_lock)."""
    row = conn.execute(
        "SELECT id FROM drives WHERE drive_letter = ?", (drive_letter,)
    ).fetchone()
    if row:
        return row["id"]
    now = _now_iso()
    cur = conn.execute(
        "INSERT INTO drives (drive_letter, total_dirs, created_at, updated_at) VALUES (?, 0, ?, ?)",
        (drive_letter, now, now),
    )
    return cur.lastrowid


def _update_drive_counts(conn: sqlite3.Connection, drive_letters: Iterable[str]) -> None:
    """Recompute total_dirs for each listed drive (caller holds _write_lock)."""
    now = _now_iso()
    for drive_letter in set(drive_letters):
        conn.execute(
            """
            UPDATE drives
            SET    total_dirs = (
                SELECT COUNT(*) FROM registered_directories rd
                JOIN   drives d2 ON rd.drive_id = d2.id
                WHERE  d2.drive_letter = ? AND rd.is_active = 1
            ),
                   updated_at = ?
            WHERE  drive_letter = ?
            """,
            (drive_letter, now, drive_letter),
        )


def _upsert_directory_row(
    conn: sqlite3.Connection,
    normalised: str,
    drive_letter: str,
    recursive: bool,
    notes: str,
    now: str,
) -> int:
    """Insert or reactivate one directory row without committing (caller holds _write_lock)."""
    existing = conn.execute(
        "SELECT id FROM registered_directories WHERE path = ?", (normalised,)
    ).fetchone()
    drive_id = _get_or_create_drive(conn, drive_letter)

    if existing:
        conn.execute(
            """
            UPDATE registered_directories
            SET is_active = 1, recursive = ?, notes = ?, registered_at = ?
            WHERE id = ?
            """,
            (1 if recursive else 0, notes or None, now, existing["id"]),
        )
        return existing["id"]

    cur = conn.execute(
        """
        INSERT INTO registered_directories (path, drive_id, recursive, is_active, registered_at, notes)
        VALUES (?, ?, ?, 1, ?, ?)
        """,
        (normalised, drive_id, 1 if recursive else 0, now, notes or None),
    )
    return cur.lastrowid


def _insert_subdirs(conn: sqlite3.Connection, parent_id: int, root: str, now: str) -> int:
    """Insert newly found subdirectories for a registered root without committing."""
    if not os.path.isdir(root):
        return 0
    subdirs = _walk_subdirs_scandir(root)
    if not subdirs:
        return 0
    inserted = 0
    for subdir_path, depth in subdirs:
        try:
            cur = conn.execute(
                """
                INSERT OR IGNORE INTO subdirectories (parent_dir_id, path, depth, discovered_at)
                VALUES (?, ?, ?, ?)
                """,
                (parent_id, subdir_path, depth, now),
            )
            inserted += cur.rowcount
        except sqlite3.Error:
            continue
    return inserted


# ---------------------------------------------------------------------------
# Schema Initialisation (public, idempotent)
# ---------------------------------------------------------------------------

def init_db() -> None:
    """Explicitly initialise the SQLite schema (idempotent)."""
    _get_conn()


# ---------------------------------------------------------------------------
# Directory Registration
# ---------------------------------------------------------------------------

def register_directory(path: str, recursive: bool = False, notes: str = "") -> dict:
    """
    Register a single directory for 24/7 auto-encryption watching.

    Returns dict: {id, path, drive, recursive, registered_at, subdirs_registered}
    """
    normalised = _normalise_path(path)
    drive_letter = _extract_drive(normalised)
    conn = _get_conn()
    now = _now_iso()

    with _write_lock:
        dir_id = _upsert_directory_row(conn, normalised, drive_letter, recursive, notes, now)
        _update_drive_counts(conn, [drive_letter])
        subdirs_count = _insert_subdirs(conn, dir_id, normalised, now) if recursive else 0
        conn.commit()

    return {
        "id": dir_id,
        "path": normalised,
        "drive": drive_letter,
        "recursive": recursive,
        "registered_at": now,
        "subdirs_registered": subdirs_count,
    }


def register_directories_bulk(
    entries: List[Union[str, dict]],
    default_recursive: bool = False,
) -> dict:
    """
    Register 1 to 1000+ directories inside a single SQLite transaction.

    Each item in `entries` may be a path string or a dict:
        {"path": "C:\\EDI\\A", "recursive": True, "notes": "Optional label"}
    """
    if not entries:
        return {"registered": 0, "subdirs_registered": 0, "drives": [], "results": []}

    conn = _get_conn()
    now = _now_iso()
    touched_drives: set[str] = set()
    results: List[dict] = []
    total_subdirs = 0

    with _write_lock:
        for item in entries:
            if isinstance(item, str):
                raw_path = item.strip()
                recursive = default_recursive
                notes = ""
            else:
                raw_path = str(item.get("path", "")).strip()
                recursive = bool(item.get("recursive", default_recursive))
                notes = str(item.get("notes", "") or "")

            if not raw_path:
                continue

            normalised = _normalise_path(raw_path)
            drive_letter = _extract_drive(normalised)
            touched_drives.add(drive_letter)

            dir_id = _upsert_directory_row(conn, normalised, drive_letter, recursive, notes, now)
            subdirs_count = _insert_subdirs(conn, dir_id, normalised, now) if recursive else 0
            total_subdirs += subdirs_count

            results.append({
                "id": dir_id,
                "path": normalised,
                "drive": drive_letter,
                "recursive": recursive,
                "registered_at": now,
                "subdirs_registered": subdirs_count,
            })

        _update_drive_counts(conn, touched_drives)
        conn.commit()

    return {
        "registered": len(results),
        "subdirs_registered": total_subdirs,
        "drives": sorted(touched_drives),
        "results": results,
    }


def unregister_directory(path: str) -> bool:
    """Soft-delete: mark directory as inactive (is_active=0). Returns True if deactivated."""
    normalised = _normalise_path(path)
    conn = _get_conn()

    with _write_lock:
        cur = conn.execute(
            "UPDATE registered_directories SET is_active = 0 WHERE path = ? AND is_active = 1",
            (normalised,),
        )
        if cur.rowcount > 0:
            drive_letter = _extract_drive(normalised)
            _update_drive_counts(conn, [drive_letter])
            conn.commit()
            return True
        conn.commit()
    return False


# ---------------------------------------------------------------------------
# Subdirectory Sync & Watch-Path Queries
# ---------------------------------------------------------------------------

def sync_recursive_subdirectories() -> int:
    """
    Scan all active recursive=1 registered directories for newly created folders
    and insert them into the subdirectories table. Returns count of new subdirs added.
    """
    conn = _get_conn()
    roots = conn.execute(
        "SELECT id, path FROM registered_directories WHERE is_active = 1 AND recursive = 1"
    ).fetchall()
    if not roots:
        return 0

    now = _now_iso()
    new_count = 0
    with _write_lock:
        for row in roots:
            new_count += _insert_subdirs(conn, row["id"], row["path"], now)
        if new_count > 0:
            conn.commit()
    return new_count


def list_registered_directories() -> List[dict]:
    """Return all active registered directories with drive info."""
    conn = _get_conn()
    rows = conn.execute(
        """
        SELECT
            rd.id,
            rd.path,
            d.drive_letter  AS drive,
            rd.recursive,
            rd.registered_at,
            rd.notes,
            (SELECT COUNT(*) FROM subdirectories s WHERE s.parent_dir_id = rd.id) AS subdirs_count
        FROM registered_directories rd
        LEFT JOIN drives d ON rd.drive_id = d.id
        WHERE rd.is_active = 1
        ORDER BY d.drive_letter, rd.path
        """
    ).fetchall()
    return [dict(r) for r in rows]


def get_all_watch_paths(sync_recursive: bool = False) -> List[str]:
    """
    Return every existing path the watcher should monitor (registered dirs + subdirs).

    Args:
        sync_recursive: If True, discovers newly created folders under recursive=1 roots
                        before building the list.
    """
    if sync_recursive:
        sync_recursive_subdirectories()

    conn = _get_conn()
    primary = conn.execute(
        "SELECT id, path, recursive FROM registered_directories WHERE is_active = 1"
    ).fetchall()

    sub_rows = conn.execute(
        """
        SELECT s.path, s.parent_dir_id
        FROM   subdirectories s
        JOIN   registered_directories rd ON rd.id = s.parent_dir_id
        WHERE  rd.is_active = 1 AND rd.recursive = 1
        """
    ).fetchall()

    subdirs_by_parent: Dict[int, List[str]] = {}
    for s in sub_rows:
        subdirs_by_parent.setdefault(s["parent_dir_id"], []).append(s["path"])

    paths: set[str] = set()
    for row in primary:
        p = row["path"]
        if os.path.isdir(p):
            paths.add(p)
        else:
            logger.warning("Registered path not found on disk: %s", p)

        if row["recursive"]:
            for sp in subdirs_by_parent.get(row["id"], ()):
                if os.path.isdir(sp):
                    paths.add(sp)

    return sorted(paths)


def is_path_registered(path: str) -> bool:
    """Return True if path is an active registered directory."""
    normalised = _normalise_path(path)
    conn = _get_conn()
    row = conn.execute(
        "SELECT id FROM registered_directories WHERE path = ? AND is_active = 1",
        (normalised,),
    ).fetchone()
    return row is not None


# ---------------------------------------------------------------------------
# Drive Statistics
# ---------------------------------------------------------------------------

def get_drive_stats() -> List[dict]:
    """Return per-drive directory counts: {drive, total_dirs, updated_at}."""
    conn = _get_conn()
    rows = conn.execute(
        "SELECT drive_letter AS drive, total_dirs, updated_at FROM drives ORDER BY drive_letter"
    ).fetchall()
    return [dict(r) for r in rows]


# ---------------------------------------------------------------------------
# Encrypted Files Audit Log
# ---------------------------------------------------------------------------

def log_encrypted_file(
    *,
    file_path: str,
    sha256_original: str,
    sha256_encrypted: str,
    file_size_bytes: int,
    watch_path: str,
    status: str = "SUCCESS",
    error_message: Optional[str] = None,
) -> int:
    """Append an immutable row to encrypted_files_log. Returns the new row id."""
    conn = _get_conn()
    filename = os.path.basename(file_path)
    now = _now_iso()

    with _write_lock:
        cur = conn.execute(
            """
            INSERT INTO encrypted_files_log
                (file_path, filename, sha256_original, sha256_encrypted, file_size_bytes,
                 status, error_message, encrypted_at, watch_path)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                file_path,
                filename,
                sha256_original,
                sha256_encrypted,
                file_size_bytes,
                status,
                error_message,
                now,
                watch_path,
            ),
        )
        conn.commit()
        return cur.lastrowid


def get_encrypted_file_log(limit: int = 100) -> List[dict]:
    """Return the most recent `limit` rows from encrypted_files_log."""
    conn = _get_conn()
    rows = conn.execute(
        """
        SELECT * FROM encrypted_files_log
        ORDER BY encrypted_at DESC, id DESC
        LIMIT ?
        """,
        (limit,),
    ).fetchall()
    return [dict(r) for r in rows]
