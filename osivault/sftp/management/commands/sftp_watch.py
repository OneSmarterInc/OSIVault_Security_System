"""
osivault.sftp.management.commands.sftp_watch: Modular CLI Management Command for the Auto-Encrypt Watcher.

MODULAR REMOVAL:
    Delete registry.py, watcher.py, sftp_watch.py, and register_dirs.ps1 (or set
    OSIVAULT_ENABLE_WATCHER=0) to disable/remove this feature cleanly without touching
    any other osivault.sftp file.

Subcommands:
    register   --path <dir> [--children] [--recursive] [--notes <label>]
               --from-file <txt/csv> [--recursive]
    unregister --path <dir>
    list       [--limit N]
    log        [--limit N]
    status
    run        [--once] [--dry-run] [--interval N] [--stability-wait N] [--workers N] [--key HEX]
"""

import csv
import logging
import os
import sys
from django.core.management.base import BaseCommand, CommandError
from osivault.sftp.utils import wrap_command_stdout

# [MODULAR FEATURE HOOK] Guarded import so removing watcher.py / registry.py
# never crashes Django management command discovery.
try:
    from osivault.sftp import registry as _reg
    from osivault.sftp.watcher import (
        WatcherEngine,
        resolve_encryption_key,
    )
    ENABLE_SFTP_WATCHER = _reg.is_watcher_enabled()
    _WATCHER_AVAILABLE = True
except ImportError:
    _reg = None
    WatcherEngine = None
    resolve_encryption_key = None
    ENABLE_SFTP_WATCHER = False
    _WATCHER_AVAILABLE = False

CYAN    = "\033[96m"
GREEN   = "\033[92m"
YELLOW  = "\033[93m"
RED     = "\033[91m"
BOLD    = "\033[1m"
DIM     = "\033[2m"
RESET   = "\033[0m"

W = 80


def _parse_bool(val: str, default: bool = False) -> bool:
    v = str(val or "").strip().lower()
    if v in {"1", "true", "yes", "y", "recursive"}:
        return True
    if v in {"0", "false", "no", "n", "flat"}:
        return False
    return default


def _load_entries_from_file(manifest_path: str, default_recursive: bool) -> list[dict]:
    """
    Parse a bulk directory manifest file (.txt or .csv).
    Supports:
      - Plain lines:  C:\\Transfers\\ClientA
      - CSV lines:    C:\\Transfers\\ClientA,true,Client A EDI Inbox
      - Blank lines and `#` comments ignored.
    """
    entries: list[dict] = []
    with open(manifest_path, "r", encoding="utf-8-sig") as fh:
        for raw_line in fh:
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if "," in line:
                parts = next(csv.reader([line]))
                path = parts[0].strip().strip('"')
                if not path or path.lower() == "path":
                    continue  # skip optional CSV header row
                recursive = _parse_bool(parts[1], default_recursive) if len(parts) > 1 else default_recursive
                notes = parts[2].strip() if len(parts) > 2 else ""
                entries.append({"path": path, "recursive": recursive, "notes": notes})
            else:
                path = line.strip('"')
                entries.append({"path": path, "recursive": default_recursive, "notes": ""})
    return entries


class Command(BaseCommand):
    help = (
        "OSIVault SFTP Auto-Encrypt Watcher — register directories (1 or 300+) and run the 24/7 daemon."
    )

    def add_arguments(self, parser):
        subparsers = parser.add_subparsers(dest="subcommand", help="Subcommand to run.")

        # ── register ──────────────────────────────────────────────────────
        reg_p = subparsers.add_parser("register", help="Register single or bulk directories for watching.")
        reg_p.add_argument(
            "--path", default=None,
            help="Absolute directory path (or parent dir when combined with --children).",
        )
        reg_p.add_argument(
            "--from-file", default=None,
            help="Bulk-register paths from a .txt/.csv file in one transaction (supports 300+ dirs).",
        )
        reg_p.add_argument(
            "--children", action="store_true", default=False,
            help="Register every immediate subdirectory inside --path as a tracked root.",
        )
        reg_p.add_argument(
            "--recursive", action="store_true", default=False,
            help="Watch nested subdirectories recursively (auto-discovers new folders at runtime).",
        )
        reg_p.add_argument(
            "--notes", default="",
            help="Optional human-readable label for the directory.",
        )

        # ── unregister ────────────────────────────────────────────────────
        unreg_p = subparsers.add_parser("unregister", help="Soft-delete a registered directory.")
        unreg_p.add_argument("--path", required=True, help="Absolute path to unregister.")

        # ── list ──────────────────────────────────────────────────────────
        list_p = subparsers.add_parser("list", help="List registered directories.")
        list_p.add_argument("--limit", type=int, default=0, help="Show first N entries (0 = all).")

        # ── log ───────────────────────────────────────────────────────────
        log_p = subparsers.add_parser("log", help="Show encrypted files audit log.")
        log_p.add_argument("--limit", type=int, default=50, help="Number of recent rows (default: 50).")

        # ── status ────────────────────────────────────────────────────────
        subparsers.add_parser("status", help="Show drive statistics and watcher info.")

        # ── run ───────────────────────────────────────────────────────────
        run_p = subparsers.add_parser("run", help="Start the auto-encrypt watcher.")
        run_p.add_argument(
            "--once", action="store_true", default=False,
            help="Perform a stability-verified single sweep and exit cleanly.",
        )
        run_p.add_argument(
            "--dry-run", action="store_true", default=False,
            help="Simulate encryption without modifying files.",
        )
        run_p.add_argument(
            "--interval", type=float, default=2.0,
            help="Seconds between sweeps in daemon mode (default: 2.0).",
        )
        run_p.add_argument(
            "--stability-wait", type=float, default=1.0,
            help="Seconds a file's size/mtime must stay unchanged before encrypting (default: 1.0).",
        )
        run_p.add_argument(
            "--subdir-sync", type=float, default=15.0,
            help="Seconds between auto-discovery of newly created recursive subfolders (default: 15.0).",
        )
        run_p.add_argument(
            "--workers", type=int, default=16,
            help="Concurrent directory-sweep threads (default: 16).",
        )
        run_p.add_argument(
            "--include-empty", action="store_true", default=False,
            help="Also encrypt 0-byte empty files instead of skipping them.",
        )
        run_p.add_argument(
            "--verbose", action="store_true", default=False,
            help="Print every watched path at startup even when watching 100+ directories.",
        )
        run_p.add_argument(
            "--key", default="",
            help="Hex-encoded 32-byte AES-256 key override (64 hex chars).",
        )

    def _ensure_enabled(self) -> bool:
        if not _WATCHER_AVAILABLE:
            self.stdout.write(
                f"\n{YELLOW}[OSIVAULT WATCHER] Watcher module is not installed or removed.{RESET}\n"
            )
            return False
        if not _reg.is_watcher_enabled():
            self.stdout.write(
                f"\n{YELLOW}[OSIVAULT WATCHER] Disabled via OSIVAULT_ENABLE_WATCHER.{RESET}\n"
            )
            return False
        return True

    def handle(self, *args, **options):
        wrap_command_stdout(self)
        subcommand = options.get("subcommand")
        if not subcommand:
            self._print_help()
            return
        if not self._ensure_enabled():
            return

        if subcommand == "register":
            self._handle_register(options)
        elif subcommand == "unregister":
            self._handle_unregister(options)
        elif subcommand == "list":
            self._handle_list(options)
        elif subcommand == "log":
            self._handle_log(options)
        elif subcommand == "status":
            self._handle_status()
        elif subcommand == "run":
            self._handle_run(options)

    def _handle_register(self, options):
        path = options.get("path")
        from_file = options.get("from_file")
        children = options.get("children", False)
        recursive = options.get("recursive", False)
        notes = options.get("notes", "")

        if not path and not from_file:
            raise CommandError("Specify either --path <dir> or --from-file <manifest.txt>.")

        self.stdout.write(self.style.HTTP_INFO(
            f"\n{'═' * W}\n[OSIVAULT WATCHER] :: Directory Registration\n{'═' * W}"
        ))

        if from_file:
            if not os.path.isfile(from_file):
                raise CommandError(f"Manifest file not found: {from_file}")
            entries = _load_entries_from_file(from_file, default_recursive=recursive)
            if not entries:
                self.stdout.write(f"\n{YELLOW}[WARNING] No directory entries found in {from_file}.{RESET}\n")
                return
            summary = _reg.register_directories_bulk(entries, default_recursive=recursive)
            missing = sum(1 for e in entries if not os.path.isdir(e["path"]))
            self.stdout.write(
                f"\n{GREEN}[OK] Bulk Registration Complete{RESET}\n"
                f"  Directories : {summary['registered']} registered\n"
                f"  Subdirs     : {summary['subdirs_registered']} indexed\n"
                f"  Drives      : {', '.join(summary['drives']) or 'N/A'}\n"
                f"  Missing Now : {missing} (will be watched once mounted)\n\n"
            )
            return

        if children:
            if not os.path.isdir(path):
                raise CommandError(f"Parent directory does not exist: {path}")
            with os.scandir(path) as it:
                child_entries = [
                    {"path": e.path, "recursive": recursive, "notes": notes}
                    for e in sorted(it, key=lambda x: x.name)
                    if e.is_dir(follow_symlinks=False)
                ]
            if not child_entries:
                self.stdout.write(f"\n{YELLOW}[WARNING] No child subdirectories found inside {path}.{RESET}\n")
                return
            summary = _reg.register_directories_bulk(child_entries, default_recursive=recursive)
            self.stdout.write(
                f"\n{GREEN}[OK] Child Directories Registered{RESET}\n"
                f"  Parent      : {os.path.abspath(path)}\n"
                f"  Directories : {summary['registered']} registered\n"
                f"  Subdirs     : {summary['subdirs_registered']} indexed\n"
                f"  Drives      : {', '.join(summary['drives'])}\n\n"
            )
            return

        if not os.path.isdir(path):
            self.stdout.write(
                f"{YELLOW}[WARNING] Path does not exist on this machine: {path}\n"
                f"          Registering anyway — will be watched once available.{RESET}"
            )

        result = _reg.register_directory(path, recursive=recursive, notes=notes)
        self.stdout.write(
            f"\n{GREEN}[OK] Directory Registered Successfully{RESET}\n"
            f"  Path        : {result['path']}\n"
            f"  Drive       : {result['drive']}:\\\n"
            f"  Recursive   : {'Yes' if result['recursive'] else 'No'}\n"
            f"  Subdirs     : {result['subdirs_registered']} registered\n"
            f"  Registered  : {result['registered_at']}\n"
            f"\n{DIM}  Run 'python manage.py sftp_watch run' to start watching.{RESET}\n"
        )

    def _handle_unregister(self, options):
        path = options["path"]
        self.stdout.write(f"\n{YELLOW}[OSIVAULT WATCHER] Unregistering: {path}{RESET}\n")
        if _reg.unregister_directory(path):
            self.stdout.write(f"{GREEN}[OK] Directory deactivated (soft-deleted).{RESET}\n")
        else:
            self.stdout.write(f"{RED}[ERROR] Path not found in active registry: {path}{RESET}\n")

    def _handle_list(self, options):
        dirs = _reg.list_registered_directories()
        drive_stats = _reg.get_drive_stats()
        limit = options.get("limit", 0) or 0

        self.stdout.write(
            f"\n{'═' * W}\n[OSIVAULT WATCHER] :: Registered Directories\n{'═' * W}\n"
        )

        if drive_stats:
            self.stdout.write(f"  {'Drive':<8}  {'Active Dirs':>12}\n  {'─' * 7}  {'─' * 12}")
            for d in drive_stats:
                self.stdout.write(f"\n  {d['drive']:<8}  {d['total_dirs']:>12}")
            self.stdout.write("\n")

        self.stdout.write(f"\n{'─' * W}")
        if not dirs:
            self.stdout.write(f"\n  {YELLOW}No directories registered yet.{RESET}\n")
            self.stdout.write(
                f"  Use: {CYAN}python manage.py sftp_watch register --path <dir>{RESET}\n\n"
            )
            return

        shown = dirs[:limit] if limit > 0 else dirs
        for d in shown:
            exists_flag = f"{GREEN}[EXISTS]{RESET}" if os.path.isdir(d["path"]) else f"{RED}[MISSING]{RESET}"
            self.stdout.write(
                f"\n  {BOLD}[ID {d['id']}]{RESET}  {d['path']}  {exists_flag}\n"
                f"    Drive     : {d['drive']}\n"
                f"    Recursive : {'Yes (' + str(d['subdirs_count']) + ' subdirs)' if d['recursive'] else 'No'}\n"
                f"    Registered: {d['registered_at']}\n"
            )
            if d.get("notes"):
                self.stdout.write(f"    Notes     : {d['notes']}\n")

        if limit > 0 and len(dirs) > limit:
            self.stdout.write(f"\n  {DIM}... and {len(dirs) - limit} more directory/directories.{RESET}\n")

        self.stdout.write(f"\n{'═' * W}\n")
        self.stdout.write(f"  Total: {GREEN}{len(dirs)}{RESET} active directory/directories registered.\n\n")

    def _handle_log(self, options):
        limit = options.get("limit", 50)
        rows = _reg.get_encrypted_file_log(limit=limit)

        self.stdout.write(
            f"\n{'═' * W}\n[OSIVAULT WATCHER] :: Encrypted Files Audit Log (last {limit})\n{'═' * W}\n"
        )

        if not rows:
            self.stdout.write(f"  {YELLOW}No files have been encrypted by the watcher yet.{RESET}\n\n")
            return

        hdr = f"  {'#':<5}  {'Status':<10}  {'Filename':<30}  {'Size':>10}  {'Encrypted At':<22}"
        self.stdout.write(f"{hdr}\n  {'─' * 5}  {'─' * 10}  {'─' * 30}  {'─' * 10}  {'─' * 22}")

        for i, row in enumerate(rows, 1):
            status = row["status"]
            status_color = GREEN if status == "SUCCESS" else (YELLOW if status == "DRY_RUN" else RED)
            self.stdout.write(
                f"\n  {i:<5}  {status_color}{status:<10}{RESET}  "
                f"{row['filename']:<30}  {row['file_size_bytes']:>10,}  {row['encrypted_at']:<22}"
            )
            if status not in ("SUCCESS", "DRY_RUN") and row.get("error_message"):
                self.stdout.write(f"\n         {RED}Error: {row['error_message']}{RESET}")

        self.stdout.write(f"\n\n  Total shown: {len(rows)}\n{'═' * W}\n\n")

    def _handle_status(self):
        drive_stats = _reg.get_drive_stats()
        dirs = _reg.list_registered_directories()
        watch_paths = _reg.get_all_watch_paths()
        log_rows = _reg.get_encrypted_file_log(limit=1000)
        success_count = sum(1 for r in log_rows if r["status"] == "SUCCESS")
        failed_count = sum(1 for r in log_rows if r["status"] == "FAILED")

        self.stdout.write(
            f"\n{'═' * W}\n[OSIVAULT WATCHER] :: System Status\n{'═' * W}\n"
            f"  Watcher Enabled  : {GREEN}Yes{RESET}\n"
            f"  DB Path          : {_reg.get_db_path()}\n"
            f"  Registered Roots : {GREEN}{len(dirs)}{RESET}\n"
            f"  Active WatchDirs : {GREEN}{len(watch_paths)}{RESET} (incl. subdirs)\n"
            f"  Files Encrypted  : {GREEN}{success_count}{RESET}\n"
            f"  Files Failed     : {RED}{failed_count}{RESET}\n"
        )
        if drive_stats:
            self.stdout.write("\n  Drive Breakdown:\n")
            for d in drive_stats:
                self.stdout.write(f"    Drive {d['drive']}:   {d['total_dirs']} active root directories\n")
        self.stdout.write(f"\n{'═' * W}\n")

    def _handle_run(self, options):
        once = options.get("once", False)
        dry_run = options.get("dry_run", False)
        interval = options.get("interval", 2.0)
        stability_wait = options.get("stability_wait", 1.0)
        subdir_sync = options.get("subdir_sync", 15.0)
        workers = options.get("workers", 16)
        skip_empty = not options.get("include_empty", False)
        verbose = options.get("verbose", False)
        key_hex = options.get("key", "")

        key_override = None
        if key_hex:
            try:
                key_override = bytes.fromhex(key_hex.strip())
                if len(key_override) != 32:
                    raise CommandError("--key must be a 64-character hex string (32 bytes).")
            except ValueError:
                raise CommandError("--key is not valid hex. Provide 64 hex characters.")
        key_bytes = resolve_encryption_key(key_override)

        watch_paths = _reg.get_all_watch_paths(sync_recursive=True)
        if not watch_paths and once:
            self.stdout.write(
                f"\n{YELLOW}[WARNING] No directories registered.{RESET}\n"
                f"  Register first: {CYAN}python manage.py sftp_watch register --path <dir>{RESET}\n\n"
            )
            return

        logging.basicConfig(
            level=logging.INFO,
            format="%(asctime)s  %(levelname)-8s  %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
            stream=sys.stdout,
        )

        mode_label = "SINGLE VERIFIED SWEEP" if once else "24/7 DAEMON"
        dry_label = " [DRY-RUN]" if dry_run else ""

        self.stdout.write(
            f"\n{'═' * W}\n"
            f"[OSIVAULT WATCHER] :: Auto-Encrypt Watcher {mode_label}{dry_label}\n"
            f"{'═' * W}\n"
            f"  Mode          : {'--once (verified sweep)' if once else f'daemon (interval={interval}s, dynamic refresh)'}\n"
            f"  StabilityWait : {stability_wait}s + exclusive lock check\n"
            f"  Dry-Run       : {dry_run}\n"
            f"  Workers       : {workers}\n"
            f"  Watch Paths   : {len(watch_paths)}\n"
        )

        display_limit = len(watch_paths) if verbose else 20
        for p in watch_paths[:display_limit]:
            flag = f"{GREEN}[OK]{RESET}" if os.path.isdir(p) else f"{RED}[MISSING]{RESET}"
            self.stdout.write(f"    {flag}  {p}\n")
        if len(watch_paths) > display_limit:
            self.stdout.write(
                f"    {DIM}... and {len(watch_paths) - display_limit} more paths (use --verbose to show all){RESET}\n"
            )
        self.stdout.write(f"{'─' * W}\n")

        with WatcherEngine(
            key_bytes=key_bytes,
            max_workers=workers,
            poll_interval=interval,
            stability_poll_interval=stability_wait,
            subdir_sync_interval=subdir_sync,
            dry_run=dry_run,
            skip_empty_files=skip_empty,
        ) as engine:
            if once:
                results = engine.sweep_once_verified(watch_paths=watch_paths)
                self._print_sweep_summary(results, dry_run)
            else:
                self.stdout.write(
                    f"\n{GREEN}[STARTING]{RESET} Watcher is live (24/7 auto-refresh enabled). Press Ctrl+C to stop.\n\n"
                )
                engine.watch_forever(
                    watch_paths=None,  # Dynamic registry & recursive subfolder discovery every sweep
                    on_sweep_complete=lambda results: self._print_sweep_summary(results, dry_run, brief=True),
                )
                self.stdout.write(f"\n{YELLOW}[STOPPED]{RESET} Watcher exited cleanly.\n")

    def _print_sweep_summary(self, results: list, dry_run: bool, brief: bool = False) -> None:
        if not results:
            if not brief:
                self.stdout.write(f"\n  {DIM}No new files processed in this sweep.{RESET}\n")
            return

        success = [r for r in results if r["status"] == "SUCCESS"]
        failed = [r for r in results if r["status"] == "FAILED"]
        dry = [r for r in results if r["status"] == "DRY_RUN"]

        self.stdout.write(
            f"\n  Sweep complete: "
            f"{GREEN}{len(success)} encrypted{RESET}  "
            f"{YELLOW}{len(dry)} dry-run{RESET}  "
            f"{RED}{len(failed)} failed{RESET}\n"
        )

        if not brief:
            for r in results:
                status = r["status"]
                col = GREEN if status == "SUCCESS" else (YELLOW if status == "DRY_RUN" else RED)
                name = os.path.basename(r["path"])
                self.stdout.write(f"    {col}[{status}]{RESET}  {name}\n")
                if status == "FAILED" and r.get("error"):
                    self.stdout.write(f"             {RED}-> {r['error']}{RESET}\n")

    def _print_help(self):
        self.stdout.write(
            f"\n{'═' * W}\n[OSIVAULT WATCHER] :: Usage\n{'═' * W}\n\n"
            f"  python manage.py sftp_watch register --path <dir> [--recursive] [--notes <label>]\n"
            f"  python manage.py sftp_watch register --path <parent_dir> --children [--recursive]\n"
            f"  python manage.py sftp_watch register --from-file <dirs.txt> [--recursive]\n"
            f"  python manage.py sftp_watch unregister --path <dir>\n"
            f"  python manage.py sftp_watch list [--limit N]\n"
            f"  python manage.py sftp_watch log [--limit N]\n"
            f"  python manage.py sftp_watch status\n"
            f"  python manage.py sftp_watch run              (24/7 daemon, live refresh)\n"
            f"  python manage.py sftp_watch run --once       (verified single sweep)\n"
            f"  python manage.py sftp_watch run --dry-run    (simulate, no writes)\n\n"
            f"{'═' * W}\n"
        )
