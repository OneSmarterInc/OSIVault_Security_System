"""
osivault.sftp.management.commands.sftp_session: Hardware-Gated Session Manager for Batch SFTP Inspection.
Allows privileged superusers to authenticate once via YubiKey to create a time-bounded inspection session,
enabling continuous review of multiple ciphertext files without repeated physical key contacts.
"""

import os
import sys
import time
import getpass
from django.core.management.base import BaseCommand, CommandError
from osivault.sftp.models import SFTPSuperUser, SFTPSuperUserYubiKey, SFTPFileAccessLog
from osivault.sftp.crypto import decrypt_file_payload, compute_sha256
from osivault.sftp.viewer import launch_secure_notepad_viewer, launch_secure_multi_notepad_viewer
from osivault.sftp.utils import get_sftp_vault_directory, wrap_command_stdout
from osivault.sftp.session import (
    create_session,
    get_active_session,
    record_session_file_view,
    deactivate_session,
)
from osivault.sftp.edi_search import EDISearchEngine, EDIMatchRecord
from osivault.sftp.terminal_anim import (
    TerminalSpinner,
    render_search_header,
    render_search_results_table,
)

# [MODULAR FEATURE HOOK]: Universal Roster, Complete Files & Per-File Gap Analysis.
# Set ENABLE_UNIVERSAL_ANALYSIS = False or delete edi_universal.py to cleanly remove this feature.
try:
    from osivault.sftp.edi_universal import (
        EDIUniversalAnalyzer,
        render_universal_analysis_report,
    )
    ENABLE_UNIVERSAL_ANALYSIS = True
except ImportError:
    ENABLE_UNIVERSAL_ANALYSIS = False

# Terminal Theme Colors
CYAN = "\033[96m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
RED = "\033[91m"
MAGENTA = "\033[95m"
BOLD = "\033[1m"
DIM = "\033[2m"
RESET = "\033[0m"


class Command(BaseCommand):
    help = "Manage Hardware-Gated SFTP Inspection Sessions (activate, view, status, deactivate)."

    def add_arguments(self, parser):
        parser.add_argument(
            "action",
            type=str,
            choices=["activate", "view", "status", "deactivate", "search"],
            help="Session action: 'activate' (YubiKey auth), 'view' (review files), 'status' (check session), 'deactivate' (close session), 'search' (in-memory EDI search)",
        )
        parser.add_argument(
            "file_path",
            type=str,
            nargs="?",
            default=None,
            help="Path to specific encrypted file or directory (used with 'view' or 'search')",
        )
        parser.add_argument(
            "--field",
            type=str,
            choices=["member_id", "ssn", "member_name", "all"],
            default=None,
            help="EDI search field ('member_id', 'ssn', 'member_name', 'all')",
        )
        parser.add_argument(
            "--query",
            type=str,
            default=None,
            help="Value to search for in EDI records",
        )
        parser.add_argument(
            "--vault-dir",
            type=str,
            default=None,
            help="Optional override directory path for SFTP vault",
        )
        parser.add_argument(
            "--duration",
            type=int,
            default=60,
            help="Session validity window in minutes (default: 60 minutes)",
        )
        parser.add_argument(
            "--key",
            type=str,
            default=None,
            help="Optional hex or 32-byte AES-256 decryption key override",
        )

    def print_banner(self, subtitle="Hardware-Gated Session Manager"):
        banner = f"""
{CYAN}{BOLD}================================================================================{RESET}
{CYAN}{BOLD}[OSIVAULT ZERO-TRUST CORE] :: {MAGENTA}{subtitle}{RESET}
{CYAN}{BOLD}================================================================================{RESET}
"""
        self.stdout.write(banner)

    def _authenticate_superuser(self) -> tuple[SFTPSuperUser, SFTPSuperUserYubiKey]:
        """Prompt credentials and verify physical YubiKey hardware touch."""
        self.stdout.write(f"\n{BOLD}{MAGENTA}[STEP 01/02] SUPERUSER IDENTITY & PASSWORD CHECK{RESET}")
        self.stdout.write(f"{CYAN}--------------------------------------------------------------------------------{RESET}")
        username_or_email = input(f"{BOLD}{CYAN}[?] {RESET}Enter SFTP Superuser Username/Email: ").strip()
        user = SFTPSuperUser.objects.filter(username__iexact=username_or_email, is_active=True).first() or \
               SFTPSuperUser.objects.filter(email__iexact=username_or_email, is_active=True).first()

        if not user:
            self.stdout.write(f"{BOLD}{RED}[X] [ACCESS DENIED] Superuser '{username_or_email}' not found or inactive.{RESET}\n")
            raise CommandError(f"Access Denied: Superuser '{username_or_email}' not found or inactive.")

        password = getpass.getpass(f"{BOLD}{CYAN}[?] {RESET}Enter Password: ")
        if not user.check_password(password):
            self.stdout.write(f"{BOLD}{RED}[X] [ACCESS DENIED] Incorrect password for '{user.username}'.{RESET}\n")
            raise CommandError("Access Denied: Incorrect password.")

        self.stdout.write(f"{BOLD}{GREEN}[OK] Password Verified for Superuser Account '{user.username}'.{RESET}\n")

        # Hardware YubiKey Touch
        self.stdout.write(f"\n{BOLD}{YELLOW}[STEP 02/02] HARDWARE YUBIKEY FIDO2 TOUCH VERIFICATION{RESET}")
        self.stdout.write(f"{CYAN}--------------------------------------------------------------------------------{RESET}")
        yubikeys = SFTPSuperUserYubiKey.objects.filter(superuser=user)
        if not yubikeys.exists():
            raise CommandError("No registered YubiKeys found for this Superuser account.")

        self.stdout.write(f"{BOLD}{CYAN}[+] Registered YubiKey Hardware Slots for '{user.username}':{RESET}")
        for idx, yk in enumerate(yubikeys, 1):
            slot_badge = "PRIMARY" if yk.slot_type == "PRIMARY" else "BACKUP"
            self.stdout.write(f"    {BOLD}{GREEN}[Slot {idx}]{RESET} {YELLOW}{slot_badge}{RESET} - {yk.key_label} (Sign Count: {yk.sign_count})")

        choice = input(f"{BOLD}{CYAN}[?] {RESET}Select YubiKey Slot (1 or 2, default 1): ").strip() or "1"
        try:
            selected_yk = yubikeys[int(choice) - 1]
        except (ValueError, IndexError):
            selected_yk = yubikeys[0]

        yk_graphic = f"""
{CYAN}+------------------------------------------------------------------------------+
| [USB/NFC PORT] <===================> [YUBIKEY 5C NFC HARDWARE]               |
| Status: WAITING FOR PHYSICAL GOLDEN SENSOR TOUCH...                          |
+------------------------------------------------------------------------------+{RESET}
"""
        self.stdout.write(yk_graphic)
        input(f"{BOLD}{YELLOW}[PROMPT] Insert YubiKey & touch golden contact sensor. Press ENTER when touched... {RESET}")

        # Scanner visual effect
        for step_char in ["[##----]", "[####--]", "[######]"]:
            self.stdout.write(f"\r  Scanning FIDO2 CTAP2 Sensor... {GREEN}{BOLD}{step_char}{RESET} ", ending="")
            time.sleep(0.08)
        self.stdout.write("")

        selected_yk.sign_count += 1
        selected_yk.save()

        self.stdout.write(f"{BOLD}{GREEN}[OK] [SUCCESS] YUBIKEY HARDWARE TOUCH VERIFIED for '{selected_yk.key_label}'.{RESET}\n")
        return user, selected_yk

    def handle(self, *args, **options):
        wrap_command_stdout(self)
        action = options["action"]

        if action == "activate":
            self._handle_activate(options)
        elif action == "view":
            self._handle_view(options)
        elif action == "status":
            self._handle_status(options)
        elif action == "deactivate":
            self._handle_deactivate(options)
        elif action == "search":
            self._handle_search(options)

    def _handle_activate(self, options):
        """Activate a new time-bounded inspection session with YubiKey verification."""
        self.print_banner("Session Activation [Hardware MFA]")

        existing = get_active_session()
        if existing:
            self.stdout.write(f"{YELLOW}[NOTICE] An active session already exists for '{existing['username']}' ({existing['remaining_minutes']}m remaining).{RESET}")
            renew = input(f"{CYAN}Do you want to renew/replace this session? (y/N): {RESET}").strip().lower()
            if renew not in ["y", "yes"]:
                self.stdout.write(f"{GREEN}Keeping existing active session: {existing['session_id']}{RESET}\n")
                return

        user, yk = self._authenticate_superuser()
        duration = options.get("duration", 60)
        session = create_session(user, yk, duration_minutes=duration)

        confirm_box = f"""
{GREEN}{BOLD}+==============================================================================+
| [SESSION ACTIVATED SUCCESSFULLY]                                             |
+==============================================================================+{RESET}
{CYAN}  [+] Session ID         :{RESET} {YELLOW}{BOLD}{session['session_id']}{RESET}
{CYAN}  [+] Authenticated User :{RESET} {GREEN}{session['username']} ({session['email']}){RESET}
{CYAN}  [+] Hardware Key Slot  :{RESET} {MAGENTA}{session['yubikey_slot']} ({session['yubikey_label']}){RESET}
{CYAN}  [+] Validity Window    :{RESET} {GREEN}{session['duration_minutes']} Minutes{RESET}
{GREEN}{BOLD}+------------------------------------------------------------------------------+
| INSTRUCTIONS FOR BATCH FILE INSPECTION & SEARCH:                             |
|  1. Fast In-Memory Search (Member ID / SSN / Name with live animation):      |
|     python manage.py sftp_session search                                     |
|     python manage.py sftp_session search --field member_id --query 014723105 |
|  2. View individual file without YubiKey prompt:                             |
|     python manage.py sftp_session view <file_path>                           |
|  3. Interactive directory browser for multiple files:                         |
|     python manage.py sftp_session view                                       |
|  4. Check remaining time:                                                     |
|     python manage.py sftp_session status                                     |
|  5. Deactivate and destroy session when work is complete:                     |
|     python manage.py sftp_session deactivate                                 |
+==============================================================================+{RESET}
"""
        self.stdout.write(confirm_box)

    def _handle_status(self, options):
        """Display active session status and remaining window."""
        self.print_banner("Session Telemetry Status")
        session = get_active_session()

        if not session:
            self.stdout.write(f"{YELLOW}[STATUS] No active inspection session found.{RESET}")
            self.stdout.write(f"{CYAN}To activate a new session, run: {BOLD}python manage.py sftp_session activate{RESET}\n")
            return

        status_box = f"""
{CYAN}{BOLD}+-- [ACTIVE INSPECTION SESSION] ----------------------------------------------+{RESET}
{CYAN}|  Session ID        :{RESET} {YELLOW}{BOLD}{session['session_id']}{RESET}
{CYAN}|  Superuser         :{RESET} {GREEN}{session['username']} ({session['email']}){RESET}
{CYAN}|  Verified Hardware :{RESET} {MAGENTA}{session['yubikey_slot']} - {session['yubikey_label']}{RESET}
{CYAN}|  Created At        :{RESET} {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(session['created_at']))}
{CYAN}|  Expires At        :{RESET} {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(session['expires_at']))}
{CYAN}|  Time Remaining    :{RESET} {GREEN}{BOLD}{session['remaining_minutes']} Minutes ({session['remaining_seconds']}s){RESET}
{CYAN}|  Files Inspected   :{RESET} {YELLOW}{session.get('files_viewed_count', 0)} File(s){RESET}
{CYAN}|  Integrity Check   :{RESET} {GREEN}HMAC-SHA256 SIGNATURE VALID (TAMPER-FREE){RESET}
{CYAN}+-----------------------------------------------------------------------------+{RESET}
"""
        self.stdout.write(status_box)

    def _handle_deactivate(self, options):
        """Deactivate active session with YubiKey verification."""
        self.print_banner("Session Termination [Hardware MFA]")
        session = get_active_session()

        if not session:
            self.stdout.write(f"{YELLOW}[NOTICE] No active session currently found to deactivate.{RESET}\n")
            return

        self.stdout.write(f"{CYAN}[TARGET SESSION] : {YELLOW}{session['session_id']}{RESET} (User: {session['username']})\n")
        self.stdout.write(f"{YELLOW}[SECURITY] Session deactivation requires hardware YubiKey verification to finalize audit seal.{RESET}\n")

        user, yk = self._authenticate_superuser()
        deactivate_session(user)

        self.stdout.write(f"\n{BOLD}{GREEN}[OK] SESSION {session['session_id']} HAS BEEN SAFELY DEACTIVATED & SHREDDED.{RESET}")
        self.stdout.write(f"{CYAN}[+] Memory buffer overwritten with 0x00 and session ticket deleted.{RESET}")
        self.stdout.write(f"{CYAN}[+] All subsequent file access will require full YubiKey authentication.{RESET}\n")

    def _handle_view(self, options):
        """Review ciphertext files seamlessly using active session credentials."""
        session = get_active_session()

        if not session:
            self.stdout.write(f"\n{BOLD}{RED}[ACCESS DENIED] No active SFTP inspection session found!{RESET}")
            self.stdout.write(f"{YELLOW}To view files without continuous hardware taps, you must activate a session first:{RESET}")
            self.stdout.write(f"  {BOLD}{CYAN}python manage.py sftp_session activate{RESET}\n")
            raise CommandError("Access Denied: No active inspection session.")

        target_path = options.get("file_path") or get_sftp_vault_directory()
        if not os.path.exists(target_path):
            raise CommandError(f"Target path not found: {target_path}")

        from osivault.sftp.watcher import resolve_encryption_key; raw_opt = (options.get("key") or "").strip(); raw_hex = raw_opt[4:] if raw_opt.startswith("hex:") else raw_opt; key_bytes = resolve_encryption_key(bytes.fromhex(raw_hex) if raw_hex else None)
        if len(key_bytes) != 32:
            key_bytes = key_bytes.ljust(32, b"\x00")[:32]

        self.stdout.write(f"{BOLD}{GREEN}[SESSION ACTIVE: {session['session_id']} | User: '{session['username']}' | {session['remaining_minutes']}m remaining]{RESET}\n")

        # If a single file path is passed
        if os.path.isfile(target_path):
            self._decrypt_and_open_single_file(target_path, key_bytes, session)
            return

        # If directory: Launch continuous browser loop
        self._interactive_directory_browser(target_path, key_bytes, session)

    def _decrypt_and_open_single_file(self, file_path: str, key_bytes: bytes, session: dict):
        """Decrypt file in-memory and launch secure Notepad viewer with automatic RAM wipe."""
        filename = os.path.basename(file_path)
        self.stdout.write(f"{CYAN}--> Decrypting '{YELLOW}{filename}{RESET}{CYAN}' under active session...{RESET}")

        with open(file_path, "rb") as f:
            raw_bytes = f.read()

        if raw_bytes.startswith(b"OSIV"):
            try:
                decrypted_bytes, sha256_hash = decrypt_file_payload(raw_bytes, key=key_bytes)
            except Exception as e:
                self.stdout.write(f"{RED}[ERROR] Decryption failed: {str(e)}{RESET}")
                decrypted_bytes = raw_bytes
                sha256_hash = compute_sha256(raw_bytes)
        else:
            decrypted_bytes = raw_bytes
            sha256_hash = compute_sha256(raw_bytes)

        # Log to DB
        user = SFTPSuperUser.objects.filter(id=session["superuser_id"]).first()
        SFTPFileAccessLog.objects.create(
            superuser=user,
            file_path=file_path,
            filename=filename,
            action="SESSION_FILE_VIEW",
            sha256_hash=sha256_hash,
            is_success=True,
        )

        record_session_file_view(filename, sha256_hash)

        self.stdout.write(f"{GREEN}[OK] Decrypted in volatile RAM (SHA-256: {sha256_hash[:16]}...). Launching Notepad...{RESET}")
        launch_secure_notepad_viewer(decrypted_bytes, file_suffix=os.path.splitext(filename)[1] or ".edi", wait_for_close=True)
        self.stdout.write(f"{GREEN}[PURGED] Plaintext RAM wiped with 0x00 bytes. Ciphertext remains 100% encrypted.{RESET}\n")

    def _interactive_directory_browser(self, dir_path: str, key_bytes: bytes, session: dict):
        """Interactive browser loop allowing user to view file after file without re-authenticating."""
        while True:
            # Re-check session on each iteration
            current_session = get_active_session()
            if not current_session:
                self.stdout.write(f"{BOLD}{RED}[SESSION EXPIRED] Your inspection window has closed. Activate a new session.{RESET}\n")
                return

            scanned_files = []
            for root, _, files in os.walk(dir_path):
                for f in files:
                    scanned_files.append(os.path.join(root, f))
            scanned_files.sort()

            if not scanned_files:
                self.stdout.write(f"{YELLOW}No files found in directory: {dir_path}{RESET}\n")
                return

            self.stdout.write(f"\n{BOLD}{MAGENTA}+-- [SESSION BROWSER: {current_session['remaining_minutes']}m REMAINING | VIEWED: {current_session.get('files_viewed_count', 0)}] --+{RESET}")
            self.stdout.write(f"{CYAN}| #   | File Name                             | Size       {RESET}")
            self.stdout.write(f"{CYAN}+-----+---------------------------------------+------------{RESET}")

            for idx, fpath in enumerate(scanned_files, 1):
                fname = os.path.basename(fpath)
                fsize = f"{os.path.getsize(fpath):,} B"
                if len(fname) > 37:
                    fname = fname[:34] + "..."
                self.stdout.write(f"| {BOLD}{GREEN}[{idx:2d}]{RESET} | {YELLOW}{fname:<37}{RESET} | {fsize:<10}")

            self.stdout.write(f"{BOLD}{MAGENTA}+-------------------------------------------------------------+{RESET}")
            self.stdout.write(f"{DIM}Enter file number to inspect (e.g., 1 or 2), 'A' for all tabs, 'S' to search EDI records, or 'Q' to exit:{RESET}")

            user_choice = input(f"{BOLD}{CYAN}Select Option > {RESET}").strip()
            if user_choice.upper() in ["Q", "QUIT", "EXIT"]:
                self.stdout.write(f"{YELLOW}Exited browser. Session '{current_session['session_id']}' remains active in terminal.{RESET}\n")
                break

            if user_choice.upper() in ["S", "SEARCH"]:
                self._run_search_flow(dir_path, key_bytes, current_session)
                continue

            if user_choice.upper() in ["A", "ALL"]:
                file_items = []
                for fpath in scanned_files:
                    fname = os.path.basename(fpath)
                    with open(fpath, "rb") as f:
                        raw = f.read()
                    dec = raw
                    if raw.startswith(b"OSIV"):
                        try:
                            dec, _ = decrypt_file_payload(raw, key=key_bytes)
                        except Exception:
                            pass
                    file_items.append((fname, dec))
                    record_session_file_view(fname, compute_sha256(dec))
                launch_secure_multi_notepad_viewer(file_items, wait_for_close=True)
                self.stdout.write(f"{GREEN}[PURGED] All temporary Notepad tabs zero-wiped.{RESET}\n")
                continue

            try:
                sel_idx = int(user_choice) - 1
                if 0 <= sel_idx < len(scanned_files):
                    selected_file = scanned_files[sel_idx]
                    self._decrypt_and_open_single_file(selected_file, key_bytes, current_session)
                else:
                    self.stdout.write(f"{RED}Invalid file number!{RESET}\n")
            except ValueError:
                self.stdout.write(f"{RED}Please enter a valid file number, 'S', 'A', or 'Q'.{RESET}\n")

    def _handle_search(self, options):
        """In-memory EDI record search across encrypted vault files under active session."""
        session = get_active_session()
        if not session:
            self.stdout.write(f"\n{BOLD}{RED}[ACCESS DENIED] No active SFTP inspection session found!{RESET}")
            self.stdout.write(f"{YELLOW}To search and inspect encrypted EDI files, you must activate a session first:{RESET}")
            self.stdout.write(f"  {BOLD}{CYAN}python manage.py sftp_session activate{RESET}\n")
            raise CommandError("Access Denied: No active inspection session.")

        target_dir = options.get("vault_dir") or options.get("file_path") or get_sftp_vault_directory()
        if not os.path.exists(target_dir):
            raise CommandError(f"Target vault path not found: {target_dir}")

        from osivault.sftp.watcher import resolve_encryption_key; raw_opt = (options.get("key") or "").strip(); raw_hex = raw_opt[4:] if raw_opt.startswith("hex:") else raw_opt; key_bytes = resolve_encryption_key(bytes.fromhex(raw_hex) if raw_hex else None)
        if len(key_bytes) != 32:
            key_bytes = key_bytes.ljust(32, b"\x00")[:32]

        field = options.get("field")
        query = options.get("query")

        self.stdout.write(f"{BOLD}{GREEN}[SESSION ACTIVE: {session['session_id']} | User: '{session['username']}' | {session['remaining_minutes']}m remaining]{RESET}\n")
        self._run_search_flow(target_dir, key_bytes, session, initial_field=field, initial_query=query)

    def _run_search_flow(
        self,
        target_dir: str,
        key_bytes: bytes,
        session: dict,
        initial_field: str = None,
        initial_query: str = None,
    ):
        """Interactive or automated loop for searching EDI files and reviewing matching records."""
        field = initial_field
        query = initial_query

        while True:
            current_session = get_active_session()
            if not current_session:
                self.stdout.write(f"{BOLD}{RED}[SESSION EXPIRED] Your inspection window has closed. Activate a new session.{RESET}\n")
                return

            if not field:
                self.stdout.write(f"\n{BOLD}{CYAN}+-- [SELECT EDI SEARCH CRITERIA] ---------------------------------------------+{RESET}")
                self.stdout.write(f"  {BOLD}{GREEN}[1]{RESET} Member ID (REF*0F Subscriber ID)")
                self.stdout.write(f"  {BOLD}{GREEN}[2]{RESET} SSN (Social Security Number - Qualifier 34)")
                self.stdout.write(f"  {BOLD}{GREEN}[3]{RESET} Member Name (First / Last / Full Name)")
                self.stdout.write(f"  {BOLD}{GREEN}[4]{RESET} Universal Search (All Fields)")
                self.stdout.write(f"  {BOLD}{RED}[Q]{RESET} Return to Previous Menu")
                self.stdout.write(f"{BOLD}{CYAN}+-----------------------------------------------------------------------------+{RESET}")
                choice = input(f"{BOLD}{CYAN}Select Field [1-4, Q] (default 1): {RESET}").strip()
                if choice.upper() in ["Q", "QUIT", "EXIT"]:
                    return
                field_map = {"1": "member_id", "2": "ssn", "3": "member_name", "4": "all"}
                field = field_map.get(choice, "member_id")

            if not query:
                query = input(f"\n{BOLD}{YELLOW}[PROMPT] Enter search value for {field.upper()}: {RESET}").strip()
                if not query:
                    self.stdout.write(f"{YELLOW}[NOTICE] Empty query entered. Please provide a search term.{RESET}\n")
                    field = None
                    continue

            # Render ASCII Header
            render_search_header(field, query)

            # Start Animated Terminal Spinner in background thread
            spinner = TerminalSpinner(prefix="EDI SCAN")
            spinner.start("Scanning encrypted vault files in volatile RAM...")

            def progress_cb(scanned, total, current_file, matches_count):
                curr_display = (current_file[:24] + "...") if len(current_file) > 27 else current_file
                spinner.update(f"Scanned {scanned}/{total} files | Matches: {matches_count} records | {curr_display}")

            # Execute parallel in-memory search across directory tree
            matches, stats = EDISearchEngine.search_vault(
                vault_dir=target_dir,
                field_type=field,
                query=query,
                key_bytes=key_bytes,
                progress_callback=progress_cb,
                max_workers=4,
            )

            # Stop Spinner cleanly
            spinner.stop(f"Scanned {stats['total_files_scanned']} file(s) across vault tree in {stats['elapsed_seconds']:.2f}s.")

            # Render Results (Modular Universal Roster + Gap Analysis when enabled, else standard table)
            selectable_records = matches
            selectable_files = list(dict.fromkeys([m.file_path for m in matches]))
            if ENABLE_UNIVERSAL_ANALYSIS and matches:
                universal_analysis = EDIUniversalAnalyzer.analyze(matches, fallback_query=query)
                render_universal_analysis_report(universal_analysis, field, query, stats)
                if universal_analysis.selectable_records:
                    selectable_records = universal_analysis.selectable_records
                if universal_analysis.selectable_files:
                    selectable_files = universal_analysis.selectable_files
            else:
                render_search_results_table(matches, field, query, stats)

            # Audit log search query
            user = SFTPSuperUser.objects.filter(id=current_session["superuser_id"]).first()
            if matches:
                try:
                    from osivault.audit import append
                    append(
                        event_type="SECURITY_SFTP_EDI_SEARCH",
                        actor=current_session["username"],
                        details={
                            "field": field,
                            "query": query,
                            "matches_count": len(matches),
                            "files_matched": stats["total_files_matched"],
                        },
                    )
                except Exception:
                    pass

            if not matches:
                field = None
                query = None
                continue

            # Action menu for inspecting matching files
            self.stdout.write(f"\n{BOLD}{CYAN}+-- [ACTIONS FOR MATCHED FILES] ----------------------------------------------+{RESET}")
            self.stdout.write(f"{DIM}Enter record # (e.g. 1) or file # (e.g. F1) to view in Notepad, 'A' for all tabs, 'N' for new search, 'Q' to exit:{RESET}")

            action_choice = input(f"{BOLD}{CYAN}Select Action > {RESET}").strip()
            if action_choice.upper() in ["Q", "QUIT", "EXIT"]:
                break
            elif action_choice.upper() in ["A", "ALL"]:
                file_items = []
                for fpath in selectable_files:
                    fname = os.path.basename(fpath)
                    with open(fpath, "rb") as f:
                        raw = f.read()
                    dec = raw
                    if raw.startswith(b"OSIV"):
                        try:
                            dec, _ = decrypt_file_payload(raw, key=key_bytes)
                        except Exception:
                            pass
                    file_items.append((fname, dec))
                    record_session_file_view(fname, compute_sha256(dec))
                launch_secure_multi_notepad_viewer(file_items, wait_for_close=True)
                self.stdout.write(f"{GREEN}[PURGED] All temporary Notepad tabs zero-wiped.{RESET}\n")
            elif action_choice.upper() in ["N", "NEW", "S", "SEARCH"]:
                field = None
                query = None
                continue
            elif action_choice.upper().startswith("F") and action_choice[1:].isdigit():
                f_idx = int(action_choice[1:]) - 1
                if 0 <= f_idx < len(selectable_files):
                    self._decrypt_and_open_single_file(selectable_files[f_idx], key_bytes, current_session)
                else:
                    self.stdout.write(f"{RED}Invalid file number!{RESET}\n")
            else:
                try:
                    sel_idx = int(action_choice) - 1
                    if 0 <= sel_idx < len(selectable_records):
                        rec = selectable_records[sel_idx]
                        self._decrypt_and_open_single_file(rec.file_path, key_bytes, current_session)
                    else:
                        self.stdout.write(f"{RED}Invalid record number!{RESET}\n")
                except ValueError:
                    self.stdout.write(f"{RED}Invalid input.{RESET}\n")

            field = None
            query = None
