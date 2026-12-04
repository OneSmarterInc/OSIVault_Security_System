"""
osivault.sftp.terminal_anim: Cross-Platform SaaS-Grade Terminal Animation & Table Formatter.
Provides thread-safe dynamic terminal spinners and high-tech ANSI/ASCII tables for EDI search telemetry.
"""

import sys
import time
import threading
from typing import List, Optional, Dict, Any

# Terminal ANSI Color Palette
CYAN = "\033[96m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
RED = "\033[91m"
MAGENTA = "\033[95m"
BLUE = "\033[94m"
WHITE = "\033[97m"
BOLD = "\033[1m"
DIM = "\033[2m"
RESET = "\033[0m"


def _supports_unicode() -> bool:
    """Check if the current stdout stream reliably handles UTF-8 characters on Windows."""
    try:
        encoding = getattr(sys.stdout, "encoding", "utf-8") or "utf-8"
        "\u280b\u25a0".encode(encoding)
        return True
    except Exception:
        return False


def _get_spinner_frames() -> List[str]:
    """Return platform-safe spinner frames."""
    if _supports_unicode():
        return ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"]
    else:
        return ["[ - ]", "[ \\ ]", "[ | ]", "[ / ]"]


class TerminalSpinner:
    """
    Thread-safe, non-blocking terminal animation spinner.
    Renders live progress updates on a single terminal line without polluting the console.
    """

    def __init__(self, prefix: str = "SEARCHING"):
        self.prefix = prefix
        self._frames = _get_spinner_frames()
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._current_message = "Initializing zero-trust memory scan..."
        self._lock = threading.Lock()
        self._start_time: float = 0.0

    def _spin(self):
        idx = 0
        while not self._stop_event.is_set():
            frame = self._frames[idx % len(self._frames)]
            with self._lock:
                msg = self._current_message

            line = f"\r{CYAN}{BOLD}[{self.prefix}]{RESET} {YELLOW}{frame}{RESET} {msg}"
            # Pad with spaces to overwrite previous longer messages cleanly
            sys.stdout.write(f"{line:<90}")
            sys.stdout.flush()

            idx += 1
            time.sleep(0.08)

    def start(self, initial_message: str = "Scanning EDI files in memory..."):
        """Start the background spinner animation."""
        self._current_message = initial_message
        self._stop_event.clear()
        self._start_time = time.time()
        self._thread = threading.Thread(target=self._spin, daemon=True)
        self._thread.start()

    def update(self, message: str):
        """Update the live spinner status text dynamically."""
        with self._lock:
            self._current_message = message

    def stop(self, final_message: Optional[str] = None):
        """Stop the spinner, wipe line, and print completion confirmation."""
        if self._thread and self._thread.is_alive():
            self._stop_event.set()
            self._thread.join(timeout=1.0)

        # Clear the animated line completely
        sys.stdout.write("\r" + " " * 95 + "\r")
        sys.stdout.flush()

        elapsed = time.time() - self._start_time
        if final_message:
            sys.stdout.write(f"{GREEN}{BOLD}[OK] {final_message}{RESET} {DIM}({elapsed:.2f}s){RESET}\n")
            sys.stdout.flush()


def render_search_header(field: str, query: str):
    """Render high-tech ASCII banner for EDI intelligence search."""
    banner = f"""
{CYAN}{BOLD}================================================================================
[OSIVAULT ZERO-TRUST CORE] :: {MAGENTA}EDI X12 Intelligent Memory Search Engine{RESET}
{CYAN}{BOLD}================================================================================{RESET}
{CYAN}[+] Target Field   :{RESET} {YELLOW}{BOLD}{field.upper()}{RESET}
{CYAN}[+] Query String   :{RESET} {GREEN}{BOLD}'{query}'{RESET}
{CYAN}[+] Security Mode  :{RESET} {MAGENTA}Ephemeral RAM Decryption (Zero Disk Footprint){RESET}
{CYAN}[+] Session Status :{RESET} {GREEN}ACTIVE HARDWARE SESSION VERIFIED{RESET}
{CYAN}--------------------------------------------------------------------------------{RESET}
"""
    sys.stdout.write(banner)
    sys.stdout.flush()


def render_search_results_table(
    records: List[Any],
    field: str,
    query: str,
    stats: Dict[str, Any],
):
    """
    Renders an ASCII table presenting search results with full member and file telemetry.
    """
    total_scanned = stats.get("total_files_scanned", 0)
    total_matched_files = stats.get("total_files_matched", 0)
    total_records = len(records)
    elapsed = stats.get("elapsed_seconds", 0.0)

    # Telemetry KPI Box
    kpi_box = f"""
{CYAN}+----------------------- [SEARCH TELEMETRY SUMMARY] --------------------------+
|  Files Scanned  : {YELLOW}{total_scanned:<8}{RESET}{CYAN} | Files Matched  : {GREEN}{total_matched_files:<8}{RESET}{CYAN} |
|  Records Found  : {GREEN}{total_records:<8}{RESET}{CYAN} | Scan Duration  : {WHITE}{elapsed:.2f}s{RESET}{CYAN}      |
+-----------------------------------------------------------------------------+{RESET}
"""
    sys.stdout.write(kpi_box)

    if not records:
        empty_msg = f"""
{YELLOW}[NOTICE] No matching records found for {BOLD}'{query}'{RESET}{YELLOW} in {BOLD}{field.upper()}{RESET}{YELLOW}.{RESET}
{DIM}Tip: Try searching by partial name, 9-digit SSN (with or without dashes), or Member ID.{RESET}
"""
        sys.stdout.write(empty_msg)
        return

    # Table Header
    header = f"""
{BOLD}{MAGENTA}+----+------------------------------+-----+-------------------------+-------------+-------------+------------+{RESET}
{BOLD}{MAGENTA}| #  | File Name                    | Seg | Member Name             | Member ID   | SSN         | DOB        |{RESET}
{BOLD}{MAGENTA}+----+------------------------------+-----+-------------------------+-------------+-------------+------------+{RESET}"""
    sys.stdout.write(header + "\n")

    for idx, r in enumerate(records, 1):
        fname = getattr(r, "filename", "unknown.edi")
        if len(fname) > 28:
            fname = fname[:25] + "..."

        seg_idx = getattr(r, "segment_num", 0)
        full_name = getattr(r, "full_name", "") or f"{getattr(r, 'last_name', '')}, {getattr(r, 'first_name', '')}".strip(", ")
        if len(full_name) > 23:
            full_name = full_name[:21] + ".."

        mem_id = getattr(r, "member_id", "-") or "-"
        if len(mem_id) > 11:
            mem_id = mem_id[:11]

        ssn_val = getattr(r, "ssn", "-") or "-"
        if len(ssn_val) > 11:
            ssn_val = ssn_val[:11]

        dob_val = getattr(r, "dob", "-") or "-"
        # Format YYYYMMDD to YYYY-MM-DD if 8 digits
        if len(dob_val) == 8 and dob_val.isdigit():
            dob_val = f"{dob_val[:4]}-{dob_val[4:6]}-{dob_val[6:]}"

        # Highlight matched field
        matched_field = getattr(r, "matched_field", "")
        mem_id_disp = f"{GREEN}{BOLD}{mem_id:<11}{RESET}" if matched_field == "member_id" else f"{mem_id:<11}"
        ssn_disp = f"{GREEN}{BOLD}{ssn_val:<11}{RESET}" if matched_field == "ssn" else f"{ssn_val:<11}"
        name_disp = f"{GREEN}{BOLD}{full_name:<23}{RESET}" if matched_field in ["member_name", "first_name", "last_name"] else f"{full_name:<23}"

        row = (
            f"| {BOLD}{CYAN}{idx:02d}{RESET} | "
            f"{YELLOW}{fname:<28}{RESET} | "
            f"{DIM}{seg_idx:>3}{RESET} | "
            f"{name_disp} | "
            f"{mem_id_disp} | "
            f"{ssn_disp} | "
            f"{WHITE}{dob_val:<10}{RESET} |"
        )
        sys.stdout.write(row + "\n")

    sys.stdout.write(f"{BOLD}{MAGENTA}+----+------------------------------+-----+-------------------------+-------------+-------------+------------+{RESET}\n")
    sys.stdout.flush()
