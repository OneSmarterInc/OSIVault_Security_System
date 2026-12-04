"""
osivault.sftp.edi_universal: Modular Universal EDI Family Roster & File Gap Analysis Engine.

Completely self-contained and decoupled from core search/crypto modules.
Given raw matched EDI records across N vault files, computes:
1. Complete Files Registry: Files containing 100% of all unique members for a Member ID.
2. Universal Member Roster: Deduplicated superset of max-to-max unique members (Subscriber, Spouse, Children, etc.).
3. Per-File Absence Matrix: Exact missing roles & member names for every matched file.

To disable or remove this feature, simply remove or disconnect the import hook in `sftp_session.py`.
"""

import os
import sys
from dataclasses import dataclass, field
from typing import List, Dict, Any, Optional, Tuple
from osivault.sftp.edi_search import EDIMatchRecord, normalize_id, normalize_name
from osivault.sftp.terminal_anim import (
    CYAN,
    GREEN,
    YELLOW,
    RED,
    MAGENTA,
    WHITE,
    BOLD,
    DIM,
    RESET,
)

# EDI X12 INS02 Relationship Code Mapping
RELATIONSHIP_LABELS = {
    "18": "Subscriber (Self)",
    "01": "Spouse",
    "19": "Child",
    "09": "Adopted Child",
    "10": "Foster Child",
    "15": "Ward",
    "17": "Stepchild",
    "20": "Employee",
    "21": "Unknown",
    "29": "Significant Other",
    "31": "Court Appointed Guardian",
    "38": "Collateral Dependent",
    "53": "Life Partner",
}

ROLE_PRIORITY = {
    "18": 0,  # Subscriber always first
    "20": 0,
    "01": 1,  # Spouse second
    "53": 1,
    "29": 1,
    "19": 2,  # Children third
    "09": 2,
    "10": 2,
    "17": 2,
}


def extract_relationship_code(record: EDIMatchRecord) -> str:
    """Resolve EDI INS*02 relationship code from EDIMatchRecord or raw INS segment."""
    rel = (getattr(record, "relationship", "") or "").strip()
    if rel:
        return rel
    raw = (getattr(record, "raw_segment", "") or "").strip()
    if raw.upper().startswith("INS*"):
        parts = raw.split("*")
        if len(parts) > 2 and parts[2].strip():
            return parts[2].strip()
    return ""


def resolve_role_label(rel_code: str, gender: str = "", short: bool = False) -> str:
    """Return human-readable relationship role, distinguishing Child gender when known."""
    code = (rel_code or "").strip()
    g = (gender or "").strip().upper()

    if code == "18":
        return "Subscriber" if short else "Subscriber (Self)"
    if code == "01":
        return "Spouse"
    if code == "19":
        if g == "M":
            return "Child (M)" if short else "Child (Son)"
        if g == "F":
            return "Child (F)" if short else "Child (Daughter)"
        return "Child"

    base = RELATIONSHIP_LABELS.get(code)
    if base:
        return base
    return f"Dep ({code})" if (short and code) else (f"Dependent ({code})" if code else "Member")


def _record_richness_score(record: EDIMatchRecord) -> Tuple[int, int, int]:
    """Score record metadata completeness so the best source representation is selected."""
    populated = sum(
        bool(v)
        for v in (
            record.member_id,
            record.ssn,
            record.dob,
            record.gender,
            record.middle_name,
            record.policy_number,
        )
    )
    rel_known = 1 if extract_relationship_code(record) else 0
    return (populated, rel_known, -record.segment_num)


def _format_dob(dob_val: str) -> str:
    if not dob_val:
        return "-"
    if len(dob_val) == 8 and dob_val.isdigit():
        return f"{dob_val[:4]}-{dob_val[4:6]}-{dob_val[6:]}"
    return dob_val


@dataclass
class UniversalMemberProfile:
    """Canonical deduplicated profile for a single unique member in a Member ID family/group."""
    member_key: str
    full_name: str
    first_name: str
    last_name: str
    middle_name: str
    member_id: str
    ssn: str
    dob: str
    gender: str
    relationship_code: str
    role_label: str
    short_role_label: str
    representative: EDIMatchRecord
    source_files_count: int = 1


@dataclass
class FileGapAnalysis:
    """Completeness and missing-member report for a single matched EDI file."""
    file_path: str
    filename: str
    present_count: int
    expected_count: int
    completeness_pct: float
    is_complete: bool
    subscriber_absent: bool
    present_members: List[UniversalMemberProfile] = field(default_factory=list)
    absent_members: List[UniversalMemberProfile] = field(default_factory=list)
    absent_descriptions: List[str] = field(default_factory=list)

    @property
    def status_label(self) -> str:
        if self.is_complete:
            return "COMPLETE"
        if self.subscriber_absent:
            return "SUBSCRIBER ABSENT"
        return "INCOMPLETE"


@dataclass
class UniversalGroupReport:
    """Complete universal analysis report for one Member ID (or search group)."""
    group_id: str
    display_member_id: str
    total_matched_files: int
    complete_files_count: int
    incomplete_files_count: int
    universal_members: List[UniversalMemberProfile]
    complete_files: List[FileGapAnalysis]
    incomplete_files: List[FileGapAnalysis]
    all_files: List[FileGapAnalysis]


@dataclass
class UniversalAnalysisResult:
    """Top-level container returned by EDIUniversalAnalyzer.analyze()."""
    groups: List[UniversalGroupReport]
    selectable_records: List[EDIMatchRecord]
    selectable_files: List[str]


class EDIUniversalAnalyzer:
    """
    Stateless, modular analyzer that transforms flat EDIMatchRecord results
    into a Universal Member Roster, 100%-Complete File Registry, and Per-File Absence Matrix.
    """

    @staticmethod
    def _build_member_key(record: EDIMatchRecord, existing_keys: Dict[Tuple[str, str], str]) -> str:
        norm_last = normalize_name(record.last_name)
        norm_first = normalize_name(record.first_name)
        norm_dob = normalize_id(record.dob)
        norm_ssn = normalize_id(record.ssn)

        if norm_last or norm_first:
            name_pair = (norm_last, norm_first)
            if norm_dob:
                key = f"{norm_last}|{norm_first}|{norm_dob}"
                existing_keys.setdefault(name_pair, key)
                return key
            if name_pair in existing_keys:
                return existing_keys[name_pair]
            if norm_ssn:
                return f"{norm_last}|{norm_first}|ssn:{norm_ssn}"
            return f"{norm_last}|{norm_first}"

        if norm_ssn:
            return f"ssn:{norm_ssn}"
        return f"seg:{record.segment_num}"

    @classmethod
    def analyze(cls, matches: List[EDIMatchRecord], fallback_query: str = "") -> UniversalAnalysisResult:
        """
        Analyze matched records across all scanned files and compute universal completeness & gaps.
        """
        if not matches:
            return UniversalAnalysisResult(groups=[], selectable_records=[], selectable_files=[])

        # Group matches by normalized Member ID so distinct families never cross-bleed
        grouped_matches: Dict[str, List[EDIMatchRecord]] = {}
        display_ids: Dict[str, str] = {}

        for rec in matches:
            norm_mid = normalize_id(rec.member_id)
            group_key = norm_mid if norm_mid else f"QUERY:{normalize_id(fallback_query) or 'MATCHES'}"
            grouped_matches.setdefault(group_key, []).append(rec)
            if group_key not in display_ids:
                display_ids[group_key] = rec.member_id or fallback_query or "N/A"

        group_reports: List[UniversalGroupReport] = []
        selectable_records: List[EDIMatchRecord] = []
        seen_selectable_files: Dict[str, bool] = {}

        for group_key, recs in grouped_matches.items():
            name_to_key_hint: Dict[Tuple[str, str], str] = {}
            # First pass: index records with DOB so missing-DOB records resolve consistently
            for r in recs:
                if normalize_id(r.dob) and (r.last_name or r.first_name):
                    nl = normalize_name(r.last_name)
                    nf = normalize_name(r.first_name)
                    nd = normalize_id(r.dob)
                    name_to_key_hint.setdefault((nl, nf), f"{nl}|{nf}|{nd}")

            # Map file_path -> {member_key: best EDIMatchRecord in that file}
            file_member_map: Dict[str, Dict[str, EDIMatchRecord]] = {}
            file_name_map: Dict[str, str] = {}
            member_occurrence_files: Dict[str, set] = {}
            all_records_by_key: Dict[str, List[EDIMatchRecord]] = {}

            for r in recs:
                mkey = cls._build_member_key(r, name_to_key_hint)
                file_name_map[r.file_path] = r.filename
                fdict = file_member_map.setdefault(r.file_path, {})
                if mkey not in fdict or _record_richness_score(r) > _record_richness_score(fdict[mkey]):
                    fdict[mkey] = r
                member_occurrence_files.setdefault(mkey, set()).add(r.file_path)
                all_records_by_key.setdefault(mkey, []).append(r)

            # Determine best-covered files first to anchor canonical representative source
            file_sizes = {fpath: len(mdict) for fpath, mdict in file_member_map.items()}

            universal_members: List[UniversalMemberProfile] = []
            for mkey, candidate_recs in all_records_by_key.items():
                best_rec = max(
                    candidate_recs,
                    key=lambda r: (
                        file_sizes.get(r.file_path, 0),
                        _record_richness_score(r),
                        # Tie-break deterministically by filename ascending
                        "".join(chr(255 - min(ord(c), 255)) for c in r.filename[:20]),
                    ),
                )
                rel_code = extract_relationship_code(best_rec)
                # Merge non-empty SSN/DOB/middle_name if best_rec happened to miss one
                ssn_val = best_rec.ssn or next((c.ssn for c in candidate_recs if c.ssn), "")
                dob_val = best_rec.dob or next((c.dob for c in candidate_recs if c.dob), "")
                gender_val = best_rec.gender or next((c.gender for c in candidate_recs if c.gender), "")
                mid_val = best_rec.middle_name or next((c.middle_name for c in candidate_recs if c.middle_name), "")
                if not rel_code:
                    for c in candidate_recs:
                        rel_code = extract_relationship_code(c)
                        if rel_code:
                            break

                universal_members.append(
                    UniversalMemberProfile(
                        member_key=mkey,
                        full_name=best_rec.full_name or f"{best_rec.last_name}, {best_rec.first_name}".strip(", "),
                        first_name=best_rec.first_name,
                        last_name=best_rec.last_name,
                        middle_name=mid_val,
                        member_id=best_rec.member_id,
                        ssn=ssn_val,
                        dob=dob_val,
                        gender=gender_val,
                        relationship_code=rel_code,
                        role_label=resolve_role_label(rel_code, gender_val, short=False),
                        short_role_label=resolve_role_label(rel_code, gender_val, short=True),
                        representative=best_rec,
                        source_files_count=len(member_occurrence_files.get(mkey, set())),
                    )
                )

            # Sort universal roster: Subscriber -> Spouse -> Children -> Others, then DOB & Name
            universal_members.sort(
                key=lambda m: (
                    ROLE_PRIORITY.get(m.relationship_code, 3),
                    m.dob or "99999999",
                    m.full_name,
                )
            )

            expected_count = len(universal_members)

            # Per-file gap analysis across ALL matched files
            file_analyses: List[FileGapAnalysis] = []
            for fpath, present_dict in file_member_map.items():
                present_list: List[UniversalMemberProfile] = []
                absent_list: List[UniversalMemberProfile] = []
                absent_desc: List[str] = []

                for um in universal_members:
                    if um.member_key in present_dict:
                        present_list.append(um)
                    else:
                        absent_list.append(um)
                        absent_desc.append(f"{um.role_label}: {um.full_name}")

                present_count = len(present_list)
                is_complete = len(absent_list) == 0
                sub_absent = any(um.relationship_code == "18" for um in absent_list)
                pct = (present_count / expected_count * 100.0) if expected_count else 100.0

                file_analyses.append(
                    FileGapAnalysis(
                        file_path=fpath,
                        filename=file_name_map[fpath],
                        present_count=present_count,
                        expected_count=expected_count,
                        completeness_pct=pct,
                        is_complete=is_complete,
                        subscriber_absent=sub_absent,
                        present_members=present_list,
                        absent_members=absent_list,
                        absent_descriptions=absent_desc,
                    )
                )

            # Order: Complete files first, then highest present count, then filename ascending
            file_analyses.sort(key=lambda fa: (not fa.is_complete, -fa.present_count, fa.filename))
            complete_files = [fa for fa in file_analyses if fa.is_complete]
            incomplete_files = [fa for fa in file_analyses if not fa.is_complete]

            group_reports.append(
                UniversalGroupReport(
                    group_id=group_key,
                    display_member_id=display_ids[group_key],
                    total_matched_files=len(file_analyses),
                    complete_files_count=len(complete_files),
                    incomplete_files_count=len(incomplete_files),
                    universal_members=universal_members,
                    complete_files=complete_files,
                    incomplete_files=incomplete_files,
                    all_files=file_analyses,
                )
            )

            for um in universal_members:
                selectable_records.append(um.representative)
            for fa in file_analyses:
                seen_selectable_files[fa.file_path] = True

        return UniversalAnalysisResult(
            groups=group_reports,
            selectable_records=selectable_records,
            selectable_files=list(seen_selectable_files.keys()),
        )


def render_universal_analysis_report(
    analysis: UniversalAnalysisResult,
    field: str,
    query: str,
    stats: Dict[str, Any],
) -> None:
    """
    Renders enterprise-grade terminal output preserving the Telemetry KPI Summary and displaying:
    1. Complete Record Files (100% Universal Match) - ABOVE Universal Table.
    2. Universal Member Roster (Max-to-Max Unique Members) - MIDDLE Universal Table.
    3. Per-File Absence & Gap Analysis (All Matched Files + Missing Roles/Names) - BELOW Universal Table.
    """
    total_scanned = stats.get("total_files_scanned", 0)
    total_matched_files = stats.get("total_files_matched", 0)
    total_records = stats.get("total_records_matched", 0)
    elapsed = stats.get("elapsed_seconds", 0.0)

    # 1. Exact Preserved Search Telemetry Summary KPI Box
    kpi_box = f"""
{CYAN}+----------------------- [SEARCH TELEMETRY SUMMARY] --------------------------+
|  Files Scanned  : {YELLOW}{total_scanned:<8}{RESET}{CYAN} | Files Matched  : {GREEN}{total_matched_files:<8}{RESET}{CYAN} |
|  Records Found  : {GREEN}{total_records:<8}{RESET}{CYAN} | Scan Duration  : {WHITE}{elapsed:.2f}s{RESET}{CYAN}      |
+-----------------------------------------------------------------------------+{RESET}
"""
    sys.stdout.write(kpi_box)

    if not analysis.groups:
        empty_msg = f"""
{YELLOW}[NOTICE] No matching records found for {BOLD}'{query}'{RESET}{YELLOW} in {BOLD}{field.upper()}{RESET}{YELLOW}.{RESET}
{DIM}Tip: Try searching by partial name, 9-digit SSN (with or without dashes), or Member ID.{RESET}
"""
        sys.stdout.write(empty_msg)
        sys.stdout.flush()
        return

    global_rec_idx = 0

    for g_idx, grp in enumerate(analysis.groups, 1):
        if len(analysis.groups) > 1:
            sys.stdout.write(
                f"\n{BOLD}{CYAN}=== [GROUP {g_idx}/{len(analysis.groups)}] MEMBER ID: {YELLOW}{grp.display_member_id}{CYAN} "
                f"({len(grp.universal_members)} Universal Members across {grp.total_matched_files} Matched Files) ==={RESET}\n"
            )

        # ------------------------------------------------------------------
        # SECTION A (ABOVE UNIVERSAL TABLE): 100% COMPLETE RECORD FILES
        # ------------------------------------------------------------------
        sys.stdout.write(
            f"\n{BOLD}{GREEN}[1/3 COMPLETE RECORD FILES] {grp.complete_files_count}/{grp.total_matched_files} "
            f"Matched File(s) Contain ALL {len(grp.universal_members)} Universal Member(s){RESET}\n"
        )
        if grp.complete_files:
            sys.stdout.write(
                f"{GREEN}+----+----------------------------------------+-----------+------------+------------------+{RESET}\n"
                f"{GREEN}| #  | File Name (100% Complete)              | Members   | Coverage   | Status           |{RESET}\n"
                f"{GREEN}+----+----------------------------------------+-----------+------------+------------------+{RESET}\n"
            )
            for idx, fa in enumerate(grp.complete_files, 1):
                fname = fa.filename
                if len(fname) > 38:
                    fname = fname[:35] + "..."
                pres = f"{fa.present_count}/{fa.expected_count}"
                cov = f"{fa.completeness_pct:.0f}%"
                sys.stdout.write(
                    f"| {BOLD}{CYAN}{idx:02d}{RESET} | {YELLOW}{fname:<38}{RESET} | {GREEN}{pres:<9}{RESET} | "
                    f"{GREEN}{cov:<10}{RESET} | {GREEN}{BOLD}{'COMPLETE (100%)':<16}{RESET} |\n"
                )
            sys.stdout.write(
                f"{GREEN}+----+----------------------------------------+-----------+------------+------------------+{RESET}\n"
            )
        else:
            max_present = max((fa.present_count for fa in grp.all_files), default=0)
            sys.stdout.write(
                f"{YELLOW}[NOTICE] No single file individually contains all {len(grp.universal_members)} universal members "
                f"(Highest single-file coverage: {max_present}/{len(grp.universal_members)}).{RESET}\n"
            )

        # ------------------------------------------------------------------
        # SECTION B (MIDDLE): UNIVERSAL MEMBER ROSTER TABLE
        # ------------------------------------------------------------------
        sys.stdout.write(
            f"\n{BOLD}{MAGENTA}[2/3 UNIVERSAL MEMBER ROSTER] Max Unique Members for Member ID "
            f"'{YELLOW}{grp.display_member_id}{MAGENTA}' ({len(grp.universal_members)} Total){RESET}\n"
        )
        sys.stdout.write(
            f"{BOLD}{MAGENTA}+----+----------------------------+-----+-----------------------+--------------+--------------+-------------+------------+{RESET}\n"
            f"{BOLD}{MAGENTA}| #  | Top Source File            | Seg | Member Name           | Role         | Member ID    | SSN         | DOB        |{RESET}\n"
            f"{BOLD}{MAGENTA}+----+----------------------------+-----+-----------------------+--------------+--------------+-------------+------------+{RESET}\n"
        )
        for um in grp.universal_members:
            global_rec_idx += 1
            rec = um.representative
            fname = rec.filename
            if len(fname) > 26:
                fname = fname[:23] + "..."

            full_name = um.full_name
            if len(full_name) > 21:
                full_name = full_name[:19] + ".."

            role_disp = um.short_role_label
            if len(role_disp) > 12:
                role_disp = role_disp[:12]

            mem_id = um.member_id or "-"
            if len(mem_id) > 12:
                mem_id = mem_id[:12]

            ssn_val = um.ssn or "-"
            if len(ssn_val) > 11:
                ssn_val = ssn_val[:11]

            dob_val = _format_dob(um.dob)

            matched_field = getattr(rec, "matched_field", "")
            mem_id_disp = f"{GREEN}{BOLD}{mem_id:<12}{RESET}" if matched_field == "member_id" else f"{mem_id:<12}"
            ssn_disp = f"{GREEN}{BOLD}{ssn_val:<11}{RESET}" if matched_field == "ssn" else f"{ssn_val:<11}"
            name_disp = (
                f"{GREEN}{BOLD}{full_name:<21}{RESET}"
                if matched_field in ["member_name", "first_name", "last_name"]
                else f"{full_name:<21}"
            )
            role_color = CYAN if um.relationship_code == "18" else WHITE

            sys.stdout.write(
                f"| {BOLD}{CYAN}{global_rec_idx:02d}{RESET} | "
                f"{YELLOW}{fname:<26}{RESET} | "
                f"{DIM}{rec.segment_num:>3}{RESET} | "
                f"{name_disp} | "
                f"{role_color}{role_disp:<12}{RESET} | "
                f"{mem_id_disp} | "
                f"{ssn_disp} | "
                f"{WHITE}{dob_val:<10}{RESET} |\n"
            )
        sys.stdout.write(
            f"{BOLD}{MAGENTA}+----+----------------------------+-----+-----------------------+--------------+--------------+-------------+------------+{RESET}\n"
        )

        # ------------------------------------------------------------------
        # SECTION C (BELOW UNIVERSAL TABLE): PER-FILE ABSENCE & GAP MATRIX
        # ------------------------------------------------------------------
        sys.stdout.write(
            f"\n{BOLD}{CYAN}[3/3 PER-FILE ABSENCE & GAP ANALYSIS] Breakdown Across All {grp.total_matched_files} Matched File(s){RESET}\n"
        )
        sys.stdout.write(
            f"{CYAN}+------+----------------------------------+---------+-------------------+----------------------------------------------------+{RESET}\n"
            f"{CYAN}| File | Matched File Name                | Present | Status            | Absent Members (Missing Roles & Names)             |{RESET}\n"
            f"{CYAN}+------+----------------------------------+---------+-------------------+----------------------------------------------------+{RESET}\n"
        )
        for f_idx, fa in enumerate(grp.all_files, 1):
            fname = fa.filename
            if len(fname) > 32:
                fname = fname[:29] + "..."

            pres_str = f"{fa.present_count}/{fa.expected_count}"
            if fa.is_complete:
                status_str = f"{GREEN}{BOLD}{'COMPLETE':<17}{RESET}"
                absent_lines = ["None (All Present)"]
            elif fa.subscriber_absent:
                status_str = f"{RED}{BOLD}{'SUBSCRIBER ABSENT':<17}{RESET}"
                absent_lines = fa.absent_descriptions
            else:
                status_str = f"{YELLOW}{BOLD}{'INCOMPLETE':<17}{RESET}"
                absent_lines = fa.absent_descriptions

            # Wrap long absent member items cleanly inside 50-char column
            wrapped_lines: List[str] = []
            for item in absent_lines:
                if len(item) <= 50:
                    wrapped_lines.append(item)
                else:
                    wrapped_lines.append(item[:47] + "...")

            fid_label = f"F{f_idx}"
            for line_i, abs_line in enumerate(wrapped_lines):
                abs_colored = (
                    f"{GREEN}{abs_line:<50}{RESET}"
                    if fa.is_complete
                    else (f"{RED}{abs_line:<50}{RESET}" if "Subscriber" in abs_line else f"{YELLOW}{abs_line:<50}{RESET}")
                )
                if line_i == 0:
                    sys.stdout.write(
                        f"| {BOLD}{CYAN}{fid_label:<4}{RESET} | {YELLOW}{fname:<32}{RESET} | "
                        f"{WHITE}{pres_str:<7}{RESET} | {status_str} | {abs_colored} |\n"
                    )
                else:
                    sys.stdout.write(
                        f"| {'':<4} | {'':<32} | {'':<7} | {'':<17} | {abs_colored} |\n"
                    )

        sys.stdout.write(
            f"{CYAN}+------+----------------------------------+---------+-------------------+----------------------------------------------------+{RESET}\n"
        )

    sys.stdout.flush()
