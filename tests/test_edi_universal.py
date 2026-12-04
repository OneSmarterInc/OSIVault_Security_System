"""
tests/test_edi_universal.py: Comprehensive Test Suite for Modular Universal EDI Family Roster & File Gap Analysis.

Covers:
1. Realistic 100-file vault simulation (50 matched files: 10 complete, 40 partial/missing Spouse/Son/Daughter/Subscriber).
2. Distributed union superset (when no single file has 100% of members).
3. Multi-family grouping isolation (searching by name across unrelated Member IDs).
4. Encrypted AES-256-GCM vault scan -> Universal Analysis -> Exact Terminal Table Ordering.
5. Modular toggle / removal safety (ENABLE_UNIVERSAL_ANALYSIS=False fallback).
6. CLI integration (`sftp_session search` with `F<num>` file selection).
"""

import os
import io
import pytest
from unittest.mock import patch, MagicMock
from django.core.management import call_command

from osivault.sftp.crypto import encrypt_file_payload, generate_sftp_key
from osivault.sftp.edi_search import EDISearchEngine, EDIMatchRecord
from osivault.sftp.edi_universal import (
    EDIUniversalAnalyzer,
    render_universal_analysis_report,
    resolve_role_label,
)
from osivault.sftp.models import SFTPSuperUser, SFTPSuperUserYubiKey
from osivault.sftp.session import create_session, _shred_session_file


def _build_mulley_edi(include_shawn=True, include_erika=True, include_maja=True, include_caelan=True, dob_override=None):
    """Build realistic EDI 834 payload for MULLEY family (Member ID LAM839007080)."""
    segments = [
        "ISA*00*          *00*          *30*34-0751987A    *30*06-0303370     *260218*0723*^*00501*000000010*0*P*>~",
        "GS*BE*34-0751987A*06-0303370*20260218*0723*10*X*005010X220A1~",
        "ST*834*0043*005010X220A1~",
        "N1*P5*AMO TRUST*FI*340751987~",
        "N1*IN*CIGNA*FI*06-0303370~",
    ]
    if include_shawn:
        shawn_dob = dob_override if dob_override is not None else "19690403"
        segments.extend([
            "INS*Y*18*030*XN*A*E**FT~",
            "REF*0F*LAM839007080~",
            "NM1*IL*1*MULLEY*SHAWN****34*001608370~",
            f"DMG*D8*{shawn_dob}*M~" if shawn_dob else "DMG*D8**M~",
        ])
    if include_erika:
        segments.extend([
            "INS*N*01*030**A*E~",
            "REF*0F*LAM839007080~",
            "NM1*IL*1*MULLEY*ERIKA~",
            "DMG*D8*19701218*F~",
        ])
    if include_maja:
        segments.extend([
            "INS*N*19*030**A*E~",
            "REF*0F*LAM839007080~",
            "NM1*IL*1*MULLEY*MAJA~",
            "DMG*D8*20060817*F~",
        ])
    if include_caelan:
        segments.extend([
            "INS*N*19*030**A*E~",
            "REF*0F*LAM839007080~",
            "NM1*IL*1*MULLEY*CAELAN~",
            "DMG*D8*20090806*M~",
        ])
    segments.extend(["SE*20*0043~", "GE*1*10~", "IEA*1*000000010~"])
    return "\n".join(segments)


def test_role_label_resolution():
    """Verify EDI X12 INS02 codes and child gender resolve to clear role labels."""
    assert resolve_role_label("18", "M") == "Subscriber (Self)"
    assert resolve_role_label("01", "F") == "Spouse"
    assert resolve_role_label("19", "F") == "Child (Daughter)"
    assert resolve_role_label("19", "M") == "Child (Son)"
    assert resolve_role_label("19", "") == "Child"
    assert resolve_role_label("19", "M", short=True) == "Child (M)"
    assert resolve_role_label("19", "F", short=True) == "Child (F)"


def test_100_files_vault_50_matched_10_complete_40_partial(tmp_path):
    """
    Simulate 100 encrypted vault files:
    - 50 unrelated files
    - 10 files with all 4 members (Complete)
    - 15 files missing Spouse (Erika)
    - 10 files missing Daughter (Maja)
    - 10 files missing Both Children (Maja & Caelan)
    - 5 files missing Primary Subscriber (Shawn) with dependents present
    """
    key = generate_sftp_key()
    idx = 0

    def write_enc(content: str, prefix: str):
        nonlocal idx
        idx += 1
        enc, _, _ = encrypt_file_payload(content.encode("utf-8"), key=key)
        fpath = tmp_path / f"{prefix}_{idx:03d}.enc"
        fpath.write_bytes(enc)
        return str(fpath)

    # 10 Complete files
    for _ in range(10):
        write_enc(_build_mulley_edi(True, True, True, True), "amo_complete")

    # 15 Missing Spouse
    for _ in range(15):
        write_enc(_build_mulley_edi(True, False, True, True), "amo_no_spouse")

    # 10 Missing Daughter
    for _ in range(10):
        write_enc(_build_mulley_edi(True, True, False, True), "amo_no_daughter")

    # 10 Missing Both Children
    for _ in range(10):
        write_enc(_build_mulley_edi(True, True, False, False), "amo_no_children")

    # 5 Missing Subscriber (Self) while dependents present
    for _ in range(5):
        write_enc(_build_mulley_edi(False, True, True, True), "amo_no_subscriber")

    # 50 Unrelated files
    other_edi = "ST*834*0001~INS*Y*18~REF*0F*OTHER_999~NM1*IL*1*DOE*JANE****34*999887777~SE*4*0001~"
    for _ in range(50):
        write_enc(other_edi, "other_payer")

    matches, stats = EDISearchEngine.search_vault(
        vault_dir=str(tmp_path),
        field_type="member_id",
        query="LAM839007080",
        key_bytes=key,
        max_workers=4,
    )

    assert stats["total_files_scanned"] == 100
    assert stats["total_files_matched"] == 50

    analysis = EDIUniversalAnalyzer.analyze(matches, fallback_query="LAM839007080")
    assert len(analysis.groups) == 1

    grp = analysis.groups[0]
    assert grp.display_member_id == "LAM839007080"
    assert grp.total_matched_files == 50
    assert grp.complete_files_count == 10
    assert grp.incomplete_files_count == 40
    assert len(grp.universal_members) == 4

    # Universal roster order: Subscriber -> Spouse -> Child (Daughter) -> Child (Son)
    roles = [m.role_label for m in grp.universal_members]
    assert roles == ["Subscriber (Self)", "Spouse", "Child (Daughter)", "Child (Son)"]
    names = [m.first_name for m in grp.universal_members]
    assert names == ["SHAWN", "ERIKA", "MAJA", "CAELAN"]

    # Check gap descriptions for specific file categories
    by_prefix = {fa.filename.rsplit("_", 1)[0]: [] for fa in grp.all_files}
    for fa in grp.all_files:
        by_prefix[fa.filename.rsplit("_", 1)[0]].append(fa)

    assert all(fa.is_complete and fa.present_count == 4 for fa in by_prefix["amo_complete"])
    assert all(fa.present_count == 3 and "Spouse: MULLEY, ERIKA" in fa.absent_descriptions for fa in by_prefix["amo_no_spouse"])
    assert all(fa.present_count == 3 and "Child (Daughter): MULLEY, MAJA" in fa.absent_descriptions for fa in by_prefix["amo_no_daughter"])
    assert all(
        fa.present_count == 2
        and "Child (Daughter): MULLEY, MAJA" in fa.absent_descriptions
        and "Child (Son): MULLEY, CAELAN" in fa.absent_descriptions
        for fa in by_prefix["amo_no_children"]
    )
    assert all(
        fa.subscriber_absent
        and fa.status_label == "SUBSCRIBER ABSENT"
        and "Subscriber (Self): MULLEY, SHAWN" in fa.absent_descriptions
        for fa in by_prefix["amo_no_subscriber"]
    )


def test_distributed_union_when_no_single_file_is_complete(tmp_path):
    """If File A has {Shawn, Erika} and File B has {Shawn, Maja, Caelan}, Universal Roster still has all 4."""
    f1 = tmp_path / "part1.edi"
    f2 = tmp_path / "part2.edi"
    f1.write_text(_build_mulley_edi(True, True, False, False), encoding="utf-8")
    f2.write_text(_build_mulley_edi(True, False, True, True), encoding="utf-8")

    matches, stats = EDISearchEngine.search_vault(str(tmp_path), "member_id", "LAM839007080", b"0" * 32)
    analysis = EDIUniversalAnalyzer.analyze(matches)
    grp = analysis.groups[0]

    assert len(grp.universal_members) == 4
    assert grp.complete_files_count == 0
    assert grp.incomplete_files_count == 2

    fa_map = {fa.filename: fa for fa in grp.all_files}
    assert fa_map["part1.edi"].present_count == 2
    assert len(fa_map["part1.edi"].absent_members) == 2
    assert fa_map["part2.edi"].present_count == 3
    assert fa_map["part2.edi"].absent_descriptions == ["Spouse: MULLEY, ERIKA"]


def test_duplicate_segments_within_single_file_and_missing_dob_reconciled(tmp_path):
    """Duplicate coverage segments inside one file & missing DOB in one file still deduplicate cleanly."""
    # File 1: Shawn with medical + dental loops, plus Erika with full DOB
    dup_shawn = (
        "ST*834*0001~"
        "INS*Y*18*030~REF*0F*LAM839007080~NM1*IL*1*MULLEY*SHAWN****34*001608370~DMG*D8*19690403*M~"
        "INS*Y*18*030~REF*0F*LAM839007080~NM1*IL*1*MULLEY*SHAWN****34*001608370~DMG*D8*19690403*M~"
        "INS*N*01*030~REF*0F*LAM839007080~NM1*IL*1*MULLEY*ERIKA~DMG*D8*19701218*F~"
    )
    # File 2: Shawn missing DOB, Erika present
    missing_dob = _build_mulley_edi(True, True, False, False, dob_override="")

    (tmp_path / "f1.edi").write_text(dup_shawn, encoding="utf-8")
    (tmp_path / "f2.edi").write_text(missing_dob, encoding="utf-8")

    matches, _ = EDISearchEngine.search_vault(str(tmp_path), "member_id", "LAM839007080", b"0" * 32)
    analysis = EDIUniversalAnalyzer.analyze(matches)
    grp = analysis.groups[0]

    assert len(grp.universal_members) == 2
    assert grp.complete_files_count == 2


def test_multi_family_groups_do_not_bleed(tmp_path):
    """Searching by last name across two different Member IDs creates separate universal groups."""
    f1 = tmp_path / "smith_family_a.edi"
    f2 = tmp_path / "smith_family_b.edi"
    f1.write_text(
        "ST*834*0001~INS*Y*18~REF*0F*FAM_A~NM1*IL*1*SMITH*JOHN~DMG*D8*19800101*M~"
        "INS*N*01~REF*0F*FAM_A~NM1*IL*1*SMITH*ALICE~DMG*D8*19820202*F~",
        encoding="utf-8",
    )
    f2.write_text(
        "ST*834*0002~INS*Y*18~REF*0F*FAM_B~NM1*IL*1*SMITH*ROBERT~DMG*D8*19750505*M~",
        encoding="utf-8",
    )

    matches, _ = EDISearchEngine.search_vault(str(tmp_path), "member_name", "SMITH", b"0" * 32)
    analysis = EDIUniversalAnalyzer.analyze(matches)

    assert len(analysis.groups) == 2
    group_counts = {g.display_member_id: len(g.universal_members) for g in analysis.groups}
    assert group_counts == {"FAM_A": 2, "FAM_B": 1}


def test_render_section_ordering_complete_universal_gap(tmp_path, capsys):
    """Verify exact vertical terminal ordering: Summary -> Complete Files -> Universal Roster -> Gap Table."""
    (tmp_path / "file_full.edi").write_text(_build_mulley_edi(True, True, True, True), encoding="utf-8")
    (tmp_path / "file_partial.edi").write_text(_build_mulley_edi(True, False, True, False), encoding="utf-8")

    matches, stats = EDISearchEngine.search_vault(str(tmp_path), "member_id", "LAM839007080", b"0" * 32)
    analysis = EDIUniversalAnalyzer.analyze(matches, fallback_query="LAM839007080")

    render_universal_analysis_report(analysis, "member_id", "LAM839007080", stats)
    out = capsys.readouterr().out

    pos_kpi = out.find("[SEARCH TELEMETRY SUMMARY]")
    pos_complete = out.find("[1/3 COMPLETE RECORD FILES]")
    pos_universal = out.find("[2/3 UNIVERSAL MEMBER ROSTER]")
    pos_gap = out.find("[3/3 PER-FILE ABSENCE & GAP ANALYSIS]")

    assert -1 not in (pos_kpi, pos_complete, pos_universal, pos_gap)
    assert pos_kpi < pos_complete < pos_universal < pos_gap
    assert "LAM839007080" in out  # Full Member ID shown cleanly without 11-char truncation
    assert "COMPLETE (100%)" in out
    assert "Spouse: MULLEY, ERIKA" in out
    assert "Child (Son): MULLEY, CAELAN" in out


@pytest.mark.django_db
def test_cli_sftp_session_search_universal_and_modular_fallback(tmp_path, capsys):
    """
    Verify sftp_session CLI:
    1. Renders Universal Report when enabled and supports 'F2' file inspection selection.
    2. Cleanly falls back to legacy table when ENABLE_UNIVERSAL_ANALYSIS=False.
    """
    _shred_session_file()
    su = SFTPSuperUser.objects.create_superuser("uni_admin", "uni@osivault.com", "+14155550101", "Pass12345!")
    yk = SFTPSuperUserYubiKey.objects.create(superuser=su, slot_type="PRIMARY", key_label="Key", credential_id="c_u", public_key="pk_u")
    create_session(su, yk, duration_minutes=30)

    key = b"osivault_sftp_secret_key_32bytes"
    enc_full, _, _ = encrypt_file_payload(_build_mulley_edi(True, True, True, True).encode("utf-8"), key=key)
    enc_part, _, _ = encrypt_file_payload(_build_mulley_edi(True, False, True, True).encode("utf-8"), key=key)

    (tmp_path / "a_full.enc").write_bytes(enc_full)
    (tmp_path / "b_partial.enc").write_bytes(enc_part)

    try:
        # 1. Universal enabled: select 'F2' (the partial file) then 'Q' to exit loop
        with patch("osivault.sftp.management.commands.sftp_session.launch_secure_notepad_viewer") as mock_view:
            with patch("builtins.input", side_effect=["F2", "Q"]):
                call_command(
                    "sftp_session",
                    "search",
                    "--vault-dir", str(tmp_path),
                    "--field", "member_id",
                    "--query", "LAM839007080",
                )
            assert mock_view.called
            opened_bytes = mock_view.call_args[0][0]
            assert b"ERIKA" not in opened_bytes  # F2 is b_partial.enc (missing Erika)

        out_uni = capsys.readouterr().out
        assert "[1/3 COMPLETE RECORD FILES]" in out_uni
        assert "[2/3 UNIVERSAL MEMBER ROSTER]" in out_uni
        assert "[3/3 PER-FILE ABSENCE & GAP ANALYSIS]" in out_uni

        # 2. Modular removal toggle: disabling ENABLE_UNIVERSAL_ANALYSIS runs original table cleanly
        with patch("osivault.sftp.management.commands.sftp_session.ENABLE_UNIVERSAL_ANALYSIS", False):
            with patch("builtins.input", return_value="Q"):
                call_command(
                    "sftp_session",
                    "search",
                    "--vault-dir", str(tmp_path),
                    "--field", "member_id",
                    "--query", "LAM839007080",
                )
        out_legacy = capsys.readouterr().out
        assert "[SEARCH TELEMETRY SUMMARY]" in out_legacy
        assert "[1/3 COMPLETE RECORD FILES]" not in out_legacy
    finally:
        _shred_session_file()
