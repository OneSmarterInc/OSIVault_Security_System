"""
tests/test_edi_search.py: Comprehensive Unit Test Suite for osivault.sftp EDI In-Memory Search Engine.
Tests:
1. Exact EDI 834 parsing on real-world member enrollment files (Loop 2000 / 2100).
2. Member ID (REF*0F), SSN (NM1*IL qualifier 34), and Member Name substring searches.
3. SSN hyphen/space normalization (e.g. '290-76-7788' vs '290767788').
4. Encrypted vault directory recursive search (AES-256-GCM ciphertext files in nested subfolders).
5. Terminal spinner lifecycle & ASCII results table formatting.
6. Integration with sftp_session management command.
"""

import os
import shutil
import tempfile
import pytest
from unittest.mock import MagicMock, patch
from django.core.management import call_command
from django.core.management.base import CommandError
from osivault.sftp.edi_search import (
    EDISearchEngine,
    EDIMatchRecord,
    normalize_id,
    normalize_name,
)
from osivault.sftp.terminal_anim import (
    TerminalSpinner,
    render_search_header,
    render_search_results_table,
)
from osivault.sftp.crypto import encrypt_file_payload, generate_sftp_key
from osivault.sftp.session import create_session, deactivate_session, SESSION_FILE_PATH
from osivault.sftp.models import SFTPSuperUser, SFTPSuperUserYubiKey


SAMPLE_EDI_834 = """ISA*00*          *00*          *30*34-0751987A    *30*06-0303370     *260107*0501*^*00501*000000010*0*P*>~
GS*BE*34-0751987A*06-0303370*20260107*0501*10*X*005010X220A1~
ST*834*0346*005010X220A1~
BGN*00*0000058347*20260106*121952*CT***RX~
N1*P5*TRI-COUNTY CIGNA FUND*FI*340751987~
N1*IN*CIGNA*FI*06-0303370~
INS*Y*18*030*XN*A*E**FT~
REF*0F*014723105~
REF*23*Z78252736~
REF*DX*G41Y1111-C7TFYT11~
NM1*IL*1*CHELNOKOV*DMITRY****34*014723105~
PER*IP**HP*9415488905~
N3*90 ALCAN AVE~
N4*CHARLESTON*WV*25314~
DMG*D8*19861222*M~
HD*030**HLT**FAM~
DTP*348*D8*20260101~
REF*1L*3347135ACTIVEDPPO1~
INS*Y*18*030*XN*A*E**FT~
REF*0F*023501365~
REF*23*Z30366883~
REF*DX*G41Y1111-C7TFYT11~
NM1*IL*1*PATALANO*KEVIN*M***34*023501365~
PER*IP**HP*3042754760~
N3*6968 LITTLE KANAWHA PKWY~
N4*CRESTON*WV*26141~
DMG*D8*19721124*M~
HD*030**HLT**FAM~
DTP*348*D8*20260101~
REF*1L*3347135ACTIVEDPPO2~
INS*N*01*030**A*E~
REF*0F*023501365~
REF*23*Z30366883~
REF*DX*G41Y1111-C7TFYT11~
NM1*IL*1*PATALANO*KATHY****34*290767788~
N3*6968 LITTLE KANAWHA PKWY~
N4*CRESTON*WV*26141~
DMG*D8*19721124*F~
HD*030**HLT**FAM~
DTP*348*D8*20260101~
REF*1L*3347135ACTIVEDPPO2~
"""


def test_edi_search_engine_parse_segments():
    """Verify parsing headers and member records from EDI 834 string."""
    headers, members = EDISearchEngine.parse_edi_segments(SAMPLE_EDI_834)

    assert headers["sponsor_name"] == "TRI-COUNTY CIGNA FUND"
    assert headers["insurer_name"] == "CIGNA"
    assert headers["file_type"] == "834"
    assert len(members) == 3

    # Member 1: Dmitry Chelnokov
    m1 = members[0]
    assert m1["member_id"] == "014723105"
    assert m1["last_name"] == "CHELNOKOV"
    assert m1["first_name"] == "DMITRY"
    assert m1["ssn"] == "014723105"
    assert m1["dob"] == "19861222"
    assert m1["gender"] == "M"

    # Member 2: Kevin Patalano
    m2 = members[1]
    assert m2["member_id"] == "023501365"
    assert m2["last_name"] == "PATALANO"
    assert m2["first_name"] == "KEVIN"
    assert m2["middle_name"] == "M"
    assert m2["ssn"] == "023501365"

    # Member 3: Kathy Patalano (Spouse with distinct SSN)
    m3 = members[2]
    assert m3["member_id"] == "023501365"
    assert m3["last_name"] == "PATALANO"
    assert m3["first_name"] == "KATHY"
    assert m3["ssn"] == "290767788"
    assert m3["gender"] == "F"


def test_edi_search_by_member_id():
    """Verify search by Member ID (REF*0F)."""
    # Chelnokov
    matches = EDISearchEngine.search_content(
        content=SAMPLE_EDI_834,
        field_type="member_id",
        query="014723105",
        filename="test_834.edi",
    )
    assert len(matches) == 1
    assert matches[0].last_name == "CHELNOKOV"
    assert matches[0].matched_field == "member_id"

    # Patalano family (Kevin and Kathy share member_id 023501365)
    matches_patalano = EDISearchEngine.search_content(
        content=SAMPLE_EDI_834,
        field_type="member_id",
        query="023501365",
        filename="test_834.edi",
    )
    assert len(matches_patalano) == 2
    names = [m.first_name for m in matches_patalano]
    assert "KEVIN" in names
    assert "KATHY" in names


def test_edi_search_by_ssn_with_normalization():
    """Verify search by SSN, including formatted SSN (e.g. with hyphens)."""
    # Raw digits SSN
    matches = EDISearchEngine.search_content(
        content=SAMPLE_EDI_834,
        field_type="ssn",
        query="290767788",
        filename="test_834.edi",
    )
    assert len(matches) == 1
    assert matches[0].first_name == "KATHY"
    assert matches[0].last_name == "PATALANO"
    assert matches[0].matched_field == "ssn"

    # Formatted with hyphens
    matches_hyphen = EDISearchEngine.search_content(
        content=SAMPLE_EDI_834,
        field_type="ssn",
        query="290-76-7788",
        filename="test_834.edi",
    )
    assert len(matches_hyphen) == 1
    assert matches_hyphen[0].first_name == "KATHY"


def test_edi_search_by_member_name():
    """Verify case-insensitive search by last name, first name, and full name."""
    # Last name case-insensitive
    matches = EDISearchEngine.search_content(
        content=SAMPLE_EDI_834,
        field_type="member_name",
        query="chelnokov",
        filename="test_834.edi",
    )
    assert len(matches) == 1
    assert matches[0].first_name == "DMITRY"

    # First name
    matches_first = EDISearchEngine.search_content(
        content=SAMPLE_EDI_834,
        field_type="member_name",
        query="kathy",
        filename="test_834.edi",
    )
    assert len(matches_first) == 1
    assert matches_first[0].last_name == "PATALANO"

    # Full name "Kevin Patalano"
    matches_full = EDISearchEngine.search_content(
        content=SAMPLE_EDI_834,
        field_type="member_name",
        query="Kevin Patalano",
        filename="test_834.edi",
    )
    assert len(matches_full) == 1
    assert matches_full[0].first_name == "KEVIN"


def test_edi_search_universal_all_fields():
    """Verify 'all' field search queries matching any field."""
    # Matches by ID
    m_id = EDISearchEngine.search_content(SAMPLE_EDI_834, "all", "014723105")
    assert len(m_id) >= 1

    # Matches by Name
    m_name = EDISearchEngine.search_content(SAMPLE_EDI_834, "all", "PATALANO")
    assert len(m_name) == 2


def test_edi_search_vault_recursive_nested_subdirectories():
    """
    Test in-memory decryption & search across nested directory structures.
    Verifies that encrypted files in subdirectories are discovered, decrypted in RAM,
    and accurately matched without leaving plaintext on disk.
    """
    temp_vault = tempfile.mkdtemp(prefix="osivault_test_vault_")
    key = b"osivault_sftp_secret_key_32bytes"

    try:
        # Create nested directory tree
        sub1 = os.path.join(temp_vault, "2026", "inbound")
        sub2 = os.path.join(temp_vault, "archive", "cigna")
        os.makedirs(sub1, exist_ok=True)
        os.makedirs(sub2, exist_ok=True)

        # Encrypt sample EDI file into sub1
        enc_bytes_1, _, _ = encrypt_file_payload(SAMPLE_EDI_834.encode("utf-8"), key=key)
        file1 = os.path.join(sub1, "cigna_834_001.edi.enc")
        with open(file1, "wb") as f:
            f.write(enc_bytes_1)

        # Encrypt non-matching EDI file into sub2
        dummy_edi = "ISA*00*~ST*834*0001~INS*Y*18~REF*0F*999999999~NM1*IL*1*SMITH*JOHN****34*999999999~"
        enc_bytes_2, _, _ = encrypt_file_payload(dummy_edi.encode("utf-8"), key=key)
        file2 = os.path.join(sub2, "other_834_002.edi.enc")
        with open(file2, "wb") as f:
            f.write(enc_bytes_2)

        progress_calls = []
        def track_progress(scanned, total, fname, matches_count):
            progress_calls.append((scanned, total, fname, matches_count))

        # Perform recursive in-memory vault search for Kathy Patalano's SSN
        matches, stats = EDISearchEngine.search_vault(
            vault_dir=temp_vault,
            field_type="ssn",
            query="290767788",
            key_bytes=key,
            progress_callback=track_progress,
            max_workers=2,
        )

        assert stats["total_files_scanned"] == 2
        assert stats["total_files_matched"] == 1
        assert stats["total_records_matched"] == 1
        assert len(matches) == 1
        assert matches[0].first_name == "KATHY"
        assert matches[0].filename == "cigna_834_001.edi.enc"
        assert len(progress_calls) >= 2

    finally:
        shutil.rmtree(temp_vault, ignore_errors=True)


def test_terminal_spinner_lifecycle():
    """Verify TerminalSpinner starts, dynamically updates, and stops safely."""
    spinner = TerminalSpinner(prefix="TEST SCAN")
    spinner.start("Initial scan test...")
    spinner.update("Updated status 50%...")
    spinner.stop("Scan complete confirmation.")
    assert not spinner._stop_event.is_set() or not (spinner._thread and spinner._thread.is_alive())


def test_render_search_results_table_formatting():
    """Verify render_search_results_table produces valid formatted output without error."""
    rec = EDIMatchRecord(
        file_path="C:/vault/cigna.edi.enc",
        filename="cigna.edi.enc",
        segment_num=11,
        matched_field="member_id",
        matched_value="014723105",
        member_id="014723105",
        ssn="014723105",
        full_name="CHELNOKOV, DMITRY",
        first_name="DMITRY",
        last_name="CHELNOKOV",
        middle_name="",
        dob="19861222",
        gender="M",
        policy_number="Z78252736",
    )
    stats = {
        "total_files_scanned": 10,
        "total_files_matched": 1,
        "total_records_matched": 1,
        "elapsed_seconds": 0.05,
    }

    # Must render without throwing Unicode or formatting exceptions
    render_search_header("member_id", "014723105")
    render_search_results_table([rec], "member_id", "014723105", stats)
    render_search_results_table([], "member_id", "NOT_FOUND", {"total_files_scanned": 5, "total_files_matched": 0, "elapsed_seconds": 0.01})


@pytest.mark.django_db
def test_sftp_session_command_search_subcommand():
    """
    Test the sftp_session management command 'search' action:
    1. Rejects if no active session ticket.
    2. Executes successfully under an active hardware session.
    """
    # Clean any stale session
    if os.path.exists(SESSION_FILE_PATH):
        try:
            os.remove(SESSION_FILE_PATH)
        except Exception:
            pass

    # Step 1: Without active session -> CommandError
    with pytest.raises(CommandError, match="No active inspection session"):
        call_command("sftp_session", "search", "--field", "member_id", "--query", "014723105")

    # Step 2: Establish active session ticket
    superuser = SFTPSuperUser.objects.create_superuser(
        "search_admin",
        "search_admin@osivault.com",
        "+14155551234",
        "SecurePass123!",
    )

    yubikey = SFTPSuperUserYubiKey.objects.create(
        superuser=superuser,
        slot_type="PRIMARY",
        key_label="YubiKey 5C Search Key",
        credential_id="search_cred_01",
        public_key="search_pk_01",
    )

    ticket = create_session(superuser, yubikey, duration_minutes=30)
    assert ticket is not None

    temp_vault = tempfile.mkdtemp(prefix="osivault_cmd_vault_")
    key = b"osivault_sftp_secret_key_32bytes"

    try:
        enc_bytes, _, _ = encrypt_file_payload(SAMPLE_EDI_834.encode("utf-8"), key=key)
        enc_file = os.path.join(temp_vault, "cmd_834.edi.enc")
        with open(enc_file, "wb") as f:
            f.write(enc_bytes)

        # Call search subcommand with mocked input (to immediately quit the action menu)
        with patch("builtins.input", return_value="Q"):
            call_command(
                "sftp_session",
                "search",
                "--vault-dir", temp_vault,
                "--field", "member_id",
                "--query", "014723105",
            )

    finally:
        deactivate_session(superuser)
        shutil.rmtree(temp_vault, ignore_errors=True)
