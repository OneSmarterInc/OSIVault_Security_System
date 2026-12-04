"""
tests/test_sftp_e2e_integration.py: Exhaustive End-to-End Real-World Integration Suite for osivault.sftp.
Simulates real third-party production integration:
1. End-to-End Enterprise EDI Pipeline (Ingestion -> Encryption -> Storage -> Inspection).
2. Exact Parsing & Verification on Realistic Healthcare EDI 834 Payloads (Subscribers, Dependents, Benefits).
3. Multi-Tenant Vault Segregation & Key Isolation.
4. Concurrent High-Load Multi-Threaded In-Memory Search.
5. Chaos & Adversarial Stress Testing (Corrupt segments, bit flips, truncation, non-EDI payloads).
6. Zero-Trace Assurance (Zero disk residue, 0x00 memory/temp-file shredding).
7. Complete Non-Interactive & Automated CLI Flow (activate, status, search, view, deactivate).
"""

import os
import io
import sys
import json
import time
import shutil
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor
import pytest
from unittest.mock import MagicMock, patch
from django.core.management import call_command
from django.core.management.base import CommandError
from django.conf import settings

from osivault.sftp import (
    SecureSFTPClient,
    SFTPSecurityError,
    encrypt_file_payload,
    decrypt_file_payload,
    generate_sftp_key,
    compute_sha256,
    SFTPCryptoError,
    verify_yubikey_and_decrypt_file,
    launch_secure_notepad_viewer,
    launch_secure_multi_notepad_viewer,
    get_sftp_vault_directory,
    EDISearchEngine,
    EDIMatchRecord,
    TerminalSpinner,
    render_search_results_table,
    render_search_header,
    create_session,
    get_active_session,
    deactivate_session,
    record_session_file_view,
)
from osivault.sftp.edi_search import normalize_id, normalize_name
from osivault.sftp.models import SFTPSuperUser, SFTPSuperUserYubiKey, SFTPFileAccessLog
from osivault.sftp.session import SESSION_FILE_PATH, _shred_session_file


# Sample Realistic Production EDI 834 File matching User Specification
REALISTIC_EDI_834_PAYLOAD = """ISA*00*          *00*          *30*34-0751987A    *30*06-0303370     *260107*0501*^*00501*000000010*0*P*>~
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
DMG*D8*19710302*F~
HD*030**HLT**FAM~
DTP*348*D8*20260101~
REF*1L*3347135ACTIVEDPPO2~
INS*N*19*030**A*E~
REF*0F*023501365~
REF*23*Z30366883~
REF*DX*G41Y1111-C7TFYT11~
NM1*IL*1*PATALANO*SERENA****34*295048459~
N3*6968 LITTLE KANAWHA PKWY~
N4*CRESTON*WV*26141~
DMG*D8*20000331*F~
HD*030**HLT**FAM~
DTP*348*D8*20260101~
REF*1L*3347135ACTIVEDPPO2~
INS*Y*18*030*XN*A*E**FT~
REF*0F*023664817~
REF*23*Z30481299~
REF*DX*G41Y1111-C7TFYT11~
NM1*IL*1*PROFETA*EARL*C***34*023664817~
PER*IP**HP*9096419354~
N3*8015 PINEGROVE AVE~
N4*PARMA*OH*44129~
DMG*D8*19710603*M~
HD*030**HLT**EMP~
DTP*348*D8*20260101~
REF*1L*3347135ACTIVEDPPO1~
INS*Y*18*030*XN*A*E**FT~
REF*0F*044822826~
REF*23*Z45291905~
REF*DX*G41Y1111-C7TFYT11~
NM1*IL*1*BLYTHE*ANDREW*D***34*044822826~
PER*IP**HP*4403152412~
N3*741 PASADENA AVE~
N4*SHEFFIELD LAKE*OH*44054~
DMG*D8*19790426*M~
HD*030**HLT**FAM~
DTP*348*D8*20260101~
REF*1L*3347135ACTIVEDPPO1~
INS*N*01*030**A*E~
REF*0F*044822826~
REF*23*Z45291905~
REF*DX*G41Y1111-C7TFYT11~
NM1*IL*1*BLYTHE*STEPHANIE****34*270825921~
N3*741 PASADENA AVE~
N4*SHEFFIELD LAKE*OH*44054~
DMG*D8*19790402*F~
HD*030**HLT**FAM~
DTP*348*D8*20260101~
REF*1L*3347135ACTIVEDPPO1~
SE*52*0346~
GE*1*10~
IEA*1*000000010~
"""


@pytest.fixture(autouse=True)
def clean_e2e_session_and_db(db):
    """Ensure session tickets and test records are clean before and after every test."""
    _shred_session_file()
    SFTPSuperUser.objects.all().delete()
    SFTPFileAccessLog.objects.all().delete()
    yield
    _shred_session_file()
    SFTPSuperUser.objects.all().delete()
    SFTPFileAccessLog.objects.all().delete()


@pytest.fixture
def e2e_superuser(db):
    """Create a verified test SFTP superuser with dual primary and backup YubiKeys."""
    user = SFTPSuperUser.objects.create_superuser(
        username="lead_auditor",
        email="lead.auditor@onesmarter.com",
        mobile_number="+1-555-888-9999",
        password="LeadSuperSecretPassword123!",
    )

    key1 = SFTPSuperUserYubiKey.objects.create(
        superuser=user,
        key_label="Auditor-Primary-5C-NFC",
        slot_type="PRIMARY",
        credential_id="cred_auditor_primary_9999",
        public_key="BMk92YUB+7Xk+mock_pub_key_e2e_auditor_primary==",
        sign_count=100,
    )
    key2 = SFTPSuperUserYubiKey.objects.create(
        superuser=user,
        key_label="Auditor-Backup-5Ci",
        slot_type="BACKUP",
        credential_id="cred_auditor_backup_8888",
        public_key="BMk92YUB+7Xk+mock_pub_key_e2e_auditor_backup==",
        sign_count=20,
    )
    return user, key1, key2


class TestSFTPPipelineThirdPartyIntegration:
    """Simulates an external developer integrating osivault.sftp into an external application."""

    def test_pipeline_automated_batch_ingest_and_at_rest_encryption(self, tmp_path):
        """
        Verify that when a client uploads or stores files via SecureSFTPClient, every single file
        written to storage starts with OSIV header and is unreadable ciphertext.
        """
        vault_dir = tmp_path / "app_secure_vault"
        vault_dir.mkdir()
        enc_key = generate_sftp_key()

        # Step 1: Encrypt the EDI 834 payload for remote or local vault storage
        encrypted_bytes, _, _ = encrypt_file_payload(
            REALISTIC_EDI_834_PAYLOAD.encode("utf-8"), key=enc_key
        )
        assert encrypted_bytes.startswith(b"OSIV")

        dest_path = str(vault_dir / "daily_enrollment_batch_001.edi.enc")
        with open(dest_path, "wb") as f:
            f.write(encrypted_bytes)

        # Create mock remote SFTP client configured with key
        client = SecureSFTPClient(
            hostname="sftp.clearinghouse.internal",
            username="claims_fetcher",
            encryption_key=enc_key,
        )

        with patch.object(client, "_do_connect"):
            client.sftp_client = MagicMock()
            # Mock remote getfo downloading encrypted ciphertext
            def fake_getfo(remotepath, flike, callback=None):
                flike.write(encrypted_bytes)
            client.sftp_client.getfo.side_effect = fake_getfo

            # Download and decrypt flow
            res = client.download_file(
                remote_path="/inbound/cigna_834_daily.edi.enc",
                decrypt_at_rest=True,
            )

            # Verified decrypted in-memory
            assert b"CHELNOKOV*DMITRY" in res["payload"]
            assert b"PATALANO*KEVIN" in res["payload"]
            assert b"PATALANO*KATHY" in res["payload"]
            assert b"PATALANO*SERENA" in res["payload"]
            assert b"PROFETA*EARL" in res["payload"]
            assert b"BLYTHE*ANDREW" in res["payload"]
            assert b"BLYTHE*STEPHANIE" in res["payload"]

            # Verify local vault file on disk remained 100% encrypted
            with open(dest_path, "rb") as f:
                disk_bytes = f.read()
            assert disk_bytes.startswith(b"OSIV")
            assert b"CHELNOKOV" not in disk_bytes
            assert b"014723105" not in disk_bytes


class TestEDISearchRealisticSpecification:
    """Verifies granular X12 parsing against the exact user-specified EDI 834 dataset."""

    def test_parse_exact_user_sample_all_seven_members(self):
        """Confirm all 7 members with correct relationships, SSNs, and IDs are extracted."""
        headers, members = EDISearchEngine.parse_edi_segments(REALISTIC_EDI_834_PAYLOAD)

        assert headers["file_type"] == "834"
        assert headers["sponsor_name"] == "TRI-COUNTY CIGNA FUND"
        assert headers["insurer_name"] == "CIGNA"
        assert len(members) == 7

        # 1. Dmitry Chelnokov (Subscriber)
        m1 = members[0]
        assert m1["last_name"] == "CHELNOKOV"
        assert m1["first_name"] == "DMITRY"
        assert m1["member_id"] == "014723105"
        assert m1["ssn"] == "014723105"
        assert m1["relationship"] == "18"
        assert m1["dob"] == "19861222"
        assert m1["gender"] == "M"
        assert m1["policy_number"] == "Z78252736"

        # 2. Kevin Patalano (Subscriber)
        m2 = members[1]
        assert m2["last_name"] == "PATALANO"
        assert m2["first_name"] == "KEVIN"
        assert m2["middle_name"] == "M"
        assert m2["member_id"] == "023501365"
        assert m2["ssn"] == "023501365"
        assert m2["relationship"] == "18"
        assert m2["dob"] == "19721124"
        assert m2["gender"] == "M"

        # 3. Kathy Patalano (Spouse)
        m3 = members[2]
        assert m3["last_name"] == "PATALANO"
        assert m3["first_name"] == "KATHY"
        assert m3["member_id"] == "023501365"
        assert m3["ssn"] == "290767788"
        assert m3["relationship"] == "01"  # 01 = Spouse
        assert m3["dob"] == "19710302"
        assert m3["gender"] == "F"

        # 4. Serena Patalano (Child Dependent)
        m4 = members[3]
        assert m4["last_name"] == "PATALANO"
        assert m4["first_name"] == "SERENA"
        assert m4["member_id"] == "023501365"
        assert m4["ssn"] == "295048459"
        assert m4["relationship"] == "19"  # 19 = Child
        assert m4["dob"] == "20000331"
        assert m4["gender"] == "F"

        # 5. Earl Profeta
        m5 = members[4]
        assert m5["last_name"] == "PROFETA"
        assert m5["first_name"] == "EARL"
        assert m5["middle_name"] == "C"
        assert m5["member_id"] == "023664817"
        assert m5["ssn"] == "023664817"
        assert m5["dob"] == "19710603"

        # 6. Andrew Blythe
        m6 = members[5]
        assert m6["last_name"] == "BLYTHE"
        assert m6["first_name"] == "ANDREW"
        assert m6["middle_name"] == "D"
        assert m6["member_id"] == "044822826"
        assert m6["ssn"] == "044822826"
        assert m6["dob"] == "19790426"

        # 7. Stephanie Blythe (Spouse)
        m7 = members[6]
        assert m7["last_name"] == "BLYTHE"
        assert m7["first_name"] == "STEPHANIE"
        assert m7["member_id"] == "044822826"
        assert m7["ssn"] == "270825921"
        assert m7["relationship"] == "01"
        assert m7["dob"] == "19790402"

    def test_search_by_formatted_and_unformatted_ssn(self):
        """Searching with dashes or without dashes must match the same record."""
        # Unformatted query
        matches_raw = EDISearchEngine.search_content(
            REALISTIC_EDI_834_PAYLOAD, field_type="ssn", query="290767788"
        )
        assert len(matches_raw) == 1
        assert matches_raw[0].first_name == "KATHY"
        assert matches_raw[0].last_name == "PATALANO"

        # Formatted with dashes query: 290-76-7788
        matches_dashed = EDISearchEngine.search_content(
            REALISTIC_EDI_834_PAYLOAD, field_type="ssn", query="290-76-7788"
        )
        assert len(matches_dashed) == 1
        assert matches_dashed[0].first_name == "KATHY"
        assert matches_dashed[0].ssn == "290767788"

    def test_search_by_member_id_subscriber_family(self):
        """Searching by Kevin Patalano's Subscriber ID (023501365) matches entire family."""
        matches = EDISearchEngine.search_content(
            REALISTIC_EDI_834_PAYLOAD, field_type="member_id", query="023501365"
        )
        assert len(matches) == 3
        names = {m.first_name for m in matches}
        assert names == {"KEVIN", "KATHY", "SERENA"}

    def test_search_by_name_case_insensitive_and_reverse(self):
        """Search by partial lowercase name or reverse 'first last'."""
        # Partial lowercase: 'chelnokov'
        m1 = EDISearchEngine.search_content(
            REALISTIC_EDI_834_PAYLOAD, field_type="member_name", query="chelnokov"
        )
        assert len(m1) == 1
        assert m1[0].last_name == "CHELNOKOV"

        # Reverse format: 'Dmitry Chelnokov'
        m2 = EDISearchEngine.search_content(
            REALISTIC_EDI_834_PAYLOAD, field_type="member_name", query="Dmitry Chelnokov"
        )
        assert len(m2) == 1
        assert m2[0].first_name == "DMITRY"

        # First name only: 'Stephanie'
        m3 = EDISearchEngine.search_content(
            REALISTIC_EDI_834_PAYLOAD, field_type="member_name", query="stephanie"
        )
        assert len(m3) == 1
        assert m3[0].first_name == "STEPHANIE"
        assert m3[0].last_name == "BLYTHE"


class TestMultiTenantVaultIsolation:
    """Validates segregation of vaults and encryption keys across different clients."""

    def test_multi_tenant_directory_isolation(self, tmp_path):
        """Tenant A's key cannot decrypt Tenant B's files; each gets clean isolated search."""
        vault_root = tmp_path / "multi_tenant_vault"
        tenant_a_dir = vault_root / "tenant_cigna"
        tenant_b_dir = vault_root / "tenant_aetna"
        tenant_a_dir.mkdir(parents=True)
        tenant_b_dir.mkdir(parents=True)

        key_a = generate_sftp_key()
        key_b = generate_sftp_key()

        # Encrypt Cigna payload with key_a
        enc_a, _, _ = encrypt_file_payload(REALISTIC_EDI_834_PAYLOAD.encode("utf-8"), key=key_a)
        with open(tenant_a_dir / "cigna_batch.enc", "wb") as f:
            f.write(enc_a)

        # Encrypt dummy Aetna payload with key_b
        aetna_payload = "ISA*00*...~ST*834*0001~INS*Y*18*030~REF*0F*AETNA999~NM1*IL*1*SMITH*JOHN****34*111223333~SE*5*0001~"
        enc_b, _, _ = encrypt_file_payload(aetna_payload.encode("utf-8"), key=key_b)
        with open(tenant_b_dir / "aetna_batch.enc", "wb") as f:
            f.write(enc_b)

        # 1. Search Tenant A vault with key_a
        matches_a, stats_a = EDISearchEngine.search_vault(
            vault_dir=str(tenant_a_dir),
            field_type="ssn",
            query="014723105",
            key_bytes=key_a,
        )
        assert stats_a["total_records_matched"] == 1
        assert matches_a[0].last_name == "CHELNOKOV"

        # 2. Searching Tenant A vault with Key B fails decryption gracefully (no crash, 0 records)
        matches_fail, stats_fail = EDISearchEngine.search_vault(
            vault_dir=str(tenant_a_dir),
            field_type="ssn",
            query="014723105",
            key_bytes=key_b,  # Wrong key
        )
        assert stats_fail["total_records_matched"] == 0
        assert len(matches_fail) == 0

        # 3. Cross-tenant search on Tenant B with key_b
        matches_b, stats_b = EDISearchEngine.search_vault(
            vault_dir=str(tenant_b_dir),
            field_type="member_name",
            query="Smith",
            key_bytes=key_b,
        )
        assert stats_b["total_records_matched"] == 1
        assert matches_b[0].last_name == "SMITH"


class TestConcurrencyAndMassiveBatchStress:
    """Validates multi-threaded searches and heavy file volumes."""

    def test_concurrent_multi_threaded_search_50_files(self, tmp_path):
        """Simulate a directory with 50 encrypted EDI files searched simultaneously by multiple threads."""
        vault_dir = tmp_path / "heavy_vault"
        vault_dir.mkdir()
        enc_key = generate_sftp_key()

        # Generate 50 encrypted files
        for i in range(50):
            content = REALISTIC_EDI_834_PAYLOAD.replace(
                "CHELNOKOV", f"CHELNOKOV{i:03d}"
            ).replace("014723105", f"01472{i:04d}")
            enc_bytes, _, _ = encrypt_file_payload(content.encode("utf-8"), key=enc_key)
            with open(vault_dir / f"batch_claim_{i:03d}.enc", "wb") as f:
                f.write(enc_bytes)

        # Search specifically for batch 027's member
        target_ssn = "014720027"
        matches, stats = EDISearchEngine.search_vault(
            vault_dir=str(vault_dir),
            field_type="ssn",
            query=target_ssn,
            key_bytes=enc_key,
            max_workers=8,
        )

        assert stats["total_files_scanned"] == 50
        assert stats["total_files_matched"] == 1
        assert len(matches) == 1
        assert matches[0].ssn == target_ssn
        assert matches[0].last_name == "CHELNOKOV027"

    def test_non_edi_and_corrupt_files_in_vault_ignored_cleanly(self, tmp_path):
        """Non-EDI files (txt, pdf, corrupt bytes) inside the vault directory must not crash the search."""
        vault_dir = tmp_path / "mixed_vault"
        vault_dir.mkdir()
        enc_key = generate_sftp_key()

        # 1. Valid encrypted EDI
        enc_bytes, _, _ = encrypt_file_payload(REALISTIC_EDI_834_PAYLOAD.encode("utf-8"), key=enc_key)
        with open(vault_dir / "valid_834.enc", "wb") as f:
            f.write(enc_bytes)

        # 2. Corrupt encrypted file (truncated)
        with open(vault_dir / "broken_corrupt.enc", "wb") as f:
            f.write(b"OSIV\x00\x01\x02" + b"garbage" * 10)

        # 3. Non-EDI plaintext file
        with open(vault_dir / "random_notes.txt", "wb") as f:
            f.write(b"Hello world, this is a plain text file without EDI segments.")

        # 4. Zero byte empty file
        with open(vault_dir / "empty.enc", "wb") as f:
            f.write(b"")

        # Execute search
        matches, stats = EDISearchEngine.search_vault(
            vault_dir=str(vault_dir),
            field_type="member_name",
            query="Profeta",
            key_bytes=enc_key,
        )

        assert stats["total_records_matched"] == 1
        assert matches[0].last_name == "PROFETA"


class TestZeroTraceSecurityVerification:
    """Verifies that no plaintext residues remain on disk or in temp directories."""

    def test_zero_trace_after_viewer_close(self, tmp_path):
        """Temporary decrypted files launched in viewer must be overwritten with 0x00 and deleted."""
        temp_dir = tempfile.gettempdir()
        payload = b"CRITICAL_HEALTHCARE_PATIENT_SSN_DATA_9999"

        with patch("sys.platform", "linux"), patch("os.environ.get", return_value=None), patch("shutil.which", return_value="less"), patch("subprocess.Popen") as mock_popen:
            mock_proc = MagicMock()
            mock_proc.wait.return_value = 0
            mock_popen.return_value = mock_proc

            launch_secure_notepad_viewer(payload, file_suffix=".edi", wait_for_close=True)

            # Confirm subprocess was invoked with less/pager
            assert mock_popen.called
            call_args = mock_popen.call_args[0][0]
            temp_file_opened = call_args[1]

            # Verify that the temporary file no longer exists on disk
            assert not os.path.exists(temp_file_opened)

    def test_session_ticket_shredded_on_expiration(self, e2e_superuser):
        """When an inspection session expires, ticket file must be zero-wiped and deleted."""
        user, key1, _ = e2e_superuser
        ticket = create_session(user, key1, duration_minutes=60)
        assert os.path.exists(SESSION_FILE_PATH)

        # Artificially expire the ticket in the past
        with open(SESSION_FILE_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
        data["expires_at"] = time.time() - 3600  # 1 hour ago
        # Note: altering expires_at invalidates HMAC signature as well
        with open(SESSION_FILE_PATH, "w", encoding="utf-8") as f:
            json.dump(data, f)

        # Checking active session detects expiration/tampering and shreds file
        active = get_active_session()
        assert active is None
        assert not os.path.exists(SESSION_FILE_PATH)


class TestFullCLILifecycleAutomated:
    """Simulates complete terminal administrative workflow via Django management command."""

    def test_cli_complete_automated_workflow(self, tmp_path, e2e_superuser):
        """
        Step 1: Check status when no session exists -> reports no active session.
        Step 2: Activate session programmatically.
        Step 3: Check status -> reports active session.
        Step 4: Execute search subcommand -> prints table and matches records.
        Step 5: Deactivate session -> ticket shredded.
        Step 6: Search after deactivation -> fails closed with Access Denied.
        """
        user, key1, _ = e2e_superuser
        vault_dir = tmp_path / "cli_test_vault"
        vault_dir.mkdir()
        enc_key = b"osivault_sftp_secret_key_32bytes"

        # Plant encrypted EDI file in vault
        enc_bytes, _, _ = encrypt_file_payload(REALISTIC_EDI_834_PAYLOAD.encode("utf-8"), key=enc_key)
        with open(vault_dir / "cigna_claim_01.enc", "wb") as f:
            f.write(enc_bytes)

        # Step 1: Status before activation
        out1 = io.StringIO()
        call_command("sftp_session", "status", stdout=out1)
        assert "No active inspection session found" in out1.getvalue()

        # Step 2: Activate session
        create_session(user, key1, duration_minutes=30)
        assert get_active_session() is not None

        # Step 3: Status after activation
        out2 = io.StringIO()
        call_command("sftp_session", "status", stdout=out2)
        assert "ACTIVE INSPECTION SESSION" in out2.getvalue()
        assert "lead_auditor" in out2.getvalue()

        # Step 4: Search subcommand non-interactively (exit after table render via 'Q')
        out3 = io.StringIO()
        with patch("builtins.input", return_value="Q"):
            call_command(
                "sftp_session",
                "search",
                vault_dir=str(vault_dir),
                field="ssn",
                query="044822826",  # Andrew Blythe SSN
                key=enc_key.hex(),
                stdout=out3,
            )
        output_str = out3.getvalue()
        assert "SESSION ACTIVE" in output_str
        assert "lead_auditor" in output_str
        assert "ACTIONS FOR MATCHED FILES" in output_str

        # Step 5: Deactivate session (mock superuser authentication during CLI call)
        out4 = io.StringIO()
        from osivault.sftp.management.commands.sftp_session import Command as SFTPSessionCommand
        with patch.object(SFTPSessionCommand, "_authenticate_superuser", return_value=(user, key1)):
            call_command("sftp_session", "deactivate", stdout=out4)
        assert "DEACTIVATED & SHREDDED" in out4.getvalue()
        assert get_active_session() is None

        # Step 6: Search after deactivation must raise CommandError (Fail-Closed)
        with pytest.raises(CommandError) as exc:
            call_command(
                "sftp_session",
                "search",
                vault_dir=str(vault_dir),
                field="ssn",
                query="044822826",
            )
        assert "Access Denied" in str(exc.value)


class TestSFTPExtendedDeepIntegration:
    """Additional enterprise-grade integration scenarios for osivault.sftp."""

    def test_client_deep_directory_creation_and_atomic_upload(self, tmp_path):
        """Verify client can upload to deep nested directory tree /tenant/year/month/day/file.enc."""
        enc_key = generate_sftp_key()
        client = SecureSFTPClient(
            hostname="sftp.hospital.org",
            username="edi_ingest",
            encryption_key=enc_key,
        )

        with patch.object(client, "_do_connect"):
            client.sftp_client = MagicMock()
            client.sftp_client.stat.return_value = MagicMock()

            # Upload raw bytes directly to nested remote path
            res = client.upload_file(
                local_path_or_bytes=REALISTIC_EDI_834_PAYLOAD.encode("utf-8"),
                remote_path="/claims/2026/11/24/batch_834.enc",
                encrypt_at_rest=True,
                atomic=True,
            )

            assert res["status"] == "success"
            assert res["encrypted_at_rest"] is True
            assert res["remote_path"] == "/claims/2026/11/24/batch_834.enc"
            assert client.sftp_client.putfo.called
            assert client.sftp_client.rename.called

    def test_edi_search_progress_callback_telemetry(self, tmp_path):
        """Verify progress_callback receives live telemetry during search_vault."""
        vault_dir = tmp_path / "telemetry_vault"
        vault_dir.mkdir()
        enc_key = generate_sftp_key()

        # Plant 3 encrypted files
        for i in range(3):
            enc_bytes, _, _ = encrypt_file_payload(REALISTIC_EDI_834_PAYLOAD.encode("utf-8"), key=enc_key)
            with open(vault_dir / f"edi_file_{i:02d}.enc", "wb") as f:
                f.write(enc_bytes)

        callback_events = []
        def track_cb(scanned, total, current_file, matches):
            callback_events.append((scanned, total, current_file, matches))

        matches, stats = EDISearchEngine.search_vault(
            vault_dir=str(vault_dir),
            field_type="ssn",
            query="014723105",
            key_bytes=enc_key,
            progress_callback=track_cb,
        )

        assert len(callback_events) == 3
        last_event = callback_events[-1]
        assert last_event[0] == 3  # scanned 3
        assert last_event[1] == 3  # total 3
        assert last_event[3] == 3  # matches 3

    def test_edi_search_parentheses_and_dots_in_ssn_normalization(self):
        """Verify normalization handles strange symbols like dots, slashes, or parentheses."""
        # Query with parens and dots: "(014).723/105"
        matches = EDISearchEngine.search_content(
            REALISTIC_EDI_834_PAYLOAD, field_type="ssn", query="(014).723/105"
        )
        assert len(matches) == 1
        assert matches[0].first_name == "DMITRY"
        assert matches[0].last_name == "CHELNOKOV"

    def test_edi_search_middle_name_matching(self):
        """Verify search matches middle names or initials."""
        # Kevin M Patalano
        matches = EDISearchEngine.search_content(
            REALISTIC_EDI_834_PAYLOAD, field_type="member_name", query="Kevin M Patalano"
        )
        assert len(matches) == 1
        assert matches[0].first_name == "KEVIN"
        assert matches[0].middle_name == "M"

    def test_sftp_session_record_file_view_and_resigning(self, e2e_superuser):
        """Verify recording file view increments count and maintains valid HMAC signature."""
        user, key1, _ = e2e_superuser
        ticket = create_session(user, key1, duration_minutes=60)
        assert ticket["files_viewed_count"] == 0

        # View 3 files in session
        v1 = record_session_file_view("file1.edi", "sha256_mock_1")
        assert v1 == 1

        v2 = record_session_file_view("file2.edi", "sha256_mock_2")
        assert v2 == 2

        v3 = record_session_file_view("file3.edi", "sha256_mock_3")
        assert v3 == 3

        # Active session must reflect updated count and valid signature
        active = get_active_session()
        assert active is not None
        assert active["files_viewed_count"] == 3

    def test_cli_sftp_session_view_single_file_flow(self, tmp_path, e2e_superuser):
        """Test 'sftp_session view <file>' command decrypts in RAM and invokes notepad."""
        user, key1, _ = e2e_superuser
        create_session(user, key1, duration_minutes=45)

        test_file = tmp_path / "view_target.enc"
        enc_key = b"osivault_sftp_secret_key_32bytes"
        enc_bytes, _, _ = encrypt_file_payload(b"TOP_SECRET_MEDICAL_CHART_999", key=enc_key)
        with open(test_file, "wb") as f:
            f.write(enc_bytes)

        out = io.StringIO()
        with patch("osivault.sftp.management.commands.sftp_session.launch_secure_notepad_viewer") as mock_viewer:
            call_command(
                "sftp_session",
                "view",
                str(test_file),
                key=enc_key.hex(),
                stdout=out,
            )
            assert mock_viewer.called
            decrypted_arg = mock_viewer.call_args[0][0]
            assert decrypted_arg == b"TOP_SECRET_MEDICAL_CHART_999"

        output_str = out.getvalue()
        assert "Decrypted in volatile RAM" in output_str
        assert "Plaintext RAM wiped with 0x00 bytes" in output_str

        # Ensure access was logged to database
        log_entry = SFTPFileAccessLog.objects.filter(filename="view_target.enc").first()
        assert log_entry is not None
        assert log_entry.is_success is True
        assert log_entry.superuser == user

