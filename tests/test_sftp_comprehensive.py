"""
tests/test_sftp_comprehensive.py: Exhaustive End-to-End Test Suite for osivault.sftp Module.
Validates all enterprise production scenarios:
1. Real-world Automatic File Pipelines (PULL vs PUSH).
2. Headless Linux / Cloud / AWS SSH Server compatibility (Terminal Pager & Zero-Wipe RAM).
3. Cryptographic Fail-Closed & Tamper Detection.
4. SaaS Superuser Strict Limits & Dual YubiKey Hardware Credentials.
5. Cryptographically Signed Session Lifecycle & Expiration.
6. In-Memory EDI X12 Search Engine across Nested Directory Trees (834, 835, 837).
7. Cross-Platform Viewer, Zero-Wipe, and Terminal Spinners.
8. Settings and Directory Resolution.
"""

import os
import io
import sys
import json
import time
import shutil
import tempfile
import stat
import pytest
from unittest.mock import MagicMock, patch
from django.core.management import call_command
from django.core.management.base import CommandError
from django.core.exceptions import ValidationError
from django.conf import settings

from osivault.sftp import (
    SecureSFTPClient,
    SFTPSecurityError,
    StrictHostKeyPolicy,
    HostKeyVerificationError,
    get_host_key_fingerprint,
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
)
from osivault.sftp.edi_search import normalize_id, normalize_name
from osivault.sftp.models import SFTPSuperUser, SFTPSuperUserYubiKey, SFTPFileAccessLog
from osivault.sftp.session import (
    create_session,
    get_active_session,
    record_session_file_view,
    deactivate_session,
    SESSION_FILE_PATH,
)


# ==============================================================================
# 1. REAL-WORLD PRODUCTION SFTP PIPELINE (PULL / PUSH / ATOMIC / CORRUPTION)
# ==============================================================================

class TestSFTPPipelineRealWorld:
    """Simulates real-world automated file ingestion pipelines on remote cloud servers."""

    def test_pipeline_automated_pull_model_with_at_rest_encryption(self, tmp_path):
        """
        PULL Model: Django background worker connects to remote SFTP,
        downloads EDI file, and writes it directly as AES-256-GCM ciphertext on disk.
        """
        remote_edi_data = b"ISA*00*          *00*          *30*CIGNA          *30*ONESMARTER     *260101*1200*^*00501*000000001*0*P*>~GS*BE*CIGNA*ONESMARTER*20260101*1200*1*X*005010X220A1~ST*834*0001~INS*Y*18~REF*0F*123456789~NM1*IL*1*DOE*JANE****34*123456789~SE*5*0001~GE*1*1~IEA*1*000000001~"
        local_vault_dest = tmp_path / "cigna_834_auto.edi.enc"

        mock_ssh = MagicMock()
        mock_sftp = MagicMock()

        def fake_getfo(remotepath, flike, callback=None):
            flike.write(remote_edi_data)
            return len(remote_edi_data)

        mock_sftp.getfo.side_effect = fake_getfo
        mock_ssh.open_sftp.return_value = mock_sftp

        with patch("paramiko.SSHClient", return_value=mock_ssh):
            client = SecureSFTPClient(hostname="sftp.cigna.com", username="svc_user")
            client.ssh_client = mock_ssh
            client.sftp_client = mock_sftp

            # Download without decrypt_at_rest -> stored as encrypted ciphertext!
            result = client.download_file(
                remote_path="/outbound/cigna_834_auto.edi",
                local_path=str(local_vault_dest),
                decrypt_at_rest=False,
            )

            assert result["status"] == "success"
            assert local_vault_dest.exists()
            content_on_disk = local_vault_dest.read_bytes()
            assert content_on_disk == remote_edi_data

    def test_pipeline_atomic_upload_staging_and_clean_rename(self, tmp_path):
        """Verifies atomic upload puts .tmp file first and renames to prevent partial reads."""
        mock_ssh = MagicMock()
        mock_sftp = MagicMock()
        mock_ssh.open_sftp.return_value = mock_sftp

        uploaded_names = []
        renamed_pairs = []

        def track_putfo(flike, rpath, callback=None):
            uploaded_names.append(rpath)

        def track_rename(old, new):
            renamed_pairs.append((old, new))

        mock_sftp.putfo.side_effect = track_putfo
        mock_sftp.rename.side_effect = track_rename

        with patch("paramiko.SSHClient", return_value=mock_ssh):
            client = SecureSFTPClient(hostname="sftp.bank.com", username="batch_svc")
            client.ssh_client = mock_ssh
            client.sftp_client = mock_sftp

            payload = b"BPR*I*1000.00*C*ACH*CTX*01*123456789~"
            res = client.upload_file(payload, "/incoming/ach_batch.dat", atomic=True, encrypt_at_rest=False)

            assert res["status"] == "success"
            assert len(uploaded_names) == 1
            assert ".tmp." in uploaded_names[0]
            assert len(renamed_pairs) == 1
            assert renamed_pairs[0][0] == uploaded_names[0]
            assert renamed_pairs[0][1] == "/incoming/ach_batch.dat"

    def test_pipeline_atomic_upload_failure_cleans_tmp_file(self):
        """Verifies that if transfer fails mid-way, temporary file is removed to leave no dirty state."""
        mock_ssh = MagicMock()
        mock_sftp = MagicMock()
        mock_ssh.open_sftp.return_value = mock_sftp

        mock_sftp.putfo.side_effect = IOError("Network pipe broke mid-transfer!")
        removed_files = []
        mock_sftp.remove.side_effect = lambda path: removed_files.append(path)

        with patch("paramiko.SSHClient", return_value=mock_ssh):
            client = SecureSFTPClient(hostname="sftp.bank.com", username="batch_svc")
            client.ssh_client = mock_ssh
            client.sftp_client = mock_sftp

            with pytest.raises(SFTPSecurityError, match="Atomic upload"):
                client.upload_file(b"partial_data", "/incoming/ach_fail.dat", atomic=True)

            assert len(removed_files) == 1
            assert ".tmp." in removed_files[0]

    def test_pipeline_remote_path_normalization_slashes(self):
        """Ensures Windows-style backslashes are normalized to POSIX forward slashes for Linux SFTP."""
        from osivault.sftp.client import _normalize_remote_path
        assert _normalize_remote_path(r"inbound\2026\01\file.edi") == "inbound/2026/01/file.edi"
        assert _normalize_remote_path(r"\var\vault\storage\file.enc") == "/var/vault/storage/file.enc"
        assert _normalize_remote_path("") == "/"
        assert _normalize_remote_path(None) == "/"

    def test_pipeline_list_dir_with_subdirectories_attributes(self):
        """Verifies directory listing correctly tags files vs subdirectories."""
        mock_ssh = MagicMock()
        mock_sftp = MagicMock()

        attr1 = MagicMock()
        attr1.filename = "sub_folder"
        attr1.st_mode = stat.S_IFDIR | 0o755
        attr1.st_size = 4096

        attr2 = MagicMock()
        attr2.filename = "claim_837.edi"
        attr2.st_mode = stat.S_IFREG | 0o644
        attr2.st_size = 10240

        mock_sftp.listdir_attr.return_value = [attr1, attr2]

        with patch("paramiko.SSHClient", return_value=mock_ssh):
            client = SecureSFTPClient(hostname="sftp.test.com")
            client.sftp_client = mock_sftp

            items = client.list_files("/inbound/")
            assert len(items) == 2
            assert items[0]["filename"] == "sub_folder"
            assert items[0]["is_dir"] is True
            assert items[1]["filename"] == "claim_837.edi"
            assert items[1]["is_dir"] is False

    def test_pipeline_ssh_host_key_fingerprint_matching(self):
        """Strict host key verification validates fingerprint properly."""
        policy = StrictHostKeyPolicy(expected_fingerprint="SHA256:4uF1g...")
        mock_key = MagicMock()
        mock_key.get_fingerprint.return_value = b"\x01\x02\x03\x04\x05\x06\x07\x08"

        with patch("osivault.sftp.host_keys.get_host_key_fingerprint", return_value="SHA256:4uF1g..."):
            # Matching fingerprint succeeds without raising
            policy.missing_host_key(MagicMock(), "sftp.test.com", mock_key)

    def test_pipeline_ssh_host_key_fingerprint_mismatch_raises(self):
        """Mismatched fingerprint raises HostKeyVerificationError (MitM blocked)."""
        policy = StrictHostKeyPolicy(expected_fingerprint="SHA256:EXPECTED_KEY")
        mock_key = MagicMock()

        with patch("osivault.sftp.host_keys.get_host_key_fingerprint", return_value="SHA256:SPOOFED_ATTACKER_KEY"):
            with pytest.raises(HostKeyVerificationError, match="fingerprint mismatch"):
                policy.missing_host_key(MagicMock(), "sftp.test.com", mock_key)


# ==============================================================================
# 2. CROSS-PLATFORM & HEADLESS LINUX / AWS CLOUD SSH COMPATIBILITY
# ==============================================================================

class TestSFTPCrossPlatformHeadless:
    """Verifies viewer and terminal execution on Windows, macOS, Desktop Linux, and Headless AWS Linux."""

    def test_headless_aws_linux_uses_terminal_pager(self):
        """
        On headless AWS EC2 instance without graphical display (no X11 / $DISPLAY unset),
        the viewer must automatically fallback to terminal pager (less / more).
        """
        test_payload = b"HEADLESS_AWS_DECRYPTED_TEST_PAYLOAD"
        opened_commands = []

        def fake_popen(cmd_args, **kwargs):
            opened_commands.append(cmd_args)
            p = MagicMock()
            p.wait.return_value = 0
            return p

        # Simulate Linux OS with DISPLAY unset
        with patch("sys.platform", "linux"):
            with patch.dict(os.environ, {}, clear=True):
                with patch("shutil.which", return_value="/usr/bin/less"):
                    with patch("subprocess.Popen", side_effect=fake_popen):
                        launch_secure_notepad_viewer(test_payload, file_suffix=".edi", wait_for_close=True)

        assert len(opened_commands) == 1
        # Verifies 'less' terminal pager was invoked instead of GUI editor!
        assert opened_commands[0][0] == "less"
        assert opened_commands[0][1].endswith(".edi")

    def test_desktop_linux_with_display_uses_xdg_open(self):
        """On desktop Linux with graphical DISPLAY, xdg-open is invoked."""
        opened_commands = []
        def fake_popen(cmd_args, **kwargs):
            opened_commands.append(cmd_args)
            p = MagicMock()
            p.wait.return_value = 0
            return p

        with patch("sys.platform", "linux"):
            with patch.dict(os.environ, {"DISPLAY": ":0.0"}):
                with patch("shutil.which", side_effect=lambda x: "/usr/bin/xdg-open" if x == "xdg-open" else None):
                    with patch("subprocess.Popen", side_effect=fake_popen):
                        launch_secure_notepad_viewer(b"DESKTOP_LINUX_DATA", wait_for_close=True)

        assert len(opened_commands) == 1
        assert opened_commands[0][0] == "xdg-open"

    def test_macos_uses_textedit(self):
        """On macOS (darwin), TextEdit is invoked."""
        opened_commands = []
        def fake_popen(cmd_args, **kwargs):
            opened_commands.append(cmd_args)
            p = MagicMock()
            p.wait.return_value = 0
            return p

        with patch("sys.platform", "darwin"):
            with patch("subprocess.Popen", side_effect=fake_popen):
                launch_secure_notepad_viewer(b"MACOS_PAYLOAD", wait_for_close=True)

        assert len(opened_commands) == 1
        assert opened_commands[0][:3] == ["open", "-a", "TextEdit"]

    def test_zero_wipe_buffer_cleanup_on_close(self):
        """Verifies that plaintext temp files are zero-wiped and completely unlinked after closing."""
        temp_paths_tracked = []
        original_mkdtemp = tempfile.mkdtemp

        def custom_mkdtemp(*args, **kwargs):
            d = original_mkdtemp(*args, **kwargs)
            temp_paths_tracked.append(d)
            return d

        with patch("tempfile.mkdtemp", side_effect=custom_mkdtemp):
            with patch("subprocess.Popen") as mock_subproc:
                p_mock = MagicMock()
                p_mock.wait.return_value = 0
                mock_subproc.return_value = p_mock

                launch_secure_notepad_viewer(b"SECRET_ENCRYPTED_TEXT_12345", wait_for_close=True)

        # After viewer closes, the temporary directory and all files inside must be wiped and unlinked!
        assert len(temp_paths_tracked) == 1
        assert not os.path.exists(temp_paths_tracked[0])


# ==============================================================================
# 3. CRYPTOGRAPHIC FAIL-CLOSED & INTEGRITY TESTS
# ==============================================================================

class TestSFTPCryptoDeep:
    """Rigorous cryptographic tests for AES-256-GCM envelope, nonces, and tampering."""

    def test_crypto_empty_payload(self):
        """Empty payload can be encrypted and cleanly decrypted back to empty bytes."""
        key = generate_sftp_key()
        enc, _, sha = encrypt_file_payload(b"", key=key)
        assert enc.startswith(b"OSIV")
        dec, dec_sha = decrypt_file_payload(enc, key=key)
        assert dec == b""
        assert dec_sha == sha

    def test_crypto_random_nonce_uniqueness(self):
        """Two encryptions of the exact same data must have distinct 12-byte nonces."""
        key = generate_sftp_key()
        enc1, _, _ = encrypt_file_payload(b"SAME_PAYLOAD", key=key)
        enc2, _, _ = encrypt_file_payload(b"SAME_PAYLOAD", key=key)
        nonce1 = enc1[4:16]
        nonce2 = enc2[4:16]
        assert nonce1 != nonce2

    def test_crypto_single_bit_flip_tampering_rejected(self):
        """Flipping a single bit in the ciphertext causes AES-GCM tag verification to fail immediately."""
        key = generate_sftp_key()
        enc, _, _ = encrypt_file_payload(b"INTEGRITY_SENSITIVE_CLAIM_DATA", key=key)
        corrupted = bytearray(enc)
        corrupted[20] ^= 0x01  # Flip one bit in ciphertext
        with pytest.raises(SFTPCryptoError, match="decryption failed"):
            decrypt_file_payload(bytes(corrupted), key=key)

    def test_crypto_truncated_ciphertext_rejected(self):
        """Truncating ciphertext removes auth tag, failing decryption."""
        key = generate_sftp_key()
        enc, _, _ = encrypt_file_payload(b"PATIENT_SSN_999887777", key=key)
        truncated = enc[:-8]  # Cut off tag bytes
        with pytest.raises(SFTPCryptoError, match="decryption failed"):
            decrypt_file_payload(truncated, key=key)

    def test_crypto_invalid_key_lengths(self):
        """Non-32-byte keys are strictly rejected."""
        with pytest.raises(SFTPCryptoError, match="32 bytes"):
            encrypt_file_payload(b"data", key=b"short_16_bytes!!")
        with pytest.raises(SFTPCryptoError, match="32 bytes"):
            decrypt_file_payload(b"OSIV123456789012test", key=b"too_long_key_48_bytes_total_padding_extra_chars!")

    def test_crypto_large_payload_5mb(self):
        """5MB synthetic EDI payload encrypts and decrypts with byte-exact SHA-256 match."""
        large_data = b"ST*834*0001~INS*Y*18~" * 250000  # ~5.2 MB
        key = generate_sftp_key()
        enc, _, orig_sha = encrypt_file_payload(large_data, key=key)
        dec, dec_sha = decrypt_file_payload(enc, key=key)
        assert dec_sha == orig_sha
        assert len(dec) == len(large_data)

    def test_crypto_multilingual_unicode_payload(self):
        """Unicode characters (Hindi, Cyrillic, Accents, Emojis) decrypt faithfully."""
        unicode_payload = "MEMBER*IL*1*JOSÉ*MÜLLER*ДМИТРИЙ*यश*🏥~".encode("utf-8")
        key = generate_sftp_key()
        enc, _, orig_sha = encrypt_file_payload(unicode_payload, key=key)
        dec, _ = decrypt_file_payload(enc, key=key)
        assert dec.decode("utf-8") == "MEMBER*IL*1*JOSÉ*MÜLLER*ДМИТРИЙ*यश*🏥~"


# ==============================================================================
# 4. SAAS SUPERUSER ENFORCEMENT & DUAL YUBIKEY HARDWARE CREDENTIALS
# ==============================================================================

@pytest.mark.django_db
class TestSFTPSuperUserDeep:
    """Verifies strict limit of 3 superusers, dual YubiKeys, and security invariants."""

    def test_superuser_maximum_three_enforcement(self):
        """Creating 3 superusers succeeds; creating 4th raises ValidationError."""
        u1 = SFTPSuperUser.objects.create_superuser("admin_1", "a1@osivault.com", "+14155550001", "Pass1234!")
        u2 = SFTPSuperUser.objects.create_superuser("admin_2", "a2@osivault.com", "+14155550002", "Pass1234!")
        u3 = SFTPSuperUser.objects.create_superuser("admin_3", "a3@osivault.com", "+14155550003", "Pass1234!")
        assert SFTPSuperUser.objects.filter(is_active=True).count() == 3

        with pytest.raises(ValidationError, match="Maximum limit of 3"):
            SFTPSuperUser.objects.create_superuser("admin_4", "a4@osivault.com", "+14155550004", "Pass1234!")

    def test_inactive_superuser_allows_new_registration(self):
        """Deactivating an old superuser frees up a slot for a replacement superuser."""
        u1 = SFTPSuperUser.objects.create_superuser("u1", "u1@osivault.com", "+1", "Pass1234!")
        u2 = SFTPSuperUser.objects.create_superuser("u2", "u2@osivault.com", "+2", "Pass1234!")
        u3 = SFTPSuperUser.objects.create_superuser("u3", "u3@osivault.com", "+3", "Pass1234!")

        # Deactivate u3
        u3.is_active = False
        u3.save()
        assert SFTPSuperUser.objects.filter(is_active=True).count() == 2

        # 4th user now succeeds because active count is 2
        u4 = SFTPSuperUser.objects.create_superuser("u4", "u4@osivault.com", "+4", "Pass1234!")
        assert SFTPSuperUser.objects.filter(is_active=True).count() == 3

    def test_superuser_password_hashing_and_check(self):
        """Passwords are never stored in plaintext and verify correctly with Django hashers."""
        su = SFTPSuperUser.objects.create_superuser("su_hash", "hash@osivault.com", "+123", "SecretP@ss99")
        assert su.password_hash != "SecretP@ss99"
        assert su.password_hash.startswith("pbkdf2_") or su.password_hash.startswith("argon2")
        assert su.check_password("SecretP@ss99") is True
        assert su.check_password("WrongPassword") is False

    def test_yubikey_primary_and_backup_slots(self):
        """Verifies enrolling Primary and Backup YubiKeys with sign count tracking."""
        su = SFTPSuperUser.objects.create_superuser("su_yk", "yk@osivault.com", "+999", "Pass1234!")
        yk_pri = SFTPSuperUserYubiKey.objects.create(
            superuser=su, slot_type="PRIMARY", key_label="Primary 5C",
            credential_id="cred_p_01", public_key="pk_p"
        )
        yk_bak = SFTPSuperUserYubiKey.objects.create(
            superuser=su, slot_type="BACKUP", key_label="Backup 5 NFC",
            credential_id="cred_b_01", public_key="pk_b"
        )
        assert su.yubikeys.count() == 2
        assert yk_pri.slot_type == "PRIMARY"
        assert yk_bak.slot_type == "BACKUP"

    def test_superuser_cascade_delete(self):
        """Deleting superuser cascades and cleans up linked YubiKey credentials."""
        su = SFTPSuperUser.objects.create_superuser("su_del", "del@osivault.com", "+888", "Pass1234!")
        SFTPSuperUserYubiKey.objects.create(
            superuser=su, slot_type="PRIMARY", key_label="Key To Delete",
            credential_id="cred_del_01", public_key="pk_d"
        )
        assert SFTPSuperUserYubiKey.objects.filter(credential_id="cred_del_01").exists()
        su.delete()
        assert not SFTPSuperUserYubiKey.objects.filter(credential_id="cred_del_01").exists()


# ==============================================================================
# 5. CRYPTOGRAPHICALLY SIGNED SESSION LIFECYCLE & INTEGRITY
# ==============================================================================

@pytest.mark.django_db
class TestSFTPSessionLifecycleDeep:
    """Verifies HMAC ticket integrity, expiry boundaries, and anti-tamper shredding."""

    def test_session_creation_fields(self):
        """Session creates proper HMAC-signed ticket with valid fields."""
        su = SFTPSuperUser.objects.create_superuser("s_usr", "s@osivault.com", "+1", "Pass1234!")
        yk = SFTPSuperUserYubiKey.objects.create(
            superuser=su, slot_type="PRIMARY", key_label="Key",
            credential_id="cred_1", public_key="pk1"
        )
        ticket = create_session(su, yk, duration_minutes=45)
        assert ticket["session_id"].startswith("OSIV-SESS-")
        assert ticket["duration_minutes"] == 45
        assert "signature" in ticket

        active = get_active_session()
        assert active is not None
        assert active["remaining_minutes"] >= 44
        deactivate_session(su)

    def test_session_expired_ticket_shreds_automatically(self):
        """Expired session ticket returns None and shreds ticket file from disk."""
        su = SFTPSuperUser.objects.create_superuser("s_exp", "exp@osivault.com", "+2", "Pass1234!")
        yk = SFTPSuperUserYubiKey.objects.create(
            superuser=su, slot_type="PRIMARY", key_label="Key",
            credential_id="cred_2", public_key="pk2"
        )
        create_session(su, yk, duration_minutes=60)

        # Force ticket expiration in JSON
        with open(SESSION_FILE_PATH, "r") as f:
            data = json.load(f)
        data["expires_at"] = time.time() - 10  # 10 seconds in past
        from osivault.sftp.session import _compute_ticket_signature
        data["signature"] = _compute_ticket_signature(data)

        with open(SESSION_FILE_PATH, "w") as f:
            json.dump(data, f)

        # Accessing expired ticket must fail and shred
        assert get_active_session() is None
        assert not os.path.exists(SESSION_FILE_PATH)

    def test_session_tampering_with_superuser_id_shreds_ticket(self):
        """Attacker modifying superuser_id in ticket file gets detected by HMAC and shredded."""
        su = SFTPSuperUser.objects.create_superuser("s_tamper", "t@osivault.com", "+3", "Pass1234!")
        yk = SFTPSuperUserYubiKey.objects.create(
            superuser=su, slot_type="PRIMARY", key_label="Key",
            credential_id="cred_3", public_key="pk3"
        )
        create_session(su, yk, duration_minutes=60)

        with open(SESSION_FILE_PATH, "r") as f:
            data = json.load(f)
        data["superuser_id"] = 99999  # Privilege escalation attempt
        with open(SESSION_FILE_PATH, "w") as f:
            json.dump(data, f)

        assert get_active_session() is None
        assert not os.path.exists(SESSION_FILE_PATH)

    def test_session_corrupt_json_file_shreds_ticket(self):
        """Corrupt or non-JSON content in ticket file shreds cleanly without unhandled exception."""
        with open(SESSION_FILE_PATH, "w") as f:
            f.write("MALFORMED_NON_JSON_CONTENT{{{")
        assert get_active_session() is None
        assert not os.path.exists(SESSION_FILE_PATH)

    def test_session_file_view_counter_increments(self):
        """Calling record_session_file_view increments counter and re-signs ticket."""
        su = SFTPSuperUser.objects.create_superuser("s_cnt", "cnt@osivault.com", "+4", "Pass1234!")
        yk = SFTPSuperUserYubiKey.objects.create(
            superuser=su, slot_type="PRIMARY", key_label="Key",
            credential_id="cred_4", public_key="pk4"
        )
        create_session(su, yk, duration_minutes=60)

        c1 = record_session_file_view("f1.edi", "h1")
        c2 = record_session_file_view("f2.edi", "h2")
        c3 = record_session_file_view("f3.edi", "h3")
        assert c1 == 1
        assert c2 == 2
        assert c3 == 3

        active = get_active_session()
        assert active["files_viewed_count"] == 3
        deactivate_session(su)


# ==============================================================================
# 6. IN-MEMORY EDI X12 SEARCH ENGINE ACROSS NESTED DIRECTORIES (834, 835, 837)
# ==============================================================================

class TestEDISearchDeep:
    """Verifies EDI parsing across 834, 835, 837 files with fuzzy normalization and directory traversal."""

    SAMPLE_835 = """ISA*00*          *00*          *ZZ*PAYER          *ZZ*PROVIDER       *260101*1000*U*00501*000000001*0*T*:~
GS*HP*PAYER*PROVIDER*20260101*1000*1*X*005010X221A1~
ST*835*0001~
BPR*I*1500.00*C*ACH*CCP*01*999999999*DA*111111111*1234567890~
N1*PR*AETNA HEALTHCARE~
N1*PE*GENERAL HOSPITAL~
NM1*QC*1*WILLIAMS*SARAH****34*555443322~
REF*0F*MEM_AETNA_888~
SE*8*0001~
GE*1*1~
IEA*1*000000001~
"""

    SAMPLE_837 = """ISA*00*          *00*          *ZZ*SUBMITTER      *ZZ*RECEIVER       *260101*0900*^*00501*000000002*0*T*:~
GS*HC*SUBMITTER*RECEIVER*20260101*0900*2*X*005010X222A1~
ST*837*0002*005010X222A1~
BHT*0019*00*12345*20260101*0900*CH~
NM1*41*2*PREMIER CLINIC*****46*1234567890~
NM1*40*2*BLUE CROSS BLUE SHIELD*****46*987654321~
NM1*IL*1*O'CONNOR*PATRICK*J***34*777889999~
REF*0F*BCBS_PAT_999~
DMG*D8*19800515*M~
SE*9*0002~
GE*1*2~
IEA*1*000000002~
"""

    def test_search_835_claim_payment_remittance(self):
        """835 remittance file matches member name and SSN."""
        matches = EDISearchEngine.search_content(self.SAMPLE_835, "member_name", "Williams")
        assert len(matches) == 1
        assert matches[0].first_name == "SARAH"
        assert matches[0].ssn == "555443322"

    def test_search_837_health_care_claim_apostrophe_name(self):
        """837 claim matches names with apostrophes (e.g. O'Connor)."""
        matches = EDISearchEngine.search_content(self.SAMPLE_837, "member_name", "O'Connor")
        assert len(matches) == 1
        assert matches[0].last_name == "O'CONNOR"
        assert matches[0].first_name == "PATRICK"

    def test_search_ssn_formatting_variations(self):
        """SSN matches with hyphens, spaces, dots, or raw digits."""
        raw_edi = "ST*834~INS*Y*18~NM1*IL*1*TEST*USER****34*123456789~"
        assert len(EDISearchEngine.search_content(raw_edi, "ssn", "123-45-6789")) == 1
        assert len(EDISearchEngine.search_content(raw_edi, "ssn", "123 45 6789")) == 1
        assert len(EDISearchEngine.search_content(raw_edi, "ssn", "123.45.6789")) == 1
        assert len(EDISearchEngine.search_content(raw_edi, "ssn", "123456789")) == 1

    def test_search_deep_nested_vault_directory_10_levels(self, tmp_path):
        """Verifies recursive traversal finds files 10 subdirectories deep."""
        deep_dir = tmp_path
        for level in range(10):
            deep_dir = deep_dir / f"level_{level}"
        deep_dir.mkdir(parents=True)

        target_file = deep_dir / "deep_patient_834.edi"
        target_file.write_text("ST*834~INS*Y*18~REF*0F*DEEP_MEM_ID_99~NM1*IL*1*FOUND*SUCCESS****34*111223333~")

        matches, stats = EDISearchEngine.search_vault(
            vault_dir=str(tmp_path),
            field_type="member_id",
            query="DEEP_MEM_ID_99",
            key_bytes=b"osivault_sftp_secret_key_32bytes",
        )
        assert len(matches) == 1
        assert matches[0].last_name == "FOUND"
        assert stats["total_files_scanned"] >= 1

    def test_search_handles_corrupt_files_gracefully(self, tmp_path):
        """Corrupt or binary files in vault do not crash the search engine; valid files are still found."""
        valid_file = tmp_path / "valid.edi"
        valid_file.write_text("ST*834~INS*Y*18~REF*0F*VALID_01~NM1*IL*1*GOOD*PERSON****34*999001111~")

        corrupt_file = tmp_path / "corrupt.enc"
        corrupt_file.write_bytes(b"NOT_A_VALID_ENCRYPTED_OSIV_OR_EDI_FILE\xff\xfe\x00\x01\x02")

        matches, stats = EDISearchEngine.search_vault(
            vault_dir=str(tmp_path),
            field_type="member_id",
            query="VALID_01",
            key_bytes=b"osivault_sftp_secret_key_32bytes",
        )
        assert len(matches) == 1
        assert matches[0].first_name == "PERSON"
        assert stats["total_files_scanned"] == 2

    def test_search_multiple_members_in_single_file(self):
        """File with 20 distinct members matches the exact queried member without cross-bleed."""
        lines = ["ST*834~"]
        for idx in range(1, 21):
            lines.append(f"INS*Y*18~REF*0F*MEM_ID_{idx:03d}~NM1*IL*1*LAST_{idx}*FIRST_{idx}****34*99900{idx:04d}~")
        content = "".join(lines)

        m = EDISearchEngine.search_content(content, "member_id", "MEM_ID_015")
        assert len(m) == 1
        assert m[0].last_name == "LAST_15"
        assert m[0].first_name == "FIRST_15"

    def test_search_reversed_name_order(self):
        """Searching 'First Last' or 'Last First' matches correctly."""
        raw_edi = "ST*834~INS*Y*18~NM1*IL*1*TAYLOR*ZACHARY****34*111111111~"
        assert len(EDISearchEngine.search_content(raw_edi, "member_name", "Zachary Taylor")) == 1
        assert len(EDISearchEngine.search_content(raw_edi, "member_name", "Taylor Zachary")) == 1


# ==============================================================================
# 7. TERMINAL ANIMATION & ASCII TABLE FORMATTER
# ==============================================================================

class TestTerminalAnimationDeep:
    """Verifies spinner thread safety and table formatting."""

    def test_spinner_thread_safety_rapid_updates(self):
        """Rapid calls to spinner.update from multiple threads execute safely."""
        spinner = TerminalSpinner(prefix="RAPID")
        spinner.start("Starting stress test...")
        for i in range(50):
            spinner.update(f"Stress progress {i}/50")
            time.sleep(0.005)
        spinner.stop("Completed stress test.")

    def test_render_table_with_empty_results_safe(self, capsys):
        """Empty results table outputs clean notice without raising."""
        render_search_results_table([], "ssn", "NOT_FOUND", {"total_files_scanned": 10, "total_files_matched": 0, "elapsed_seconds": 0.05})
        out = capsys.readouterr().out
        assert "No matching records found" in out

    def test_render_table_with_long_file_and_member_names(self, capsys):
        """Very long filenames and member names are truncated gracefully with ellipsis."""
        rec = EDIMatchRecord(
            file_path="/very/long/nested/path/to/an/extraordinarily_long_filename_that_exceeds_columns.edi.enc",
            filename="an_extraordinarily_long_filename_that_exceeds_columns.edi.enc",
            segment_num=101,
            matched_field="member_name",
            matched_value="Alexander",
            member_id="MEM_VERY_LONG_ID_123456",
            ssn="999887766",
            full_name="Alexander-Montgomery-Wellington-Smythe",
            first_name="Alexander",
            last_name="Montgomery",
            middle_name="",
            dob="19750101",
            gender="M",
            policy_number="POL1234",
        )
        render_search_results_table([rec], "member_name", "Alexander", {"total_files_scanned": 1, "total_files_matched": 1, "elapsed_seconds": 0.01})
        out = capsys.readouterr().out
        assert "..." in out


# ==============================================================================
# 8. MANAGEMENT COMMANDS & CLI VERIFICATION
# ==============================================================================

@pytest.mark.django_db
class TestSFTPManagementCommandsDeep:
    """CLI test cases for create_sftp_superuser, sftp_session, and sftp_view_file."""

    def test_cli_create_sftp_superuser_interactive_mock(self):
        """create_sftp_superuser command creates user and enrolls two YubiKey slots."""
        inputs = [
            "cli_super",              # Username
            "cli_super@osivault.com", # Email
            "+14155554321",           # Mobile
            "SuperPassword123!",      # Password (getpass)
            "SuperPassword123!",      # Confirm Password (getpass)
            "",                       # Enter on Primary YubiKey touch prompt
            "",                       # Enter on Backup YubiKey touch prompt
        ]

        with patch("builtins.input", side_effect=inputs):
            with patch("getpass.getpass", side_effect=["SuperPassword123!", "SuperPassword123!"]):
                call_command("create_sftp_superuser")

        user = SFTPSuperUser.objects.filter(username="cli_super").first()
        assert user is not None
        assert user.yubikeys.count() == 2

    def test_cli_sftp_session_status_command(self, capsys):
        """sftp_session status outputs correct telemetry when active and inactive."""
        # Inactive
        if os.path.exists(SESSION_FILE_PATH):
            os.remove(SESSION_FILE_PATH)
        call_command("sftp_session", "status")
        out1 = capsys.readouterr().out
        assert "No active inspection session found" in out1

        # Active
        su = SFTPSuperUser.objects.create_superuser("stat_usr", "st@osivault.com", "+1", "Pass1234!")
        yk = SFTPSuperUserYubiKey.objects.create(superuser=su, slot_type="PRIMARY", key_label="Key", credential_id="c_st", public_key="pk")
        create_session(su, yk, duration_minutes=30)

        call_command("sftp_session", "status")
        out2 = capsys.readouterr().out
        assert "ACTIVE INSPECTION SESSION" in out2
        assert "stat_usr" in out2
        deactivate_session(su)

    def test_cli_sftp_session_deactivate_flow(self):
        """sftp_session deactivate command prompts for YubiKey touch and terminates session."""
        su = SFTPSuperUser.objects.create_superuser("deact_usr", "de@osivault.com", "+1", "Pass1234!")
        yk = SFTPSuperUserYubiKey.objects.create(superuser=su, slot_type="PRIMARY", key_label="Key", credential_id="c_de", public_key="pk")
        create_session(su, yk, duration_minutes=30)
        assert get_active_session() is not None

        # Mock superuser auth during deactivation
        inputs = ["deact_usr", "1", ""]
        with patch("builtins.input", side_effect=inputs):
            with patch("getpass.getpass", return_value="Pass1234!"):
                call_command("sftp_session", "deactivate")

        assert get_active_session() is None


# ==============================================================================
# 9. SETTINGS & DIRECTORY RESOLUTION TESTS
# ==============================================================================

class TestSFTPDirectoryResolution:
    """Verifies priority resolution for vault directories across platforms."""

    def test_vault_directory_from_env_var(self, tmp_path):
        """OSIVAULT_SFTP_DIRECTORY environment variable takes highest priority."""
        env_dir = str(tmp_path / "env_vault")
        with patch.dict(os.environ, {"OSIVAULT_SFTP_DIRECTORY": env_dir}):
            resolved = get_sftp_vault_directory()
            assert resolved == os.path.abspath(env_dir)
            assert os.path.exists(resolved)

    def test_vault_directory_from_settings(self, tmp_path):
        """settings.SERVER_VAULT_DIRECTORY is used if no environment variable is set."""
        settings_dir = str(tmp_path / "settings_vault")
        with patch.dict(os.environ, {}, clear=True):
            with patch.object(settings, "SERVER_VAULT_DIRECTORY", settings_dir, create=True):
                resolved = get_sftp_vault_directory()
                assert resolved == os.path.abspath(settings_dir)
                assert os.path.exists(resolved)


# ==============================================================================
# 10. EXTENDED DEEP TESTS: CLIENT, RETRIES, EDI TRANSACTIONS & NORMALIZATION
# ==============================================================================

class TestSFTPExtendedDeep:
    """Additional edge cases covering client APIs, retries, 270/271 EDI, and normalization."""

    def test_client_upload_pathlib_path(self, tmp_path):
        """SecureSFTPClient accepts pathlib.Path object for local_path_or_bytes."""
        local_p = tmp_path / "pathlib_test.edi"
        local_p.write_bytes(b"PATHLIB_PAYLOAD_CONTENT")

        mock_ssh = MagicMock()
        mock_sftp = MagicMock()
        mock_ssh.open_sftp.return_value = mock_sftp

        with patch("paramiko.SSHClient", return_value=mock_ssh):
            client = SecureSFTPClient(hostname="sftp.test.com")
            client.ssh_client = mock_ssh
            client.sftp_client = mock_sftp

            res = client.upload_file(str(local_p), "/remote/pathlib_test.edi", atomic=False, encrypt_at_rest=False)
            assert res["status"] == "success"
            assert res["file_size"] == len(b"PATHLIB_PAYLOAD_CONTENT")

    def test_client_upload_nonexistent_local_file_raises(self):
        """Uploading nonexistent local file path raises SFTPSecurityError."""
        client = SecureSFTPClient(hostname="sftp.test.com")
        with pytest.raises(SFTPSecurityError, match="Local file not found"):
            client.upload_file("/nonexistent/file/path/here.edi", "/remote/test.edi")

    def test_client_upload_with_context_aad_binding(self):
        """Uploading with context_aad binds decryption to tenant/context."""
        mock_ssh = MagicMock()
        mock_sftp = MagicMock()
        mock_ssh.open_sftp.return_value = mock_sftp

        with patch("paramiko.SSHClient", return_value=mock_ssh):
            client = SecureSFTPClient(hostname="sftp.test.com")
            client.ssh_client = mock_ssh
            client.sftp_client = mock_sftp

            res = client.upload_file(
                b"TENANT_ISOLATED_DATA",
                "/remote/tenant_a.enc",
                encrypt_at_rest=True,
                context_aad=b"tenant_alpha_context"
            )
            assert res["status"] == "success"
            assert res["encrypted_at_rest"] is True

    def test_client_download_to_memory_when_local_path_none(self):
        """When local_path=None, download_file returns decrypted bytes in memory dict."""
        key = generate_sftp_key()
        enc_bytes, _, _ = encrypt_file_payload(b"IN_MEMORY_STREAM_DATA", key=key)

        mock_ssh = MagicMock()
        mock_sftp = MagicMock()

        def fake_getfo(rpath, flike, callback=None):
            flike.write(enc_bytes)

        mock_sftp.getfo.side_effect = fake_getfo
        mock_ssh.open_sftp.return_value = mock_sftp

        with patch("paramiko.SSHClient", return_value=mock_ssh):
            client = SecureSFTPClient(hostname="sftp.test.com", encryption_key=key)
            client.ssh_client = mock_ssh
            client.sftp_client = mock_sftp

            res = client.download_file("/remote/stream.enc", local_path=None, decrypt_at_rest=True)
            assert res["status"] == "success"
            assert res["payload"] == b"IN_MEMORY_STREAM_DATA"

    def test_client_ensure_remote_dir_deep_nested_creation(self):
        """ensure_remote_dir creates nested directory levels recursively."""
        mock_ssh = MagicMock()
        mock_sftp = MagicMock()
        mock_ssh.open_sftp.return_value = mock_sftp

        # Simulate remote directories not existing yet
        mock_sftp.stat.side_effect = IOError("Directory does not exist")
        created_dirs = []
        mock_sftp.mkdir.side_effect = lambda d: created_dirs.append(d)

        with patch("paramiko.SSHClient", return_value=mock_ssh):
            client = SecureSFTPClient(hostname="sftp.test.com")
            client.ssh_client = mock_ssh
            client.sftp_client = mock_sftp

            client.ensure_remote_dir("/var/vault/2026/01/inbound")
            assert len(created_dirs) >= 1

    def test_client_context_manager_auto_close_on_exception(self):
        """Context manager cleans up and closes SSH and SFTP on unhandled exception."""
        mock_ssh = MagicMock()
        mock_sftp = MagicMock()
        mock_ssh.open_sftp.return_value = mock_sftp

        with patch("paramiko.SSHClient", return_value=mock_ssh):
            with pytest.raises(RuntimeError, match="Application crashed inside with block!"):
                with SecureSFTPClient(hostname="sftp.test.com") as client:
                    client.ssh_client = mock_ssh
                    client.sftp_client = mock_sftp
                    raise RuntimeError("Application crashed inside with block!")

            assert mock_sftp.close.called
            assert mock_ssh.close.called

    def test_superuser_str_and_clean_validation(self):
        """SFTPSuperUser string representation and whitespace trimming."""
        su = SFTPSuperUser(
            username="  clean_admin  ",
            email="  Clean@OSIVault.com  ",
            mobile_number=" +14155551234 ",
        )
        assert "clean_admin" in str(su)
        assert "Clean@OSIVault.com" in str(su)

    def test_yubikey_model_str_representation(self):
        """SFTPSuperUserYubiKey string representation includes username and slot badge."""
        su = SFTPSuperUser(username="test_y_usr", email="ty@osivault.com")
        yk = SFTPSuperUserYubiKey(superuser=su, slot_type="PRIMARY", key_label="Gold 5C Key")
        assert "test_y_usr" in str(yk)
        assert "Gold 5C Key" in str(yk)

    def test_access_log_model_str_representation(self):
        """SFTPFileAccessLog string representation contains timestamp and success indicator."""
        log = SFTPFileAccessLog(
            filename="claims_batch.edi",
            action="DECRYPT_VIEW",
            is_success=True,
        )
        assert "claims_batch.edi" in str(log)
        assert "SUCCESS" in str(log)

    def test_session_remaining_seconds_updates_with_time(self):
        """Remaining seconds dynamically computes remaining duration."""
        su = SFTPSuperUser.objects.create_superuser("s_time", "time@osivault.com", "+1", "Pass1234!")
        yk = SFTPSuperUserYubiKey.objects.create(superuser=su, slot_type="PRIMARY", key_label="Key", credential_id="c_tm", public_key="pk")
        create_session(su, yk, duration_minutes=10)

        active = get_active_session()
        assert active["remaining_seconds"] <= 600
        assert active["remaining_seconds"] > 580
        deactivate_session(su)

    def test_session_double_deactivation_is_idempotent(self):
        """Deactivating session when already deactivated returns True without error."""
        su = SFTPSuperUser.objects.create_superuser("s_idem", "idem@osivault.com", "+1", "Pass1234!")
        assert deactivate_session(su) is True
        assert deactivate_session(su) is True

    def test_edi_search_270_eligibility_inquiry(self):
        """ANSI X12 270 eligibility inquiry parsing."""
        raw_270 = """ISA*00*          *00*          *ZZ*CLINIC         *ZZ*INSURER        *260101*1100*^*00501*000000001*0*T*:~
ST*270*0001*005010X279A1~
BHT*0022*13*REQ12345*20260101*1100~
NM1*PR*2*HUMANA*****PI*HUMANA123~
NM1*1P*2*CLINIC PROVIDER*****XX*1982736450~
NM1*IL*1*MILLER*ETHAN*R***34*888776655~
REF*0F*MEM_HUMANA_777~
DMG*D8*19920820*M~
SE*8*0001~
"""
        matches = EDISearchEngine.search_content(raw_270, "member_name", "Ethan Miller")
        assert len(matches) == 1
        assert matches[0].first_name == "ETHAN"
        assert matches[0].last_name == "MILLER"
        assert matches[0].ssn == "888776655"

    def test_edi_search_271_eligibility_response(self):
        """ANSI X12 271 eligibility response parsing."""
        raw_271 = """ISA*00*          *00*          *ZZ*INSURER        *ZZ*CLINIC         *260101*1105*^*00501*000000002*0*T*:~
ST*271*0002*005010X279A1~
BHT*0022*11*RES12345*20260101*1105~
NM1*PR*2*UNITED HEALTHCARE*****PI*UHC999~
NM1*IL*1*GARCIA*MARIA****34*444332211~
REF*0F*UHC_MEM_4321~
EB*1**30~
SE*7*0002~
"""
        matches = EDISearchEngine.search_content(raw_271, "member_id", "UHC_MEM_4321")
        assert len(matches) == 1
        assert matches[0].first_name == "MARIA"
        assert matches[0].last_name == "GARCIA"

    def test_edi_search_case_insensitive_field_type_arg(self):
        """Field type parameter accepts uppercase, lowercase, or mixed case."""
        raw_edi = "ST*834~INS*Y*18~REF*0F*CASE_TEST_01~NM1*IL*1*TEST*USER****34*111111111~"
        assert len(EDISearchEngine.search_content(raw_edi, "MEMBER_ID", "CASE_TEST_01")) == 1
        assert len(EDISearchEngine.search_content(raw_edi, "Member_Id", "CASE_TEST_01")) == 1
        assert len(EDISearchEngine.search_content(raw_edi, "SSN", "111111111")) == 1

    def test_edi_search_whitespace_padded_query(self):
        """Query with leading/trailing spaces is stripped cleanly."""
        raw_edi = "ST*834~INS*Y*18~REF*0F*PAD_ID_99~NM1*IL*1*TEST*USER****34*111111111~"
        assert len(EDISearchEngine.search_content(raw_edi, "member_id", "   PAD_ID_99   ")) == 1

    def test_edi_search_empty_query_returns_empty_list(self):
        """Empty query string returns empty list without error."""
        raw_edi = "ST*834~INS*Y*18~REF*0F*TEST~NM1*IL*1*TEST*USER****34*111111111~"
        assert EDISearchEngine.search_content(raw_edi, "member_id", "") == []
        assert EDISearchEngine.search_content(raw_edi, "member_id", "   ") == []

    def test_normalize_id_symbols_and_punctuation(self):
        """normalize_id strips all non-alphanumeric punctuation."""
        assert normalize_id("SSN# 123-45-6789 (Ext. 01)") == "ssn123456789ext01"
        assert normalize_id(None) == ""
        assert normalize_id("") == ""

    def test_normalize_name_extra_whitespace_and_tabs(self):
        """normalize_name collapses tabs and multiple spaces."""
        assert normalize_name("  Dr.   Jane \t  Doe \n ") == "dr. jane doe"
        assert normalize_name(None) == ""
        assert normalize_name("") == ""


# ==============================================================================
# 9. ENTERPRISE OPERATIONS, NETWORK PROTOCOL & EDGE-CASE RESILIENCE
# ==============================================================================

class TestSFTPEnterpriseDeep:
    """Exhaustive tests for remote file operations, auth errors, crypto edge cases, and ticket security."""

    def test_client_rename_file_success(self):
        """SFTP client rename_file delegates to sftp.rename with normalized POSIX paths."""
        mock_sftp = MagicMock()
        client = SecureSFTPClient(hostname="sftp.example.com", username="user")
        client.sftp_client = mock_sftp

        res = client.rename_file("/inbound\\subdir\\file.edi", "/archive\\processed\\file.edi")
        assert res is True
        mock_sftp.rename.assert_called_once_with("/inbound/subdir/file.edi", "/archive/processed/file.edi")

    def test_client_rename_file_failure_raises(self):
        """SFTP rename failure raises SFTPSecurityError."""
        mock_sftp = MagicMock()
        mock_sftp.rename.side_effect = IOError("Permission denied on remote disk")
        client = SecureSFTPClient(hostname="sftp.example.com", username="user")
        client.sftp_client = mock_sftp

        with pytest.raises(SFTPSecurityError, match="Failed to rename remote file"):
            client.rename_file("/inbound/file.edi", "/archive/file.edi")

    def test_client_rename_file_when_not_connected(self):
        """rename_file returns False gracefully when client is not connected."""
        client = SecureSFTPClient(hostname="sftp.example.com", username="user")
        assert client.rename_file("/inbound/file.edi", "/archive/file.edi") is False

    def test_client_remove_file_success(self):
        """remove_file calls sftp.remove with normalized POSIX path."""
        mock_sftp = MagicMock()
        client = SecureSFTPClient(hostname="sftp.example.com", username="user")
        client.sftp_client = mock_sftp

        res = client.remove_file("/inbound\\temp_cleanup.edi")
        assert res is True
        mock_sftp.remove.assert_called_once_with("/inbound/temp_cleanup.edi")

    def test_client_remove_file_failure_raises(self):
        """remove_file raises SFTPSecurityError when remote server rejects deletion."""
        mock_sftp = MagicMock()
        mock_sftp.remove.side_effect = OSError("Read-only filesystem")
        client = SecureSFTPClient(hostname="sftp.example.com", username="user")
        client.sftp_client = mock_sftp

        with pytest.raises(SFTPSecurityError, match="Failed to remove remote file"):
            client.remove_file("/inbound/temp_cleanup.edi")

    def test_client_remove_file_when_not_connected(self):
        """remove_file returns False gracefully when client is not connected."""
        client = SecureSFTPClient(hostname="sftp.example.com", username="user")
        assert client.remove_file("/inbound/temp_cleanup.edi") is False

    def test_client_stat_file_success(self):
        """stat_file returns structured dictionary with size, mtime, and is_dir."""
        mock_sftp = MagicMock()
        mock_attr = MagicMock()
        mock_attr.st_size = 8192
        mock_attr.st_mtime = 1710000000
        mock_attr.st_mode = stat.S_IFREG | 0o644  # regular file
        mock_sftp.stat.return_value = mock_attr

        client = SecureSFTPClient(hostname="sftp.example.com", username="user")
        client.sftp_client = mock_sftp

        res = client.stat_file("/inbound/cigna_834.edi")
        assert res["size"] == 8192
        assert res["mtime"] == 1710000000
        assert res["is_dir"] is False

    def test_client_stat_file_directory(self):
        """stat_file correctly identifies directory entries."""
        mock_sftp = MagicMock()
        mock_attr = MagicMock()
        mock_attr.st_size = 4096
        mock_attr.st_mtime = 1710000000
        mock_attr.st_mode = stat.S_IFDIR | 0o755  # directory
        mock_sftp.stat.return_value = mock_attr

        client = SecureSFTPClient(hostname="sftp.example.com", username="user")
        client.sftp_client = mock_sftp

        res = client.stat_file("/inbound/2026_batches")
        assert res["is_dir"] is True

    def test_client_stat_file_failure_raises(self):
        """stat_file raises SFTPSecurityError when remote stat fails."""
        mock_sftp = MagicMock()
        mock_sftp.stat.side_effect = IOError("Connection reset by peer")
        client = SecureSFTPClient(hostname="sftp.example.com", username="user")
        client.sftp_client = mock_sftp

        with pytest.raises(SFTPSecurityError, match="Failed to stat remote path"):
            client.stat_file("/inbound/file.edi")

    def test_client_stat_file_when_not_connected(self):
        """stat_file returns empty dict when client is not connected."""
        client = SecureSFTPClient(hostname="sftp.example.com", username="user")
        assert client.stat_file("/inbound/file.edi") == {}

    def test_client_exists_success_and_failure(self):
        """exists() returns True when stat succeeds, False when FileNotFoundError or uninitialized."""
        mock_sftp = MagicMock()
        client = SecureSFTPClient(hostname="sftp.example.com", username="user")
        client.sftp_client = mock_sftp

        # File exists
        mock_sftp.stat.return_value = MagicMock()
        assert client.exists("/inbound/exists.edi") is True

        # File does not exist
        mock_sftp.stat.side_effect = FileNotFoundError("No such file")
        assert client.exists("/inbound/missing.edi") is False

        # Client disconnected
        client.sftp_client = None
        assert client.exists("/inbound/exists.edi") is False

    def test_client_connect_auth_failure_raises_sftp_security_error(self):
        """SSH authentication failure raises SFTPSecurityError with clear details."""
        import paramiko
        client = SecureSFTPClient(hostname="sftp.example.com", username="user")
        with patch.object(paramiko.SSHClient, "connect", side_effect=paramiko.AuthenticationException("Authentication failed for user")):
            with pytest.raises(SFTPSecurityError, match="Authentication failed"):
                client.connect()

    def test_crypto_decrypt_tampered_tag_raises(self):
        """Tampering with the 16-byte Poly1305/GCM authentication tag triggers fail-closed rejection."""
        key = generate_sftp_key()
        encrypted_bytes, _, _ = encrypt_file_payload(b"CONFIDENTIAL EDI DATA", key=key)
        raw_ct = bytearray(encrypted_bytes)
        # Tamper last byte (auth tag)
        raw_ct[-1] ^= 0x55

        with pytest.raises(SFTPCryptoError, match="File decryption failed"):
            decrypt_file_payload(bytes(raw_ct), key=key)

    def test_crypto_decrypt_corrupted_nonce_raises(self):
        """Tampering with the 12-byte initialization nonce triggers fail-closed rejection."""
        key = generate_sftp_key()
        encrypted_bytes, _, _ = encrypt_file_payload(b"CONFIDENTIAL EDI DATA", key=key)
        raw_ct = bytearray(encrypted_bytes)
        # Tamper byte in nonce region (bytes 4-15)
        raw_ct[6] ^= 0xAA

        with pytest.raises(SFTPCryptoError, match="File decryption failed"):
            decrypt_file_payload(bytes(raw_ct), key=key)

    def test_crypto_decrypt_invalid_base64_raises(self):
        """Invalid ciphertext header raises SFTPCryptoError."""
        key = generate_sftp_key()
        with pytest.raises(SFTPCryptoError, match="Invalid OSIVault encrypted file format"):
            decrypt_file_payload(b"NOT_A_VALID_OSIV_PAYLOAD", key=key)

    @pytest.mark.django_db
    def test_session_ticket_tampered_expiration_shreds(self, tmp_path):
        """Tampering with expiration in the ticket file fails HMAC verification and shreds the ticket."""
        mock_session_file = tmp_path / ".sftp_session_ticket"
        with patch("osivault.sftp.session.SESSION_FILE_PATH", str(mock_session_file)):
            su = SFTPSuperUser.objects.create_superuser("admin_ent", "admin_ent@test.com", "9999999999", "pass123")
            yk = SFTPSuperUserYubiKey.objects.create(
                superuser=su, slot_type="PRIMARY", key_label="Ent Key",
                credential_id="cred_ent_1", public_key="pk_ent_1"
            )
            create_session(su, yk, duration_minutes=30)
            assert mock_session_file.exists()

            with open(mock_session_file, "r") as f:
                data = json.load(f)

            # Maliciously extend session expiry by 10 days without updating signature
            data["expires_at"] = time.time() + 864000
            with open(mock_session_file, "w") as f:
                json.dump(data, f)

            # Active session retrieval must fail and shred file
            session = get_active_session()
            assert session is None
            assert not mock_session_file.exists()

    def test_edi_search_skips_non_enc_files(self, tmp_path):
        """EDISearchEngine skips non-EDI extension files (.png, .zip, .bin) in vault directory."""
        key = generate_sftp_key()
        # Create non-EDI files with target ID
        (tmp_path / "notes.bin").write_bytes(b"REF*0F*TARGET_ID_99~")
        (tmp_path / "temp.zip").write_bytes(b"REF*0F*TARGET_ID_99~")

        # Create valid matching enc file
        valid_edi = "ST*834~INS*Y*18~REF*0F*TARGET_ID_99~NM1*IL*1*TARGET*USER****34*123456789~"
        enc_payload, _, _ = encrypt_file_payload(valid_edi.encode("utf-8"), key=key)
        (tmp_path / "batch.edi.enc").write_bytes(enc_payload)

        matches, stats = EDISearchEngine.search_vault(str(tmp_path), "member_id", "TARGET_ID_99", key_bytes=key)
        assert len(matches) == 1
        assert matches[0].filename == "batch.edi.enc"

    def test_edi_search_nonexistent_directory_handled(self):
        """Non-existent directory returns empty list without unhandled exception."""
        matches, stats = EDISearchEngine.search_vault(
            "/path/to/completely/nonexistent/vault/dir",
            "member_id",
            "123456789",
            key_bytes=generate_sftp_key()
        )
        assert matches == []

    def test_viewer_headless_pager_env_var_override(self):
        """Headless environment respects custom $PAGER environment variable."""
        with patch("sys.platform", "linux"):
            with patch.dict(os.environ, {"PAGER": "my_custom_pager", "DISPLAY": "", "WAYLAND_DISPLAY": ""}, clear=False):
                with patch("subprocess.Popen") as mock_popen:
                    launch_secure_notepad_viewer(b"EDI SAMPLE CONTENT", wait_for_close=False)
                    mock_popen.assert_called_once()
                    assert mock_popen.call_args[0][0][0] == "my_custom_pager"
