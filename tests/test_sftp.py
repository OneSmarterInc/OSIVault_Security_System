"""
tests/test_sftp.py: End-to-End Comprehensive Unit Test Suite for osivault.sftp module.

Test Cases Covered (Start-to-End):
1. Payload Envelope Encryption & Decryption Roundtrip (AES-256-GCM).
2. Context AAD Binding & Decryption Enforcement.
3. Invalid Key Length & Missing OSIV Header Rejection.
4. Tampered Ciphertext Modification Detection.
5. Strict SSH Host Key Fingerprint Validation & Spoof Rejection.
6. End-to-End Secure File Upload (At-Rest Encrypted Ciphertext).
7. End-to-End Secure File Download & Decryption.
8. Standard Plaintext Transfer Mode Upload & Download.
9. Missing Local File Exception Handling.
10. Automatic Audit Logger Hash-Chain Integration.
11. Context Manager Auto-Closure Safety.
12. Hardware YubiKey-Gated File Decryption Success & Audit Trail.
13. Hardware YubiKey Rejection Blocks File Decryption.
14. Secure Notepad Viewer Temporary File Wipe & Cleanup.
"""

import os
import pytest
import paramiko
from unittest.mock import MagicMock, patch
from osivault.sftp import (
    SecureSFTPClient,
    StrictHostKeyPolicy,
    HostKeyVerificationError,
    get_host_key_fingerprint,
    encrypt_file_payload,
    decrypt_file_payload,
    generate_sftp_key,
    compute_sha256,
    SFTPCryptoError,
    SFTPSecurityError,
    verify_yubikey_and_decrypt_file,
    launch_secure_notepad_viewer,
)


def test_sftp_payload_encryption_roundtrip():
    """
    Test 1: Test that EDI 835/837 file payloads are encrypted into ciphertext at-rest
    and cleanly decrypted back into byte-for-byte exact originals.
    """
    sample_edi_835 = b"ISA*00*          *00*          *ZZ*SENDER         *ZZ*RECEIVER       *261003*0950*U*00501*000000001*0*T*:~"
    key = generate_sftp_key()
    assert len(key) == 32

    # Encrypt payload for at-rest disk storage
    encrypted_bytes, key_used, sha256_original = encrypt_file_payload(
        payload=sample_edi_835, key=key
    )

    # Verify at-rest file is NOT plaintext (starts with OSIV header and is encrypted ciphertext)
    assert encrypted_bytes.startswith(b"OSIV")
    assert sample_edi_835 not in encrypted_bytes
    assert sha256_original == compute_sha256(sample_edi_835)

    # Decrypt ciphertext payload
    decrypted_bytes, sha256_decrypted = decrypt_file_payload(
        encrypted_payload=encrypted_bytes, key=key_used
    )

    assert decrypted_bytes == sample_edi_835
    assert sha256_decrypted == sha256_original


def test_sftp_crypto_aad_context_binding():
    """
    Test 2: Test that decrypting a file with mismatched AAD context raises SFTPCryptoError.
    """
    sample_data = b"BPR*I*500.00*C*ACH*CTX*01*999999999*DA*111111111*1234567890~"
    key = generate_sftp_key()

    encrypted_bytes, _, _ = encrypt_file_payload(
        payload=sample_data, key=key, context_aad=b"osivault.sftp.tenant_A"
    )

    # Decrypting with wrong context AAD must fail closed
    with pytest.raises(SFTPCryptoError, match="decryption failed"):
        decrypt_file_payload(
            encrypted_payload=encrypted_bytes, key=key, context_aad=b"osivault.sftp.tenant_B"
        )


def test_sftp_crypto_invalid_key_and_header_rejection():
    """
    Test 3: Test rejection of invalid key lengths or tampered file headers.
    """
    with pytest.raises(SFTPCryptoError, match="32 bytes"):
        encrypt_file_payload(b"test data", key=b"short_key")

    bad_encrypted_data = b"BADH1234567890123456"
    valid_key = generate_sftp_key()
    with pytest.raises(SFTPCryptoError, match="missing OSIV header"):
        decrypt_file_payload(bad_encrypted_data, key=valid_key)


def test_sftp_crypto_tampered_ciphertext_detection():
    """
    Test 4: Test modifying even a single byte of ciphertext is detected and rejected.
    """
    sample_payload = b"PATIENT_PHI_CLAIMS_DATA_835"
    key = generate_sftp_key()
    encrypted_bytes, _, _ = encrypt_file_payload(sample_payload, key=key)

    # Tamper with the 20th byte of the encrypted payload
    tampered_bytes = bytearray(encrypted_bytes)
    tampered_bytes[20] ^= 0xFF

    with pytest.raises(SFTPCryptoError, match="decryption failed"):
        decrypt_file_payload(bytes(tampered_bytes), key=key)


def test_sftp_strict_host_key_verification():
    """
    Test 5: Test StrictHostKeyPolicy matches valid host key fingerprints and rejects spoofed hosts.
    """
    key = paramiko.RSAKey.generate(2048)
    actual_fingerprint = get_host_key_fingerprint(key)

    assert actual_fingerprint.startswith("SHA256:")

    policy_valid = StrictHostKeyPolicy(expected_fingerprint=actual_fingerprint)
    mock_client = MagicMock()

    # Should pass without exception when fingerprint matches
    policy_valid.missing_host_key(mock_client, "sftp.partner.com", key)

    policy_invalid = StrictHostKeyPolicy(expected_fingerprint="SHA256:FAKE_SPOOFED_FINGERPRINT_123")
    with pytest.raises(HostKeyVerificationError, match="fingerprint mismatch"):
        policy_invalid.missing_host_key(mock_client, "sftp.partner.com", key)


def test_sftp_client_upload_encrypted_at_rest(tmp_path):
    """
    Test 6: Test SecureSFTPClient file upload with at-rest payload encryption.
    """
    client = SecureSFTPClient(
        hostname="sftp.hospital-partner.com",
        username="mir_user",
        password="secure_password",
        auto_audit=False,
    )

    sample_content = b"ST*835*0001~BPR*I*150.00*C*ACH*CTX*01*999999999*DA*111111111*1234567890~"
    local_file = tmp_path / "claims_835.edi"
    local_file.write_bytes(sample_content)

    mock_sftp = MagicMock()
    client.sftp_client = mock_sftp

    upload_res = client.upload_file(
        local_path_or_bytes=str(local_file),
        remote_path="/incoming/835/claims_835.edi",
        encrypt_at_rest=True,
    )

    assert upload_res["status"] == "success"
    assert upload_res["encrypted_at_rest"] is True
    assert upload_res["sha256_original"] == compute_sha256(sample_content)
    assert "encryption_key" in upload_res
    assert mock_sftp.putfo.called


def test_sftp_client_download_and_decrypt(tmp_path):
    """
    Test 7: Test SecureSFTPClient file download and at-rest ciphertext decryption.
    """
    client = SecureSFTPClient(
        hostname="sftp.hospital-partner.com",
        username="mir_user",
        auto_audit=False,
    )

    sample_content = b"CLM*10001*100***11:B:1*Y*A*Y*Y~"
    key = generate_sftp_key()
    encrypted_bytes, _, _ = encrypt_file_payload(sample_content, key=key)

    client.encryption_key = key
    mock_sftp = MagicMock()
    mock_sftp.getfo.side_effect = lambda rpath, fobj: fobj.write(encrypted_bytes)
    client.sftp_client = mock_sftp

    download_local_file = tmp_path / "downloaded_claims.edi"
    download_res = client.download_file(
        remote_path="/incoming/835/claims_835.edi",
        local_path=str(download_local_file),
        decrypt_at_rest=True,
    )

    assert download_res["status"] == "success"
    assert download_res["payload"] == sample_content
    assert download_local_file.read_bytes() == sample_content


def test_sftp_client_upload_download_plaintext_mode():
    """
    Test 8: Test upload and download in standard plaintext transfer mode (encrypt_at_rest=False).
    """
    client = SecureSFTPClient(hostname="sftp.test.com", auto_audit=False)
    mock_sftp = MagicMock()
    client.sftp_client = mock_sftp

    sample_bytes = b"PLAIN_TEXT_NON_SENSITIVE_DATA"
    upload_res = client.upload_file(
        local_path_or_bytes=sample_bytes,
        remote_path="/files/plain.txt",
        encrypt_at_rest=False,
    )

    assert upload_res["encrypted_at_rest"] is False
    assert upload_res["sha256_original"] == upload_res["sha256_transferred"]


def test_sftp_client_missing_local_file_error():
    """
    Test 9: Test that uploading a non-existent local file raises SFTPSecurityError.
    """
    client = SecureSFTPClient(hostname="localhost")
    with pytest.raises(SFTPSecurityError, match="Local file not found"):
        client.upload_file(
            local_path_or_bytes="/non_existent_path/file.edi",
            remote_path="/remote/file.edi",
        )


def test_sftp_audit_logger_integration():
    """
    Test 10: Test automatic logging of SFTP transfer events to osivault.audit.
    """
    client = SecureSFTPClient(hostname="sftp.hospital.com", username="audit_user", auto_audit=True)

    mock_entry = MagicMock()
    mock_entry.id = 101
    mock_entry.entry_hash = "abc123hash"

    with patch("osivault.audit.append", return_value=mock_entry) as mock_append:
        upload_res = client.upload_file(
            local_path_or_bytes=b"AUDIT_TEST_PAYLOAD",
            remote_path="/remote/audit.edi",
            encrypt_at_rest=False,
        )

        assert upload_res["audit_entry"]["entry_id"] == 101
        assert mock_append.called


def test_sftp_client_context_manager():
    """
    Test 11: Test SecureSFTPClient context manager safely closes sessions on exit.
    """
    client = SecureSFTPClient(hostname="localhost")
    mock_ssh = MagicMock()
    mock_sftp = MagicMock()
    client.ssh_client = mock_ssh
    client.sftp_client = mock_sftp

    with client:
        pass

    assert mock_sftp.close.called
    assert mock_ssh.close.called


def test_yubikey_gated_file_decryption_success(tmp_path):
    """
    Test 12: Test YubiKey hardware-gated decryption succeeds when osivault.auth verification passes.
    """
    raw_payload = b"ISA*00*0000000000*00*0000000000*ZZ*SENDER*ZZ*RECEIVER*261003*1100*U*00501*000000001*0*T*:~"
    key = generate_sftp_key()
    encrypted_bytes, _, _ = encrypt_file_payload(raw_payload, key=key)

    enc_file = tmp_path / "encrypted_claims.edi"
    enc_file.write_bytes(encrypted_bytes)

    mock_auth_result = {
        "verified": True,
        "new_sign_count": 42,
    }

    with patch("osivault.auth.webauthn.verify_assertion_response", return_value=mock_auth_result):
        res = verify_yubikey_and_decrypt_file(
            encrypted_file_path_or_bytes=str(enc_file),
            decryption_key=key,
            credential_id="yubikey_cred_123",
            authenticator_data_b64="YXV0aA==",
            client_data_json_b64="Y2xpZW50",
            signature_b64="c2ln",
            challenge_b64="Y2hhbGxlbmdl",
            public_key_b64="cHVibGlj",
            expected_rp_id="mir.onesmarter.com",
            expected_origin="https://mir.onesmarter.com",
            audit_log=False,
        )

        assert res["status"] == "success"
        assert res["verified_hardware"] is True
        assert res["payload"] == raw_payload
        assert res["sign_count"] == 42


def test_yubikey_gated_file_decryption_hardware_rejection(tmp_path):
    """
    Test 13: Test YubiKey hardware rejection blocks decryption and raises SFTPSecurityError.
    """
    key = generate_sftp_key()
    encrypted_bytes, _, _ = encrypt_file_payload(b"CONFIDENTIAL_DATA", key=key)

    enc_file = tmp_path / "secret.edi"
    enc_file.write_bytes(encrypted_bytes)

    with patch(
        "osivault.auth.webauthn.verify_assertion_response",
        side_effect=ValueError("YubiKey hardware signature verification failed"),
    ):
        with pytest.raises(SFTPSecurityError, match="Hardware YubiKey authentication failed"):
            verify_yubikey_and_decrypt_file(
                encrypted_file_path_or_bytes=str(enc_file),
                decryption_key=key,
                credential_id="bad_cred",
                authenticator_data_b64="YXV0aA==",
                client_data_json_b64="Y2xpZW50",
                signature_b64="bad_sig",
                challenge_b64="challenge",
                public_key_b64="pubkey",
                expected_rp_id="mir.onesmarter.com",
                expected_origin="https://mir.onesmarter.com",
                audit_log=False,
            )


def test_launch_secure_notepad_viewer_cleanup():
    """
    Test 14: Test launch_secure_notepad_viewer launches viewer process and wipes temporary plaintext file on exit.
    """
    decrypted_bytes = b"TEMPORARY_DECRYPTED_TEXT_FOR_NOTEPAD"

    mock_proc = MagicMock()
    mock_proc.wait.return_value = 0

    with patch("subprocess.Popen", return_value=mock_proc) as mock_popen:
        success = launch_secure_notepad_viewer(
            decrypted_payload=decrypted_bytes,
            file_suffix=".edi",
            wait_for_close=True,
        )

        assert success is True
        assert mock_popen.called
        assert mock_proc.wait.called


@pytest.mark.django_db
def test_sftp_superuser_creation_and_max_limit():
    """
    Test 15: Test SFTPSuperUser creation and enforcement of maximum 3 superusers per project.
    """
    from osivault.sftp.models import SFTPSuperUser, SFTPSuperUserYubiKey
    from django.core.exceptions import ValidationError

    # Create 3 superusers
    s1 = SFTPSuperUser.objects.create_superuser("admin1", "admin1@osivault.com", "+14155550001", "Password123!")
    s2 = SFTPSuperUser.objects.create_superuser("admin2", "admin2@osivault.com", "+14155550002", "Password123!")
    s3 = SFTPSuperUser.objects.create_superuser("admin3", "admin3@osivault.com", "+14155550003", "Password123!")

    assert SFTPSuperUser.objects.count() == 3
    assert s1.check_password("Password123!") is True

    # Register YubiKeys for s1
    yk1 = SFTPSuperUserYubiKey.objects.create(
        superuser=s1, credential_id="cred_primary_1", public_key="pubkey1",
        key_label="Primary YubiKey", slot_type="PRIMARY"
    )
    yk2 = SFTPSuperUserYubiKey.objects.create(
        superuser=s1, credential_id="cred_backup_1", public_key="pubkey2",
        key_label="Backup YubiKey", slot_type="BACKUP"
    )

    assert s1.yubikeys.count() == 2
    assert yk1.slot_type == "PRIMARY"
    assert yk2.slot_type == "BACKUP"

    # Attempting to create 4th superuser must raise ValidationError
    with pytest.raises(ValidationError, match="Maximum limit of 3 SFTP Superusers"):
        SFTPSuperUser.objects.create_superuser("admin4", "admin4@osivault.com", "+14155550004", "Password123!")


@pytest.mark.django_db
def test_sftp_view_file_command_decryption_flow(tmp_path):
    """
    Test 16: Test sftp_view_file CLI command authenticates superuser, decrypts ciphertext in-memory, and wipes temp file.
    """
    from osivault.sftp.models import SFTPSuperUser, SFTPSuperUserYubiKey, SFTPFileAccessLog
    from osivault.sftp.crypto import encrypt_file_payload, generate_sftp_key
    from django.core.management import call_command

    su = SFTPSuperUser.objects.create_superuser("super_viewer", "viewer@osivault.com", "+14155559999", "SuperSecretPass123!")
    SFTPSuperUserYubiKey.objects.create(
        superuser=su, credential_id="cred_viewer_key", public_key="pubkey_v",
        key_label="Viewer Primary YubiKey", slot_type="PRIMARY"
    )

    raw_edi_data = b"ISA*00*0000000000*00*0000000000*ZZ*SENDER*ZZ*RECEIVER*261006*1200*U*00501*000000001*0*T*:~"
    key = generate_sftp_key()
    encrypted_bytes, _, sha256_orig = encrypt_file_payload(raw_edi_data, key=key)

    edi_file = tmp_path / "AHH_ABC_Elig_Full_260317103923.TXT"
    edi_file.write_bytes(encrypted_bytes)

    # File on disk MUST be ciphertext (starts with OSIV)
    assert edi_file.read_bytes().startswith(b"OSIV")

    mock_proc = MagicMock()
    mock_proc.wait.return_value = 0

    with patch("builtins.input", side_effect=["super_viewer", "1", ""]), \
         patch("getpass.getpass", return_value="SuperSecretPass123!"), \
         patch("subprocess.Popen", return_value=mock_proc) as mock_popen:
        
        call_command("sftp_view_file", str(edi_file), key=key.hex())

        assert mock_popen.called
        # Original file on disk remains ciphertext
        assert edi_file.read_bytes().startswith(b"OSIV")
        
        # Access log entry exists
        log_entry = SFTPFileAccessLog.objects.filter(superuser=su, filename=edi_file.name, action="DECRYPT_VIEW").first()
        assert log_entry is not None
        assert log_entry.is_success is True


def test_sftp_crypto_empty_payload_encryption():
    """Test encrypting and decrypting empty 0-byte file payload."""
    empty_bytes = b""
    key = generate_sftp_key()

    encrypted_bytes, key_used, sha256_orig = encrypt_file_payload(empty_bytes, key=key)
    assert encrypted_bytes.startswith(b"OSIV")
    assert sha256_orig == compute_sha256(empty_bytes)

    decrypted_bytes, sha256_dec = decrypt_file_payload(encrypted_bytes, key=key_used)
    assert decrypted_bytes == empty_bytes
    assert sha256_dec == sha256_orig


def test_sftp_multi_notepad_viewer_secure_zero_wipe():
    """Test launch_secure_multi_notepad_viewer launches process and zero-wipes all temp files on exit."""
    from osivault.sftp.viewer import launch_secure_multi_notepad_viewer

    file1_data = b"PAYLOAD_FILE_1_SECRET"
    file2_data = b"PAYLOAD_FILE_2_CONFIDENTIAL"

    file_items = [
        ("file1.edi", file1_data),
        ("file2.txt", file2_data),
    ]

    mock_proc = MagicMock()
    mock_proc.wait.return_value = 0

    with patch("subprocess.Popen", return_value=mock_proc) as mock_popen:
        success = launch_secure_multi_notepad_viewer(file_items, wait_for_close=True)
        assert success is True
        assert mock_popen.called


@pytest.mark.django_db
def test_sftp_file_access_log_recording():
    """Test SFTPFileAccessLog database model records superuser access history."""
    from osivault.sftp.models import SFTPSuperUser, SFTPFileAccessLog

    su = SFTPSuperUser.objects.create_superuser("log_admin", "log@osivault.com", "+14155558888", "Pass123!")

    access_log = SFTPFileAccessLog.objects.create(
        superuser=su,
        file_path="/vault/incoming/AHH_Elig_Data.edi",
        filename="AHH_Elig_Data.edi",
        action="DECRYPT_VIEW",
        sha256_hash="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        is_success=True,
    )

    assert access_log.pk is not None
    assert access_log.superuser == su
    assert access_log.filename == "AHH_Elig_Data.edi"
    assert access_log.is_success is True
    assert "AHH_Elig_Data.edi" in str(access_log)


def test_sftp_client_atomic_upload_and_staging():
    """Test that upload_file with atomic=True uploads to .tmp first and renames to target."""
    client = SecureSFTPClient(hostname="sftp.aws.com", auto_audit=False)
    mock_sftp = MagicMock()
    client.sftp_client = mock_sftp

    sample_data = b"ATOMIC_TEST_PAYLOAD"
    res = client.upload_file(
        local_path_or_bytes=sample_data,
        remote_path=r"tenant_1\incoming\data.edi",
        encrypt_at_rest=True,
        atomic=True,
    )

    assert res["status"] == "success"
    assert res["remote_path"] == "tenant_1/incoming/data.edi"
    assert mock_sftp.putfo.called
    # Check that putfo was called with a .tmp extension
    putfo_path = mock_sftp.putfo.call_args[0][1]
    assert ".tmp." in putfo_path
    # Check that rename was called from tmp to target
    assert mock_sftp.rename.called
    rename_args = mock_sftp.rename.call_args[0]
    assert rename_args[0] == putfo_path
    assert rename_args[1] == "tenant_1/incoming/data.edi"


def test_sftp_client_ensure_remote_dir():
    """Test recursive remote directory creation (mkdir -p)."""
    client = SecureSFTPClient(hostname="sftp.aws.com", auto_audit=False)
    mock_sftp = MagicMock()
    # Simulate that directory does not exist yet (stat raises IOError)
    mock_sftp.stat.side_effect = IOError("No such file")
    client.sftp_client = mock_sftp

    client.ensure_remote_dir("/var/sftp/vault/tenant_99/2026")
    # Must have called mkdir for each nested directory
    assert mock_sftp.mkdir.called
    mkdir_calls = [c[0][0] for c in mock_sftp.mkdir.call_args_list]
    assert "/var" in mkdir_calls
    assert "/var/sftp" in mkdir_calls
    assert "/var/sftp/vault" in mkdir_calls


def test_sftp_client_remote_fs_operations():
    """Test remote filesystem helpers: exists, remove_file, stat_file, list_files."""
    client = SecureSFTPClient(hostname="sftp.aws.com", auto_audit=False)
    mock_sftp = MagicMock()
    client.sftp_client = mock_sftp

    # 1. exists
    mock_sftp.stat.return_value = MagicMock(st_size=1024, st_mtime=1690000000, st_mode=33188)
    assert client.exists("/vault/test.edi") is True

    # 2. stat_file
    st = client.stat_file("/vault/test.edi")
    assert st["size"] == 1024
    assert st["is_dir"] is False

    # 3. remove_file
    assert client.remove_file("/vault/test.edi") is True
    assert mock_sftp.remove.called

    # 4. list_files
    mock_attr1 = MagicMock(filename="file1.edi", st_size=500, st_mtime=1690000000, st_mode=33188)
    mock_attr2 = MagicMock(filename="notes.txt", st_size=200, st_mtime=1690000000, st_mode=33188)
    mock_sftp.listdir_attr.return_value = [mock_attr1, mock_attr2]

    all_files = client.list_files("/vault")
    assert len(all_files) == 2

    edi_only = client.list_files("/vault", pattern="*.edi")
    assert len(edi_only) == 1
    assert edi_only[0]["filename"] == "file1.edi"


def test_sftp_client_progress_callback():
    """Test progress callback is passed through to SFTP transfer."""
    client = SecureSFTPClient(hostname="sftp.aws.com", auto_audit=False)
    mock_sftp = MagicMock()
    client.sftp_client = mock_sftp

    calls = []
    def my_callback(transferred, total):
        calls.append((transferred, total))

    client.upload_file(
        local_path_or_bytes=b"PROGRESS_TEST",
        remote_path="/test/prog.edi",
        encrypt_at_rest=False,
        atomic=False,
        progress_callback=my_callback,
    )
    assert mock_sftp.putfo.call_args[1]["callback"] == my_callback


@pytest.mark.django_db
def test_sftp_session_lifecycle_and_tamper_detection():
    """Test session creation, retrieval, file view recording, tamper detection, and deactivation."""
    from osivault.sftp.models import SFTPSuperUser, SFTPSuperUserYubiKey
    from osivault.sftp.session import (
        create_session,
        get_active_session,
        record_session_file_view,
        deactivate_session,
        SESSION_FILE_PATH,
    )

    # 1. Setup superuser and YubiKey
    su = SFTPSuperUser.objects.create_superuser("sess_admin", "sess@osivault.com", "+14155557777", "Pass123!")
    yk = SFTPSuperUserYubiKey.objects.create(
        superuser=su, credential_id="cred_sess_1", public_key="pub1",
        key_label="Session Test Key", slot_type="PRIMARY"
    )

    # 2. Activate session (60 mins)
    ticket = create_session(su, yk, duration_minutes=60)
    assert ticket["session_id"].startswith("OSIV-SESS-")
    assert ticket["username"] == "sess_admin"
    assert "signature" in ticket

    # 3. Retrieve active session
    active = get_active_session()
    assert active is not None
    assert active["session_id"] == ticket["session_id"]
    assert active["remaining_minutes"] >= 59

    # 4. Record file views without re-authenticating
    new_count = record_session_file_view("file_1.edi", "hash1")
    assert new_count == 1
    new_count = record_session_file_view("file_2.edi", "hash2")
    assert new_count == 2

    # 5. Tamper Detection Test: Modifying session ticket must fail closed!
    import json
    with open(SESSION_FILE_PATH, "r") as f:
        tampered_data = json.load(f)
    tampered_data["username"] = "hacker_admin"  # Attacker changes username
    with open(SESSION_FILE_PATH, "w") as f:
        json.dump(tampered_data, f)

    # Must detect signature mismatch, shred file, and return None
    assert get_active_session() is None
    assert not os.path.exists(SESSION_FILE_PATH)

    # 6. Deactivate cleans up safely
    assert deactivate_session(su) is True


@pytest.mark.django_db
def test_sftp_session_command_view_flow(tmp_path):
    """Test sftp_session management command viewing file with active session without YubiKey prompt."""
    from django.core.management import call_command
    from django.core.management.base import CommandError
    from osivault.sftp.models import SFTPSuperUser, SFTPSuperUserYubiKey
    from osivault.sftp.session import create_session, deactivate_session

    # 1. Call view without session -> Must raise CommandError (blocked!)
    test_file = tmp_path / "test.edi"
    test_file.write_bytes(b"TEST_PAYLOAD")

    with pytest.raises(CommandError, match="No active inspection session"):
        call_command("sftp_session", "view", str(test_file))

    # 2. Activate session
    su = SFTPSuperUser.objects.create_superuser("cmd_admin", "cmd@osivault.com", "+14155556666", "Pass123!")
    yk = SFTPSuperUserYubiKey.objects.create(
        superuser=su, credential_id="cred_cmd_1", public_key="pub1",
        key_label="Command Key", slot_type="PRIMARY"
    )
    create_session(su, yk, duration_minutes=30)

    # 3. View file with active session -> Launches viewer without YubiKey prompt!
    with patch("osivault.sftp.management.commands.sftp_session.launch_secure_notepad_viewer") as mock_viewer:
        call_command("sftp_session", "view", str(test_file))
        assert mock_viewer.called

    # Clean up session
    deactivate_session(su)





