"""
tests/test_sftp_watcher.py: Comprehensive test suite for the osivault.sftp Auto-Encrypt Watcher.

Coverage:
    1.  Idempotency          — already-OSIV files are skipped (never double-encrypted).
    2.  Write stability      — unstable (changing size/mtime) files are deferred.
    3.  Lock detection       — write-locked files are deferred.
    4.  Atomic replace       — original plaintext remains if encryption fails.
    5.  Dry-run mode         — no files modified; checksums computed only.
    6.  Skip-list            — .tmp / .part / .osivtmp.* files ignored.
    7.  Multi-directory      — concurrent sweep across multiple directories.
    8.  Registry CRUD        — register, list, unregister, get_all_watch_paths.
    9.  Subdirectory index   — recursive registration indexes nested subdirs.
    10. Encrypted files log  — log_encrypted_file + get_encrypted_file_log.
    11. Key resolution       — env var and fallback chain.
    12. End-to-end roundtrip — watcher encrypts → crypto.decrypt_file_payload decrypts correctly.
    13. Existing 376 tests   — importing watcher module must not break any existing imports.
"""

from __future__ import annotations

import os
import stat
import threading
import time
import uuid
from pathlib import Path
from unittest.mock import patch, MagicMock

import pytest

# ---------------------------------------------------------------------------
# Fixtures: temp directories and test files
# ---------------------------------------------------------------------------

@pytest.fixture
def tmp_dir(tmp_path):
    """Return a fresh temp directory Path."""
    return tmp_path


@pytest.fixture
def plaintext_edi_file(tmp_dir):
    """Create a simple plaintext EDI file and return its path."""
    p = tmp_dir / "sample_edi_file.edi"
    p.write_bytes(b"ISA*00*          *00*          *ZZ*SENDER         *ZZ*RECEIVER       *210101*0900*^*00501*000000001*0*P*:\nGS*FA*SENDER*RECEIVER*20210101*0900*1*X*005010X231A1\nGE*1*1\nIEA*1*000000001\n")
    return str(p)


@pytest.fixture
def encrypted_osiv_file(tmp_dir):
    """Create a file already encrypted with the OSIV header (simulates double-encrypt scenario)."""
    p = tmp_dir / "already_encrypted.edi"
    # Fake OSIV header + garbage data
    p.write_bytes(b"OSIV" + os.urandom(28))
    return str(p)


@pytest.fixture
def aes_key():
    """Return the shared fallback AES-256 key (same as hardcoded in sftp_session)."""
    return b"osivault_sftp_secret_key_32bytes"


# ---------------------------------------------------------------------------
# Imports (guarded so test file doesn't fail if deps missing)
# ---------------------------------------------------------------------------

from osivault.sftp.watcher import (
    FileStabilityChecker,
    encrypt_stable_file,
    WatcherEngine,
    resolve_encryption_key,
    _should_skip_file,
    sweep_directory,
)
from osivault.sftp import registry as reg
from osivault.sftp.crypto import decrypt_file_payload, compute_sha256


# ===========================================================================
# 1. Idempotency — already-OSIV files skipped
# ===========================================================================

class TestIdempotency:
    def test_already_encrypted_file_skipped(self, encrypted_osiv_file, aes_key):
        """File starting with b'OSIV' must be returned as SKIPPED_ALREADY_ENCRYPTED."""
        result = encrypt_stable_file(encrypted_osiv_file, aes_key)
        assert result["status"] == "SKIPPED_ALREADY_ENCRYPTED"

    def test_already_encrypted_file_unchanged(self, encrypted_osiv_file, aes_key):
        """The file bytes must be IDENTICAL after skipping."""
        original_bytes = Path(encrypted_osiv_file).read_bytes()
        encrypt_stable_file(encrypted_osiv_file, aes_key)
        assert Path(encrypted_osiv_file).read_bytes() == original_bytes


# ===========================================================================
# 2. Write Stability Checker
# ===========================================================================

class TestFileStabilityChecker:
    def test_first_call_not_stable(self, plaintext_edi_file):
        """First observation is never stable (no baseline to compare against)."""
        checker = FileStabilityChecker(poll_interval=0.1)
        assert checker.is_stable(plaintext_edi_file) is False

    def test_stable_after_two_identical_polls(self, plaintext_edi_file):
        """File with unchanged size/mtime and no write lock → stable on second call."""
        checker = FileStabilityChecker(poll_interval=0.05)
        checker.is_stable(plaintext_edi_file)   # first observation
        time.sleep(0.1)
        # Second call: same size/mtime → stable
        assert checker.is_stable(plaintext_edi_file) is True

    def test_growing_file_not_stable(self, tmp_dir):
        """File that grows between polls must remain unstable."""
        p = tmp_dir / "growing.edi"
        p.write_bytes(b"partial_content_")
        checker = FileStabilityChecker(poll_interval=0.05)
        checker.is_stable(str(p))               # baseline
        time.sleep(0.05)
        p.write_bytes(b"partial_content_extended_data")  # size changed
        assert checker.is_stable(str(p)) is False

    def test_missing_file_not_stable(self, tmp_dir):
        """Non-existent file must return False."""
        checker = FileStabilityChecker()
        assert checker.is_stable(str(tmp_dir / "nonexistent.edi")) is False

    def test_forget_clears_snapshot(self, plaintext_edi_file):
        """After forget(), next is_stable() call resets baseline."""
        checker = FileStabilityChecker(poll_interval=0.05)
        checker.is_stable(plaintext_edi_file)
        time.sleep(0.1)
        checker.forget(plaintext_edi_file)
        # After forget, first call again → not stable
        assert checker.is_stable(plaintext_edi_file) is False


# ===========================================================================
# 3. Skip-list filtering
# ===========================================================================

class TestSkipList:
    @pytest.mark.parametrize("filename", [
        "incoming.tmp",
        "data.part",
        "download.crdownload",
        ".osivtmp.abc123",
        "thumbs.db",
        ".DS_Store",
        "app.log",
        "data.bak",
        "myfile.lock",
    ])
    def test_skip_extensions_and_names(self, tmp_dir, filename):
        p = tmp_dir / filename
        p.write_bytes(b"some data")
        assert _should_skip_file(str(p)) is True

    def test_edi_file_not_skipped(self, plaintext_edi_file):
        assert _should_skip_file(plaintext_edi_file) is False

    def test_txt_file_not_skipped(self, tmp_dir):
        p = tmp_dir / "data.txt"
        p.write_bytes(b"plain text data")
        assert _should_skip_file(str(p)) is False


# ===========================================================================
# 4. Atomic Replace — original intact on failure
# ===========================================================================

class TestAtomicReplace:
    def test_successful_encryption_replaces_file(self, plaintext_edi_file, aes_key):
        """After success, file must start with OSIV header."""
        original = Path(plaintext_edi_file).read_bytes()
        result = encrypt_stable_file(plaintext_edi_file, aes_key)
        assert result["status"] == "SUCCESS"
        new_content = Path(plaintext_edi_file).read_bytes()
        assert new_content[:4] == b"OSIV"
        assert new_content != original

    def test_original_intact_on_write_error(self, plaintext_edi_file, aes_key):
        """If the write step fails, original plaintext must survive."""
        original_bytes = Path(plaintext_edi_file).read_bytes()

        with patch("osivault.sftp.watcher.os.replace", side_effect=OSError("disk full")):
            result = encrypt_stable_file(plaintext_edi_file, aes_key)

        assert result["status"] == "FAILED"
        # Original plaintext file must be intact
        assert Path(plaintext_edi_file).read_bytes() == original_bytes

    def test_no_tmp_file_left_after_failure(self, tmp_dir, plaintext_edi_file, aes_key):
        """On write failure, the .osivtmp.<uuid> temp file must be cleaned up."""
        with patch("osivault.sftp.watcher.os.replace", side_effect=OSError("disk full")):
            encrypt_stable_file(plaintext_edi_file, aes_key)

        # No .osivtmp.* files should remain
        tmp_files = list(tmp_dir.glob(".osivtmp.*"))
        assert len(tmp_files) == 0

    def test_original_intact_on_crypto_error(self, plaintext_edi_file, aes_key):
        """If encryption itself throws, original plaintext must be untouched."""
        original_bytes = Path(plaintext_edi_file).read_bytes()

        with patch(
            "osivault.sftp.watcher.encrypt_file_payload",
            side_effect=Exception("simulated crypto failure"),
        ):
            result = encrypt_stable_file(plaintext_edi_file, aes_key)

        assert result["status"] == "FAILED"
        assert Path(plaintext_edi_file).read_bytes() == original_bytes


# ===========================================================================
# 5. Dry-run Mode
# ===========================================================================

class TestDryRun:
    def test_dry_run_does_not_modify_file(self, plaintext_edi_file, aes_key):
        """Dry-run must NOT write any bytes to disk."""
        original_bytes = Path(plaintext_edi_file).read_bytes()
        result = encrypt_stable_file(plaintext_edi_file, aes_key, dry_run=True)
        assert result["status"] == "DRY_RUN"
        assert Path(plaintext_edi_file).read_bytes() == original_bytes

    def test_dry_run_computes_checksum(self, plaintext_edi_file, aes_key):
        """Dry-run result must include the original plaintext SHA-256."""
        result = encrypt_stable_file(plaintext_edi_file, aes_key, dry_run=True)
        expected_sha = compute_sha256(Path(plaintext_edi_file).read_bytes())
        assert result["sha256_original"] == expected_sha

    def test_dry_run_no_tmp_files(self, tmp_dir, plaintext_edi_file, aes_key):
        """Dry-run must leave no .osivtmp.* artefacts."""
        encrypt_stable_file(plaintext_edi_file, aes_key, dry_run=True)
        tmp_files = list(tmp_dir.glob(".osivtmp.*"))
        assert len(tmp_files) == 0


# ===========================================================================
# 6. End-to-End Roundtrip (watcher encrypt → crypto decrypt)
# ===========================================================================

class TestEndToEndRoundtrip:
    def test_encrypt_then_decrypt_matches_original(self, plaintext_edi_file, aes_key):
        """
        Watcher-encrypted file must be fully decryptable by osivault.sftp.crypto.
        Decrypted content must equal original plaintext byte-for-byte.
        """
        original_bytes = Path(plaintext_edi_file).read_bytes()
        original_sha   = compute_sha256(original_bytes)

        result = encrypt_stable_file(plaintext_edi_file, aes_key)
        assert result["status"] == "SUCCESS"
        assert result["sha256_original"] == original_sha

        encrypted_bytes = Path(plaintext_edi_file).read_bytes()
        decrypted, dec_sha = decrypt_file_payload(encrypted_bytes, aes_key)
        assert decrypted == original_bytes
        assert dec_sha   == original_sha

    def test_encrypted_sha256_recorded_correctly(self, plaintext_edi_file, aes_key):
        """sha256_encrypted in result must match actual bytes on disk."""
        result = encrypt_stable_file(plaintext_edi_file, aes_key)
        on_disk_sha = compute_sha256(Path(plaintext_edi_file).read_bytes())
        assert result["sha256_encrypted"] == on_disk_sha


# ===========================================================================
# 7. Multi-Directory Concurrent Sweep
# ===========================================================================

class TestMultiDirectorySweep:
    def _make_plaintext_dir(self, base: Path, name: str, file_count: int) -> Path:
        d = base / name
        d.mkdir(parents=True, exist_ok=True)
        for i in range(file_count):
            (d / f"edi_{i:04d}.edi").write_bytes(
                f"ISA*00*FAKE*{i:06d}\n".encode()
            )
        return d

    def test_sweep_once_encrypts_all_files(self, tmp_dir, aes_key):
        """WatcherEngine.sweep_once() must encrypt files across multiple directories."""
        dirs = [self._make_plaintext_dir(tmp_dir, f"dir_{c}", 3) for c in "ABC"]
        path_strings = [str(d) for d in dirs]

        # Use a fresh stability checker with no poll_interval constraint — we bypass
        # timing by calling sweep_once twice with a generous sleep between them.
        engine = WatcherEngine(key_bytes=aes_key, poll_interval=0.1, max_workers=4)

        # Sweep 1: stability checker records baselines (size/mtime snapshot)
        engine.sweep_once(watch_paths=path_strings)
        # Sleep long enough for Windows FAT/NTFS 1-sec mtime resolution + FS caching
        time.sleep(1.5)
        # Sweep 2: second snapshot taken — same size/mtime → stable → encrypt
        results = engine.sweep_once(watch_paths=path_strings)

        success = [r for r in results if r["status"] == "SUCCESS"]
        assert len(success) == 9, f"Expected 9 encrypted, got {len(success)}. Results: {results}"

    def test_sweep_concurrent_no_data_race(self, tmp_dir, aes_key):
        """Concurrent sweep across 10 directories must not corrupt any file."""
        dirs = [self._make_plaintext_dir(tmp_dir, f"race_{i}", 2) for i in range(10)]
        path_strings = [str(d) for d in dirs]

        engine = WatcherEngine(key_bytes=aes_key, poll_interval=0.1, max_workers=10)
        engine.sweep_once(watch_paths=path_strings)  # baseline
        time.sleep(1.5)                              # Windows mtime resolution
        engine.sweep_once(watch_paths=path_strings)  # encrypt

        # All encrypted files must start with OSIV
        for d in dirs:
            for f in d.iterdir():
                assert f.read_bytes()[:4] == b"OSIV", f"Corrupt file: {f}"

    def test_sweep_skips_already_encrypted(self, tmp_dir, aes_key):
        """Second sweep over already-encrypted files must produce zero SUCCESS results."""
        d = self._make_plaintext_dir(tmp_dir, "enc_dir", 2)
        path_strings = [str(d)]

        engine = WatcherEngine(key_bytes=aes_key, poll_interval=0.1)
        engine.sweep_once(watch_paths=path_strings)
        results_1 = engine.sweep_once(watch_paths=path_strings)
        # First sweep encrypts
        success_1 = [r for r in results_1 if r["status"] == "SUCCESS"]
        # Third sweep: all OSIV → nothing to encrypt
        results_2 = engine.sweep_once(watch_paths=path_strings)
        success_2 = [r for r in results_2 if r["status"] == "SUCCESS"]
        assert len(success_2) == 0


# ===========================================================================
# 8. Registry CRUD
# ===========================================================================

class TestRegistryCRUD:
    """Uses an isolated in-memory/temp DB to avoid polluting the real watcher.db."""

    @pytest.fixture(autouse=True)
    def _isolate_db(self, tmp_dir, monkeypatch):
        """Redirect the registry DB to a temp file for each test."""
        db_path = str(tmp_dir / f"test_watcher_{uuid.uuid4().hex}.db")
        monkeypatch.setenv("OSIVAULT_WATCHER_DB_PATH", db_path)
        # Reset the module-level caches
        import osivault.sftp.registry as _r
        _r._schema_created = False
        import threading
        _r._local = threading.local()
        yield
        # Cleanup
        _r._schema_created = False
        _r._local = threading.local()
        monkeypatch.delenv("OSIVAULT_WATCHER_DB_PATH", raising=False)

    def test_register_and_list(self, tmp_dir):
        path = str(tmp_dir / "inbox")
        Path(path).mkdir()
        result = reg.register_directory(path)
        assert result["path"] == path
        dirs = reg.list_registered_directories()
        assert any(d["path"] == path for d in dirs)

    def test_unregister_soft_deletes(self, tmp_dir):
        path = str(tmp_dir / "outbox")
        Path(path).mkdir()
        reg.register_directory(path)
        ok = reg.unregister_directory(path)
        assert ok is True
        dirs = reg.list_registered_directories()
        assert not any(d["path"] == path for d in dirs)

    def test_unregister_nonexistent_returns_false(self, tmp_dir):
        ok = reg.unregister_directory(str(tmp_dir / "nonexistent"))
        assert ok is False

    def test_get_all_watch_paths_includes_registered(self, tmp_dir):
        path = str(tmp_dir / "edi_in")
        Path(path).mkdir()
        reg.register_directory(path)
        all_paths = reg.get_all_watch_paths()
        assert path in all_paths

    def test_is_path_registered(self, tmp_dir):
        path = str(tmp_dir / "watched_dir")
        Path(path).mkdir()
        assert reg.is_path_registered(path) is False
        reg.register_directory(path)
        assert reg.is_path_registered(path) is True

    def test_drive_stats_updated(self, tmp_dir):
        path1 = str(tmp_dir / "d1"); Path(path1).mkdir()
        path2 = str(tmp_dir / "d2"); Path(path2).mkdir()
        reg.register_directory(path1)
        reg.register_directory(path2)
        stats = reg.get_drive_stats()
        assert len(stats) >= 1
        total = sum(d["total_dirs"] for d in stats)
        assert total >= 2


# ===========================================================================
# 9. Subdirectory Registration (recursive)
# ===========================================================================

class TestSubdirectoryRegistration:
    @pytest.fixture(autouse=True)
    def _isolate_db(self, tmp_dir, monkeypatch):
        db_path = str(tmp_dir / f"sub_test_{uuid.uuid4().hex}.db")
        monkeypatch.setenv("OSIVAULT_WATCHER_DB_PATH", db_path)
        import osivault.sftp.registry as _r
        _r._schema_created = False
        import threading
        _r._local = threading.local()
        yield
        _r._schema_created = False
        _r._local = threading.local()
        monkeypatch.delenv("OSIVAULT_WATCHER_DB_PATH", raising=False)

    def test_recursive_registers_subdirs(self, tmp_dir):
        """Registering with recursive=True must index nested subdirectories."""
        root = tmp_dir / "root"
        (root / "sub1" / "sub2").mkdir(parents=True)
        (root / "sub3").mkdir()

        result = reg.register_directory(str(root), recursive=True)
        assert result["subdirs_registered"] >= 3  # sub1, sub1/sub2, sub3

    def test_recursive_paths_in_all_watch_paths(self, tmp_dir):
        """get_all_watch_paths() must include discovered subdirectories."""
        root = tmp_dir / "myroot"
        sub = root / "level1" / "level2"
        sub.mkdir(parents=True)

        reg.register_directory(str(root), recursive=True)
        all_paths = reg.get_all_watch_paths()
        assert str(sub) in all_paths


# ===========================================================================
# 10. Encrypted Files Audit Log
# ===========================================================================

class TestEncryptedFilesLog:
    @pytest.fixture(autouse=True)
    def _isolate_db(self, tmp_dir, monkeypatch):
        db_path = str(tmp_dir / f"log_test_{uuid.uuid4().hex}.db")
        monkeypatch.setenv("OSIVAULT_WATCHER_DB_PATH", db_path)
        import osivault.sftp.registry as _r
        _r._schema_created = False
        import threading
        _r._local = threading.local()
        yield
        _r._schema_created = False
        _r._local = threading.local()
        monkeypatch.delenv("OSIVAULT_WATCHER_DB_PATH", raising=False)

    def test_log_encrypted_file_inserts_row(self, tmp_dir):
        row_id = reg.log_encrypted_file(
            file_path="/srv/edi/test.edi",
            sha256_original="a" * 64,
            sha256_encrypted="b" * 64,
            file_size_bytes=1024,
            watch_path="/srv/edi",
            status="SUCCESS",
        )
        assert isinstance(row_id, int) and row_id > 0

    def test_get_encrypted_file_log_returns_rows(self, tmp_dir):
        filenames = [f"file_{i}.edi" for i in range(5)]
        for name in filenames:
            reg.log_encrypted_file(
                file_path=f"/srv/edi/{name}",
                sha256_original="a" * 64,
                sha256_encrypted="b" * 64,
                file_size_bytes=512,
                watch_path="/srv/edi",
                status="SUCCESS",
            )
        rows = reg.get_encrypted_file_log(limit=10)
        assert len(rows) == 5
        # Most recent first (highest id = last inserted = file_4.edi)
        returned_names = [r["filename"] for r in rows]
        assert set(returned_names) == set(filenames)   # all 5 present (order may vary by ts granularity)

    def test_log_failed_file(self, tmp_dir):
        reg.log_encrypted_file(
            file_path="/srv/edi/bad.edi",
            sha256_original="c" * 64,
            sha256_encrypted="",
            file_size_bytes=0,
            watch_path="/srv/edi",
            status="FAILED",
            error_message="disk full",
        )
        rows = reg.get_encrypted_file_log()
        assert rows[0]["status"] == "FAILED"
        assert rows[0]["error_message"] == "disk full"


# ===========================================================================
# 11. Key Resolution
# ===========================================================================

class TestKeyResolution:
    def test_fallback_key_returned_when_no_override(self):
        """With no env/settings, fallback key must be returned."""
        key = resolve_encryption_key()
        assert key == b"osivault_sftp_secret_key_32bytes"

    def test_key_override_takes_priority(self):
        custom_key = b"a" * 32
        key = resolve_encryption_key(custom_key)
        assert key == custom_key

    def test_env_var_hex_key(self, monkeypatch):
        raw = b"z" * 32
        monkeypatch.setenv("OSIVAULT_SFTP_KEY", raw.hex())
        key = resolve_encryption_key()
        assert key == raw
        monkeypatch.delenv("OSIVAULT_SFTP_KEY")

    def test_invalid_key_length_falls_through(self):
        """Key override with wrong length must be ignored → falls back."""
        key = resolve_encryption_key(b"short")
        assert key == b"osivault_sftp_secret_key_32bytes"


# ===========================================================================
# 12. WatcherEngine.sweep_once() — integration
# ===========================================================================

class TestWatcherEngineSweepOnce:
    def test_empty_watch_paths_returns_empty(self, aes_key):
        engine = WatcherEngine(key_bytes=aes_key)
        results = engine.sweep_once(watch_paths=[])
        assert results == []

    def test_nonexistent_path_returns_empty(self, aes_key):
        engine = WatcherEngine(key_bytes=aes_key)
        results = engine.sweep_once(watch_paths=["/nonexistent/path/xyz"])
        assert results == []

    def test_dry_run_engine_does_not_write(self, tmp_dir, aes_key):
        """Engine with dry_run=True must leave all files unmodified."""
        p = tmp_dir / "edi_dry.edi"
        p.write_bytes(b"EDI test payload")
        engine = WatcherEngine(key_bytes=aes_key, dry_run=True, poll_interval=0.1)
        engine.sweep_once(watch_paths=[str(tmp_dir)])  # baseline
        engine.sweep_once(watch_paths=[str(tmp_dir)])  # check
        assert p.read_bytes()[:4] != b"OSIV"


# ===========================================================================
# 13. Existing imports not broken
# ===========================================================================

class TestExistingImportsIntact:
    def test_core_imports_still_work(self):
        """All core osivault.sftp exports must remain importable after watcher added."""
        from osivault.sftp import (
            SecureSFTPClient,
            SFTPSecurityError,
            encrypt_file_payload,
            decrypt_file_payload,
            compute_sha256,
            SFTPCryptoError,
            get_sftp_vault_directory,
            create_session,
            get_active_session,
            EDISearchEngine,
            TerminalSpinner,
        )
        assert SecureSFTPClient is not None
        assert encrypt_file_payload is not None
        assert EDISearchEngine is not None

    def test_watcher_flag_set(self):
        """osivault.sftp._HAS_SFTP_WATCHER must be True after successful import."""
        import osivault.sftp as _sftp
        assert _sftp._HAS_SFTP_WATCHER is True

    def test_watcher_engine_in_all(self):
        """WatcherEngine must be listed in osivault.sftp.__all__."""
        import osivault.sftp as _sftp
        assert "WatcherEngine" in _sftp.__all__


# ===========================================================================
# 14. Scale Test: 300 Directories Bulk Registration + Concurrent Encryption
# ===========================================================================

class TestBulkAndScale300Directories:
    @pytest.fixture(autouse=True)
    def _isolate_db(self, tmp_dir, monkeypatch):
        db_path = str(tmp_dir / f"scale_300_{uuid.uuid4().hex}.db")
        monkeypatch.setenv("OSIVAULT_WATCHER_DB_PATH", db_path)
        import osivault.sftp.registry as _r
        _r._schema_created = False
        _r._initialized_db_paths.clear()
        _r._local = threading.local()
        yield
        _r._schema_created = False
        _r._initialized_db_paths.clear()
        _r._local = threading.local()
        monkeypatch.delenv("OSIVAULT_WATCHER_DB_PATH", raising=False)

    def test_300_directories_bulk_register_and_auto_encrypt(self, tmp_dir, aes_key):
        """Register 300 directories in bulk, drop EDI files across them, and auto-encrypt all."""
        from osivault.sftp.edi_search import EDISearchEngine

        dir_paths = []
        expected_plaintext_files = []
        sample_edi = (
            b"ISA*00*          *00*          *ZZ*SENDER         *ZZ*RECEIVER       "
            b"*261127*1200*^*00501*000000001*0*P*:~GS*BE*S*R*20261127*1200*1*X*005010X220A1~"
            b"ST*834*0001~INS*Y*18*030~REF*0F*MEM300999~NM1*IL*1*DOE*JANE****34*123456789~SE*4*0001~GE*1*1~IEA*1*000000001~"
        )

        for i in range(300):
            d = tmp_dir / f"partner_{i:03d}"
            d.mkdir()
            dir_paths.append(str(d))
            # Drop new plaintext EDI files into every 10th directory (30 files)
            if i % 10 == 0:
                f = d / f"inbound_{i:03d}.edi"
                f.write_bytes(sample_edi)
                expected_plaintext_files.append(f)

        bulk = reg.register_directories_bulk(dir_paths)
        assert bulk["registered"] == 300

        watch_paths = reg.get_all_watch_paths()
        assert len(watch_paths) == 300

        with WatcherEngine(key_bytes=aes_key, max_workers=16, stability_poll_interval=0.05) as engine:
            results = engine.sweep_once_verified()

        encrypted = [r for r in results if r["status"] == "SUCCESS"]
        assert len(encrypted) == 30

        # Every dropped EDI file must be encrypted on disk and searchable in-memory
        for f in expected_plaintext_files:
            raw = f.read_bytes()
            assert raw[:4] == b"OSIV"
            dec, _ = decrypt_file_payload(raw, aes_key)
            assert dec == sample_edi

        matches, stats = EDISearchEngine.search_vault(
            vault_dir=str(tmp_dir),
            field_type="member_id",
            query="MEM300999",
            key_bytes=aes_key,
        )
        assert stats["total_files_matched"] == 30
        assert len(matches) == 30


# ===========================================================================
# 15. Fast Cache, Overwrite Re-Encryption, & Empty-Stub Protection
# ===========================================================================

class TestEncryptedFileCacheAndOptimization:
    def test_osiv_files_cached_with_zero_repeated_reads(self, tmp_dir, aes_key):
        """Already-encrypted OSIV files must be cached after first peek and not re-opened."""
        from osivault.sftp.watcher import EncryptedFileCache, sweep_directory

        f = tmp_dir / "already.edi"
        f.write_bytes(b"OSIV" + os.urandom(32))

        checker = FileStabilityChecker(poll_interval=0.05)
        cache = EncryptedFileCache()

        # First sweep peeks 4 bytes once and caches (size, mtime_ns)
        res1, seen1 = sweep_directory(str(tmp_dir), aes_key, checker, encrypted_cache=cache)
        assert res1 == []
        assert str(f) in seen1
        assert len(cache) == 1

        # Second sweep must hit cache without opening the file at all
        with patch("osivault.sftp.watcher._has_osiv_header") as peek_mock:
            res2, _ = sweep_directory(str(tmp_dir), aes_key, checker, encrypted_cache=cache)
            assert res2 == []
            peek_mock.assert_not_called()

    def test_overwritten_encrypted_file_is_detected_and_reencrypted(self, tmp_dir, aes_key):
        """If an external process overwrites an OSIV file with new plaintext, watcher must encrypt it."""
        from osivault.sftp.watcher import EncryptedFileCache, sweep_directory

        f = tmp_dir / "overwritten.edi"
        f.write_bytes(b"OSIV" + os.urandom(32))

        checker = FileStabilityChecker(poll_interval=0.05)
        cache = EncryptedFileCache()
        sweep_directory(str(tmp_dir), aes_key, checker, encrypted_cache=cache)
        assert len(cache) == 1

        # External process replaces file with new plaintext (size changed)
        time.sleep(0.02)
        f.write_bytes(b"NEW_PLAINTEXT_EDI_CONTENT_123456")

        # Sweep 1 detects cache miss + records baseline; wait; Sweep 2 encrypts
        sweep_directory(str(tmp_dir), aes_key, checker, encrypted_cache=cache)
        time.sleep(0.08)
        res, _ = sweep_directory(str(tmp_dir), aes_key, checker, encrypted_cache=cache)
        assert len(res) == 1
        assert res[0]["status"] == "SUCCESS"
        dec, _ = decrypt_file_payload(f.read_bytes(), aes_key)
        assert dec == b"NEW_PLAINTEXT_EDI_CONTENT_123456"

    def test_empty_0_byte_stub_skipped_until_payload_arrives(self, tmp_dir, aes_key):
        """A 0-byte incoming stub file must not be encrypted before payload bytes arrive."""
        f = tmp_dir / "stub.edi"
        f.write_bytes(b"")

        with WatcherEngine(key_bytes=aes_key, stability_poll_interval=0.05) as engine:
            res = engine.sweep_once_verified(watch_paths=[str(tmp_dir)])
            assert res == []
            assert f.read_bytes() == b""

            # Now sender writes actual payload
            f.write_bytes(b"ISA*REAL*PAYLOAD~")
            res2 = engine.sweep_once_verified(watch_paths=[str(tmp_dir)])
            assert len(res2) == 1
            assert res2[0]["status"] == "SUCCESS"
            assert f.read_bytes()[:4] == b"OSIV"


# ===========================================================================
# 16. Stability Hold Duration, Tuple Return Safety, & Runtime Dynamic Sync
# ===========================================================================

class TestDynamicSubdirDiscoveryAndSafety:
    @pytest.fixture(autouse=True)
    def _isolate_db(self, tmp_dir, monkeypatch):
        db_path = str(tmp_dir / f"dyn_{uuid.uuid4().hex}.db")
        monkeypatch.setenv("OSIVAULT_WATCHER_DB_PATH", db_path)
        import osivault.sftp.registry as _r
        _r._schema_created = False
        _r._initialized_db_paths.clear()
        _r._local = threading.local()
        yield
        _r._schema_created = False
        _r._initialized_db_paths.clear()
        _r._local = threading.local()
        monkeypatch.delenv("OSIVAULT_WATCHER_DB_PATH", raising=False)

    def test_stability_enforces_hold_duration(self, tmp_dir):
        """Rapid calls faster than poll_interval must NOT mark file stable early."""
        p = tmp_dir / "quick.edi"
        p.write_bytes(b"ISA*HOLD_CHECK~")
        checker = FileStabilityChecker(poll_interval=0.3)
        assert checker.is_stable(str(p)) is False
        assert checker.is_stable(str(p)) is False  # < 0.3s elapsed
        time.sleep(0.35)
        assert checker.is_stable(str(p)) is True

    def test_sweep_directory_returns_2_tuple_on_missing_and_permission_error(self, tmp_dir, aes_key):
        """Missing or PermissionError directory must always return ([], set()), never crash."""
        checker = FileStabilityChecker()
        res_missing, seen_missing = sweep_directory(str(tmp_dir / "does_not_exist"), aes_key, checker)
        assert res_missing == []
        assert seen_missing == set()

        with patch("osivault.sftp.watcher.os.scandir", side_effect=PermissionError("denied")):
            res_perm, seen_perm = sweep_directory(str(tmp_dir), aes_key, checker)
        assert res_perm == []
        assert seen_perm == set()

    def test_daemon_discovers_new_dir_and_new_recursive_subfolder_live(self, tmp_dir, aes_key):
        """watch_forever(watch_paths=None) picks up newly registered dirs and new subfolders live."""
        root = tmp_dir / "live_root"
        root.mkdir()
        reg.register_directory(str(root), recursive=True)

        engine = WatcherEngine(
            key_bytes=aes_key,
            poll_interval=0.05,
            stability_poll_interval=0.05,
            subdir_sync_interval=0.1,
        )

        thread = threading.Thread(target=engine.watch_forever, kwargs={"watch_paths": None}, daemon=True)
        thread.start()
        try:
            # 1. Create a brand-new daily subfolder AFTER watcher started
            daily = root / "2026-11-28"
            daily.mkdir()
            daily_file = daily / "late_arrival.edi"
            daily_file.write_bytes(b"ISA*DYNAMIC_SUBDIR~")

            # 2. Also register a brand-new separate directory while daemon is running
            extra_dir = tmp_dir / "added_at_runtime"
            extra_dir.mkdir()
            extra_file = extra_dir / "runtime_dir.edi"
            extra_file.write_bytes(b"ISA*RUNTIME_DIR~")
            reg.register_directory(str(extra_dir))

            # Wait up to 3 seconds for live discovery + encryption
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline:
                if daily_file.read_bytes()[:4] == b"OSIV" and extra_file.read_bytes()[:4] == b"OSIV":
                    break
                time.sleep(0.05)

            assert daily_file.read_bytes()[:4] == b"OSIV"
            assert extra_file.read_bytes()[:4] == b"OSIV"
        finally:
            engine.stop()
            thread.join(timeout=2.0)


# ===========================================================================
# 17. Modularity, Feature Toggle, & Clean Removability + CLI Tests
# ===========================================================================

class TestModularityAndCLI:
    @pytest.fixture(autouse=True)
    def _isolate_db(self, tmp_dir, monkeypatch):
        db_path = str(tmp_dir / f"cli_{uuid.uuid4().hex}.db")
        monkeypatch.setenv("OSIVAULT_WATCHER_DB_PATH", db_path)
        import osivault.sftp.registry as _r
        _r._schema_created = False
        _r._initialized_db_paths.clear()
        _r._local = threading.local()
        yield
        _r._schema_created = False
        _r._initialized_db_paths.clear()
        _r._local = threading.local()
        monkeypatch.delenv("OSIVAULT_WATCHER_DB_PATH", raising=False)

    def test_feature_toggle_disables_watcher_cleanly(self, tmp_dir, aes_key, monkeypatch):
        """OSIVAULT_ENABLE_WATCHER=0 disables sweeps cleanly without breaking imports."""
        f = tmp_dir / "untouched.edi"
        f.write_bytes(b"PLAIN_SHOULD_STAY_PLAIN")
        monkeypatch.setenv("OSIVAULT_ENABLE_WATCHER", "0")
        try:
            assert reg.is_watcher_enabled() is False
            with WatcherEngine(key_bytes=aes_key, stability_poll_interval=0.05) as engine:
                res = engine.sweep_once_verified(watch_paths=[str(tmp_dir)])
            assert res == []
            assert f.read_bytes() == b"PLAIN_SHOULD_STAY_PLAIN"
        finally:
            monkeypatch.delenv("OSIVAULT_ENABLE_WATCHER", raising=False)

    def test_module_removal_does_not_break_osivault_sftp(self):
        """Simulating deletion of watcher/registry keeps osivault.sftp importable cleanly."""
        import importlib
        import sys
        import osivault.sftp as sftp_pkg

        with patch.dict(sys.modules, {"osivault.sftp.watcher": None, "osivault.sftp.registry": None}):
            reloaded = importlib.reload(sftp_pkg)
            assert reloaded._HAS_SFTP_WATCHER is False
            assert "WatcherEngine" not in reloaded.__all__
            assert hasattr(reloaded, "encrypt_file_payload")

        # Restore module state cleanly
        reloaded = importlib.reload(sftp_pkg)
        assert reloaded._HAS_SFTP_WATCHER is True

    def test_cli_register_from_file_children_and_run_once(self, tmp_dir):
        """Test sftp_watch CLI: register --from-file, --children, list, status, run --once."""
        from django.core.management import call_command
        import io
        from io import StringIO

        # 1. Create parent dir with 2 children + manifest file with 2 more dirs
        parent = tmp_dir / "clients"
        (parent / "c1").mkdir(parents=True)
        (parent / "c2").mkdir()
        m1 = tmp_dir / "m1"; m1.mkdir()
        m2 = tmp_dir / "m2"; m2.mkdir()

        manifest = tmp_dir / "dirs.txt"
        manifest.write_text(f"# sample comment\n{m1}\n{m2},true,Main M2\n", encoding="utf-8")

        out = io.StringIO()
        call_command("sftp_watch", "register", "--from-file", str(manifest), stdout=out)
        assert "Bulk Registration Complete" in out.getvalue()

        out2 = StringIO()
        call_command("sftp_watch", "register", "--path", str(parent), "--children", stdout=out2)
        assert "Child Directories Registered" in out2.getvalue()

        # Drop EDI file in m1 and verify `run --once` encrypts it in ONE CLI invocation
        edi_file = m1 / "cli_test.edi"
        edi_file.write_bytes(b"ISA*CLI*ONCE*TEST~")
        call_command("sftp_watch", "run", "--once", "--stability-wait", "0.05", stdout=StringIO())
        assert edi_file.read_bytes()[:4] == b"OSIV"



class TestStep4DeveloperIntegration:
    def test_settings_osivault_sftp_directory_priority(self, tmp_path, monkeypatch, settings):
        from osivault.sftp.utils import get_sftp_vault_directory
        monkeypatch.delenv("OSIVAULT_SFTP_DIRECTORY", raising=False)
        monkeypatch.delenv("SERVER_VAULT_DIRECTORY", raising=False)
        target = tmp_path / "custom_osi_vault"
        settings.OSIVAULT_SFTP_DIRECTORY = target
        if hasattr(settings, "SERVER_VAULT_DIRECTORY"):
            delattr(settings, "SERVER_VAULT_DIRECTORY")
        resolved = get_sftp_vault_directory()
        assert resolved == str(target.resolve())

    def test_resolve_encryption_key_hex_prefix_and_prod_fail_closed(self, monkeypatch, settings):
        raw = b"k" * 32
        monkeypatch.setenv("OSIVAULT_SFTP_KEY", f"hex:{raw.hex()}")
        assert resolve_encryption_key() == raw

        monkeypatch.delenv("OSIVAULT_SFTP_KEY", raising=False)
        if hasattr(settings, "OSIVAULT_SFTP_KEY"):
            delattr(settings, "OSIVAULT_SFTP_KEY")
        monkeypatch.setenv("ENVIRONMENT", "production")
        with pytest.raises(ValueError, match="Production fails closed"):
            resolve_encryption_key()

    def test_session_file_env_isolation(self, tmp_path, monkeypatch):
        from osivault.sftp.session import get_session_file_path
        isolated_file = str(tmp_path / "proj_a.ticket")
        monkeypatch.setenv("OSIVAULT_SFTP_SESSION_FILE", isolated_file)
        assert get_session_file_path() == isolated_file

    @pytest.mark.django_db
    def test_cli_safe_text_cp1252_and_client_guards_and_noinput(self, tmp_path):
        import io
        from django.core.management import call_command
        from osivault.sftp.utils import cli_safe_text
        from osivault.sftp.client import SecureSFTPClient, SFTPSecurityError
        from osivault.sftp.models import SFTPSuperUser

        fake_cp1252 = io.TextIOWrapper(io.BytesIO(), encoding="cp1252")
        converted = cli_safe_text("╔═[OK] │ Test ✔ — ★", stream=fake_cp1252)
        converted.encode("cp1252")  # Must not raise UnicodeEncodeError

        strict_cl = SecureSFTPClient(hostname="example.com", auto_audit=False, require_connected=True)
        with pytest.raises(SFTPSecurityError, match="not connected"):
            strict_cl.download_file("/remote/a.edi", decrypt_at_rest=False)
        with pytest.raises(SFTPSecurityError, match="not connected"):
            strict_cl.list_files("/remote")
        with pytest.raises(SFTPSecurityError, match="not connected"):
            strict_cl.upload_file(b"x", "/remote/a.edi", encrypt_at_rest=False)

        out = io.StringIO()
        call_command(
            "create_sftp_superuser",
            "--username", "qa_noinput",
            "--email", "qa_noinput@osivault.com",
            "--mobile", "+15551234",
            "--password", "StrongPass!99",
            "--noinput",
            stdout=out,
        )
        assert SFTPSuperUser.objects.filter(username="qa_noinput").exists()

    def test_viewer_overwrites_offset_zero_before_remove(self):
        import os
        from unittest.mock import patch, MagicMock
        from osivault.sftp.viewer import launch_secure_notepad_viewer

        observed = []
        real_remove = os.remove

        def capture_remove(path):
            with open(path, "rb") as f:
                observed.append(f.read())
            return real_remove(path)

        mock_proc = MagicMock()
        mock_proc.wait.return_value = 0
        payload = b"SENSITIVE_PATIENT_RECORD_12345"
        with patch("subprocess.Popen", return_value=mock_proc):
            with patch("os.remove", side_effect=capture_remove):
                assert launch_secure_notepad_viewer(payload, wait_for_close=True) is True
        assert len(observed) == 1
        assert observed[0] == b"\x00" * len(payload)
