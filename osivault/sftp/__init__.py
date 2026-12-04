"""
osivault.sftp: Enterprise-grade encrypted SFTP file transport and storage vault module.
Provides secure SSH tunneling, host key fingerprint verification, at-rest ciphertext file encryption,
YubiKey hardware-gated file decryption, SFTP Superuser management, and automated tamper-evident audit logging.
"""

from osivault.sftp.client import (
    SecureSFTPClient,
    SFTPSecurityError,
)
from osivault.sftp.host_keys import (
    StrictHostKeyPolicy,
    HostKeyVerificationError,
    get_host_key_fingerprint,
)
from osivault.sftp.crypto import (
    encrypt_file_payload,
    decrypt_file_payload,
    generate_sftp_key,
    compute_sha256,
    SFTPCryptoError,
)
from osivault.sftp.viewer import (
    verify_yubikey_and_decrypt_file,
    launch_secure_notepad_viewer,
    launch_secure_multi_notepad_viewer,
)
from osivault.sftp.utils import (
    get_sftp_vault_directory,
)
from osivault.sftp.session import (
    create_session,
    get_active_session,
    deactivate_session,
    record_session_file_view,
)
from osivault.sftp.edi_search import (
    EDISearchEngine,
    EDIMatchRecord,
)
from osivault.sftp.terminal_anim import (
    TerminalSpinner,
    render_search_results_table,
    render_search_header,
)

# [MODULAR EXTENSION] Safe optional import: removing edi_universal.py never breaks osivault.sftp
try:
    from osivault.sftp.edi_universal import (
        EDIUniversalAnalyzer,
        UniversalMemberProfile,
        FileGapAnalysis,
        UniversalGroupReport,
        UniversalAnalysisResult,
        render_universal_analysis_report,
    )
    _HAS_EDI_UNIVERSAL = True
except ImportError:
    _HAS_EDI_UNIVERSAL = False

# [MODULAR EXTENSION] Safe optional import: watcher & registry (auto-encrypt server watcher).
# Removing watcher.py / registry.py or setting OSIVAULT_ENABLE_WATCHER=0 never breaks osivault.sftp.
_HAS_SFTP_WATCHER = False
try:
    from osivault.sftp import registry as sftp_watcher_registry
    if sftp_watcher_registry.is_watcher_enabled():
        from osivault.sftp.watcher import (
            WatcherEngine,
            FileStabilityChecker,
            EncryptedFileCache,
            encrypt_stable_file,
            sweep_directory,
            resolve_encryption_key,
            run_watcher_once,
            run_watcher_daemon,
        )
        _HAS_SFTP_WATCHER = True
except ImportError:
    pass

__all__ = [
    "SecureSFTPClient",
    "SFTPSecurityError",
    "StrictHostKeyPolicy",
    "HostKeyVerificationError",
    "get_host_key_fingerprint",
    "encrypt_file_payload",
    "decrypt_file_payload",
    "generate_sftp_key",
    "compute_sha256",
    "SFTPCryptoError",
    "verify_yubikey_and_decrypt_file",
    "launch_secure_notepad_viewer",
    "launch_secure_multi_notepad_viewer",
    "get_sftp_vault_directory",
    "create_session",
    "get_active_session",
    "deactivate_session",
    "record_session_file_view",
    "EDISearchEngine",
    "EDIMatchRecord",
    "TerminalSpinner",
    "render_search_results_table",
    "render_search_header",
]
if _HAS_EDI_UNIVERSAL:
    __all__.extend([
        "EDIUniversalAnalyzer",
        "UniversalMemberProfile",
        "FileGapAnalysis",
        "UniversalGroupReport",
        "UniversalAnalysisResult",
        "render_universal_analysis_report",
    ])

if _HAS_SFTP_WATCHER:
    __all__.extend([
        "WatcherEngine",
        "FileStabilityChecker",
        "EncryptedFileCache",
        "encrypt_stable_file",
        "sweep_directory",
        "resolve_encryption_key",
        "run_watcher_once",
        "run_watcher_daemon",
        "sftp_watcher_registry",
    ])
