# =============================================================================
# OSIVault SFTP Auto-Encrypt Watcher :: Bulk Directory Registration Script
# =============================================================================
# FILE:    osivault/sftp/register_dirs.ps1
# PURPOSE: Register 200-300+ server directories in a single fast SQLite transaction
#          for 24/7 auto-encryption watching.
#
# USAGE (from Backend directory containing manage.py):
#   .\..\..\osivault\sftp\register_dirs.ps1
#
# Or pass an external .txt/.csv file directly:
#   python manage.py sftp_watch register --from-file C:\path\to\all_dirs.txt --recursive
# =============================================================================

param(
    [string]$ManifestFile = ""
)

$ErrorActionPreference = "Stop"
$PYTHON = "python"
$MANAGE = "manage.py"

# =============================================================================
# [CONFIGURE] Edit the directories below (or pass -ManifestFile paths.txt).
# =============================================================================

$Directories = @(
    # --- C: Drive ---
    @{ Path = "C:\Transfers\ClientA";  Recursive = $true;  Notes = "Client A EDI Inbox"      },
    @{ Path = "C:\Transfers\ClientB";  Recursive = $true;  Notes = "Client B EDI Inbox"      },
    @{ Path = "C:\EDI\Inbound";        Recursive = $false; Notes = "Global Inbound (flat)"   },
    @{ Path = "C:\EDI\Archive";        Recursive = $true;  Notes = "EDI Archive (recursive)" },

    # --- D: Drive ---
    @{ Path = "D:\EDI\Primary";        Recursive = $true;  Notes = "D-Drive Primary EDI"     },
    @{ Path = "D:\EDI\Secondary";      Recursive = $true;  Notes = "D-Drive Secondary EDI"   },
    @{ Path = "D:\Clients\Alpha";      Recursive = $true;  Notes = "Client Alpha"            },
    @{ Path = "D:\Clients\Beta";       Recursive = $true;  Notes = "Client Beta"             },

    # --- E: Drive ---
    @{ Path = "E:\DataExchange\In";    Recursive = $true;  Notes = "E-Drive Exchange Inbound"},
    @{ Path = "E:\DataExchange\Out";   Recursive = $false; Notes = "E-Drive Exchange Outbound"}
)

# =============================================================================
# [DO NOT EDIT BELOW THIS LINE]
# =============================================================================

Write-Host ""
Write-Host ("=" * 78) -ForegroundColor Cyan
Write-Host " [OSIVAULT WATCHER] Bulk Directory Registration" -ForegroundColor Cyan
Write-Host ("=" * 78) -ForegroundColor Cyan
Write-Host ""

$tempCreated = $false
if ($ManifestFile -ne "") {
    if (-not (Test-Path $ManifestFile)) {
        Write-Host "  [ERROR] Manifest file not found: $ManifestFile" -ForegroundColor Red
        exit 1
    }
    $targetManifest = $ManifestFile
} else {
    $targetManifest = [System.IO.Path]::GetTempFileName()
    $tempCreated = $true
    $lines = foreach ($dir in $Directories) {
        $recFlag = if ($dir.Recursive) { "true" } else { "false" }
        $safeNotes = ($dir.Notes -replace '"', '""')
        """$($dir.Path)"",$recFlag,""$safeNotes"""
    }
    [System.IO.File]::WriteAllLines($targetManifest, $lines, [System.Text.UTF8Encoding]::new($false))
}

try {
    & $PYTHON $MANAGE sftp_watch register --from-file $targetManifest
    if ($LASTEXITCODE -ne 0) {
        exit $LASTEXITCODE
    }
} finally {
    if ($tempCreated -and (Test-Path $targetManifest)) {
        Remove-Item $targetManifest -Force -ErrorAction SilentlyContinue
    }
}

Write-Host " Next steps:" -ForegroundColor Yellow
Write-Host "   python manage.py sftp_watch list            (verify registrations)" -ForegroundColor White
Write-Host "   python manage.py sftp_watch run --once      (verified single sweep)" -ForegroundColor White
Write-Host "   python manage.py sftp_watch run --dry-run   (simulate without writing)" -ForegroundColor White
Write-Host "   python manage.py sftp_watch run             (start 24/7 daemon)" -ForegroundColor White
Write-Host ""
