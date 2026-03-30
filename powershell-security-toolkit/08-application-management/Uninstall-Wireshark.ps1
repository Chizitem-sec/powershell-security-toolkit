<#
.SYNOPSIS
    Silently uninstalls Wireshark from the local system using its bundled
    uninstaller. Checks for installation before attempting removal to avoid
    errors on systems where Wireshark is not present.

.NOTES
    Author        : Chizitem Ibeneme
    Date Created  : 2025-10-21
    Last Modified : 2025-10-21
    Version       : 1.0

.TESTED ON
    Date(s) Tested  : 2025-10-21
    Tested By       : Chizitem Ibeneme
    Systems Tested  : Windows Server 2019 Datacenter, Build 1809
    PowerShell Ver. : 5.1.17763.6189
    Wireshark Ver.  : 2.2.1 (v2.2.1-0-ga6fbd27 from master-2.2)

.USE CASE
    Security remediation: removes Wireshark from systems where packet capture
    tools are not authorized. Wireshark on a production or domain-joined machine
    represents a significant risk — it can be used to capture credentials,
    session tokens, and unencrypted traffic in plaintext.

    Can be deployed via Group Policy, SCCM, or run manually on individual hosts.
    The /S switch invokes the NSIS silent uninstall mode — no user prompts.

.USAGE
    Run as Administrator:
    PS C:\> .\Uninstall-Wireshark.ps1
#>

# =============================================================================
# CONFIGURATION — update these if targeting a different Wireshark version
# =============================================================================

# Display name (used in log output only — not used for detection logic)
$wiresharkDisplayName = "Wireshark 2.2.1 (64-bit)"

# Path to the Wireshark uninstaller executable
# Wireshark uses NSIS installer — uninstall.exe lives in the install directory
$uninstallerPath = "$env:ProgramFiles\Wireshark\uninstall.exe"

# Silent uninstall flag for NSIS-based installers
# /S tells the uninstaller to run without any GUI prompts or dialogs
$silentUninstallSwitch = "/S"


# =============================================================================
# FUNCTION — Check if Wireshark is installed
# Detection is based on the presence of the uninstaller binary.
# If the uninstall.exe does not exist, Wireshark is not installed (or was
# manually removed without using the uninstaller).
# =============================================================================
function Is-WiresharkInstalled {
    return Test-Path -Path $uninstallerPath
}


# =============================================================================
# FUNCTION — Uninstall Wireshark silently
# Calls the NSIS uninstaller with the /S flag. The process runs in the
# background — allow a few seconds for it to complete before verifying removal.
# =============================================================================
function Uninstall-Wireshark {
    if (Is-WiresharkInstalled) {
        Write-Host "[*] Wireshark detected. Starting silent uninstall..." -ForegroundColor Cyan
        & $uninstallerPath $silentUninstallSwitch

        # Brief wait for uninstaller to complete before checking result
        Start-Sleep -Seconds 5

        # Verify removal
        if (-not (Is-WiresharkInstalled)) {
            Write-Host "[+] $wiresharkDisplayName has been successfully uninstalled." -ForegroundColor Green
        } else {
            Write-Host "[!] Uninstaller ran but Wireshark may still be present. Verify manually." -ForegroundColor Yellow
        }
    } else {
        Write-Host "[-] $wiresharkDisplayName is not installed on this system." -ForegroundColor Gray
    }
}


# =============================================================================
# MAIN — Execute the uninstall
# =============================================================================
Uninstall-Wireshark
