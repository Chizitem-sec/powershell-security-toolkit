<#
.SYNOPSIS
    Configures Windows Security Audit Policy to enable logging of account
    management events, logon events, and other security-relevant activities.
    Without proper audit policy enabled, Windows will not generate the Security
    Event Log entries that OSSEC and other SIEM tools rely on for detection.

.NOTES
    Author        : Chizitem Ibeneme
    Version       : 1.0
    Last Modified : 2026-03-28

.TESTED ON
    Systems Tested  : Windows 11 24H2 (Build 26100)
    PowerShell Ver. : 5.1+

.USE CASE
    Used in the OSSEC HIDS lab when user account creation (net user hacked /add)
    was not appearing in Windows Event Viewer Security log. Root cause was that
    Windows 11's default audit policy does not log Account Management events.
    Enabling auditing via auditpol caused Event ID 4720 to be generated on
    account creation, which OSSEC then detected and surfaced as a Level 8 alert.

    Also configures logon/logoff and policy change auditing for broader coverage.

.USAGE
    Run as Administrator in CMD or PowerShell:
    PS C:\> .\Configure-AuditPolicy.ps1

    Or run individual auditpol commands directly from CMD as Administrator.
#>


# =============================================================================
# ENABLE Account Management auditing
# This is the critical setting that enables Event IDs:
#   4720 — A user account was created
#   4722 — A user account was enabled
#   4726 — A user account was deleted
#   4732 — A member was added to a security-enabled local group
#   4740 — A user account was locked out
# Without this, OSSEC will never see new user creation events from Windows.
# =============================================================================
Write-Host "[*] Enabling Account Management auditing..." -ForegroundColor Cyan

auditpol /set /category:"Account Management" /success:enable /failure:enable

Write-Host "[+] Account Management auditing enabled (Success + Failure)." -ForegroundColor Green


# =============================================================================
# ENABLE Logon/Logoff auditing
# Generates Event IDs:
#   4624 — An account was successfully logged on
#   4625 — An account failed to log on (brute force detection)
#   4634 — An account was logged off
# OSSEC monitors these for session tracking and brute force detection.
# =============================================================================
Write-Host "[*] Enabling Logon/Logoff auditing..." -ForegroundColor Cyan

auditpol /set /category:"Logon/Logoff" /success:enable /failure:enable

Write-Host "[+] Logon/Logoff auditing enabled." -ForegroundColor Green


# =============================================================================
# ENABLE Policy Change auditing
# Generates events when audit policy itself is modified, or when
# system-level security settings are changed.
# Useful for detecting tampering with the audit configuration.
# =============================================================================
Write-Host "[*] Enabling Policy Change auditing..." -ForegroundColor Cyan

auditpol /set /category:"Policy Change" /success:enable /failure:enable

Write-Host "[+] Policy Change auditing enabled." -ForegroundColor Green


# =============================================================================
# ENABLE Privilege Use auditing
# Generates events when sensitive privileges are exercised,
# such as debug privileges or backup/restore operations.
# =============================================================================
Write-Host "[*] Enabling Privilege Use auditing..." -ForegroundColor Cyan

auditpol /set /category:"Privilege Use" /success:enable /failure:enable

Write-Host "[+] Privilege Use auditing enabled." -ForegroundColor Green


# =============================================================================
# ENABLE System auditing
# Generates events for system-level changes including service state changes
# (Event ID 7040 — RDP startup type change) and security subsystem events.
# =============================================================================
Write-Host "[*] Enabling System auditing..." -ForegroundColor Cyan

auditpol /set /category:"System" /success:enable /failure:enable

Write-Host "[+] System auditing enabled." -ForegroundColor Green


# =============================================================================
# VIEW current audit policy configuration
# Use this to verify settings were applied correctly.
# =============================================================================
Write-Host "`n[*] Current audit policy:" -ForegroundColor Cyan
auditpol /get /category:*


# =============================================================================
# ALTERNATIVE — Enable via Group Policy Editor (GUI method)
# Navigate to:
#   gpedit.msc
#   → Computer Configuration
#   → Windows Settings
#   → Security Settings
#   → Local Policies
#   → Audit Policy
# Enable "Audit Account Management" for Success and Failure.
# This achieves the same result as the auditpol commands above.
# =============================================================================
