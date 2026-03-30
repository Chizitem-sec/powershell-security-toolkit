<#
.SYNOPSIS
    Toggles guest account Administrators group membership (add vs remove)
    on the local system. Set the control variable to harden or simulate
    privilege escalation in a lab context.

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

.USE CASE
    Security hardening: ensures the built-in Guest account is not a member
    of the local Administrators group, which is a common misconfiguration
    that allows unauthenticated lateral movement and privilege escalation.
    Set $AddGuestToAdminGroup = $False to harden. $True to simulate the
    misconfiguration in a controlled lab environment.

.USAGE
    Set $AddGuestToAdminGroup = $False to secure the system.
    Run as Administrator:
    PS C:\> .\Toggle-GuestAccount.ps1
#>

# Control variable — set to $True to ADD guest to Admins (lab/test only)
#                  — set to $False to REMOVE guest from Admins (hardening)
$AddGuestToAdminGroup = $False

# Local group and account names to operate on
$LocalAdminGroup = "Administrators"
$GuestAccount    = "Guest"


# =============================================================================
# FUNCTION — Add Guest to Administrators group
# Checks for existing membership first to avoid duplicate entry errors.
# =============================================================================
function Add-GuestToAdminGroup {
    if (-not (Get-LocalGroupMember -Group $LocalAdminGroup -Member $GuestAccount -ErrorAction SilentlyContinue)) {
        Add-LocalGroupMember -Group $LocalAdminGroup -Member $GuestAccount
        Write-Output "[+] Guest account has been added to the Administrators group."
    } else {
        Write-Output "[!] Guest account is already a member of the Administrators group."
    }
}


# =============================================================================
# FUNCTION — Remove Guest from Administrators group
# Checks for membership before attempting removal to avoid errors.
# =============================================================================
function Remove-GuestFromAdminGroup {
    if (Get-LocalGroupMember -Group $LocalAdminGroup -Member $GuestAccount -ErrorAction SilentlyContinue) {
        Remove-LocalGroupMember -Group $LocalAdminGroup -Member $GuestAccount
        Write-Output "[+] Guest account has been removed from the Administrators group."
    } else {
        Write-Output "[!] Guest account is not a member of the Administrators group."
    }
}


# =============================================================================
# MAIN — Execute based on control variable
# =============================================================================
if ($AddGuestToAdminGroup -eq $True) {
    Write-Host "[*] Adding Guest to Administrators group..." -ForegroundColor Yellow
    Add-GuestToAdminGroup
} else {
    Write-Host "[*] Removing Guest from Administrators group (hardening)..." -ForegroundColor Cyan
    Remove-GuestFromAdminGroup
}
