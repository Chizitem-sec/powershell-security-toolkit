<#
.SYNOPSIS
    System reconnaissance and information gathering commands used across lab
    environments. Covers host identification, user context, OS version, running
    processes, and active sessions. Useful immediately after gaining access to
    a Windows target to establish situational awareness.

.NOTES
    Author        : Chizitem Ibeneme
    Version       : 1.0
    Last Modified : 2026-03-28

.TESTED ON
    Systems Tested  : Windows 11 24H2 (Build 26100)
    PowerShell Ver. : 5.1+

.USE CASE
    Used in the OSSEC HIDS lab after establishing a Meterpreter session on
    the Windows 11 target (WIN-SN1Q2SPCBJ0). Running sysinfo and getuid from
    Meterpreter confirmed:
        Computer : WIN-SN1Q2SPCBJ0
        OS       : Windows 11 24H2+ (10.0 Build 26100)
        User     : WIN-SN1Q2SPCBJ0\Darkseidd

    These same commands (whoami, hostname, systeminfo) can be run natively on
    the Windows host for the same information without a Meterpreter session.

.USAGE
    Run as Administrator or standard user (most commands work either way):
    PS C:\> .\System-Recon.ps1
#>


# =============================================================================
# IDENTITY — Who am I running as?
# =============================================================================
Write-Host "`n[*] Current user identity:" -ForegroundColor Cyan

# Returns DOMAIN\Username (or HOSTNAME\Username for local accounts)
whoami

# Check if running as Administrator
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
Write-Host "Running as Administrator: $isAdmin" -ForegroundColor $(if ($isAdmin) { "Green" } else { "Yellow" })


# =============================================================================
# HOST — What machine am I on?
# =============================================================================
Write-Host "`n[*] Hostname:" -ForegroundColor Cyan
hostname

# Full system information — OS version, build, hardware, domain membership
systeminfo

# PowerShell equivalent — cleaner output for scripted use
Get-ComputerInfo | Select-Object `
    CsName,                   # Computer name
    OsName,                   # OS edition (e.g. Windows 11 Pro)
    OsVersion,                # Version string
    OsBuildNumber,            # Build number (e.g. 26100)
    CsWorkgroup,              # Workgroup or domain
    OsArchitecture            # x64


# =============================================================================
# OS VERSION — Useful for confirming patch level and exploit applicability
# =============================================================================
Write-Host "`n[*] OS version details:" -ForegroundColor Cyan

[System.Environment]::OSVersion

# Registry-based version check (most reliable for build numbers)
Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" |
    Select-Object ProductName, CurrentBuild, UBR, ReleaseId


# =============================================================================
# USERS — Who else is on this machine?
# =============================================================================
Write-Host "`n[*] Local user accounts:" -ForegroundColor Cyan

# List all local users with enabled status and last logon
Get-LocalUser | Select-Object Name, Enabled, LastLogon, Description

# List members of local Administrators group
Write-Host "`n[*] Local Administrators group members:" -ForegroundColor Cyan
Get-LocalGroupMember -Group "Administrators"


# =============================================================================
# PROCESSES — What is running?
# =============================================================================
Write-Host "`n[*] Running processes:" -ForegroundColor Cyan

# All running processes sorted by CPU
Get-Process | Sort-Object CPU -Descending | Select-Object -First 20 Name, Id, CPU, WorkingSet

# Check for specific suspicious process names
$suspiciousNames = @("meterpreter", "nc", "ncat", "netcat", "mimikatz", "psexec")
foreach ($name in $suspiciousNames) {
    $proc = Get-Process -Name $name -ErrorAction SilentlyContinue
    if ($proc) {
        Write-Host "[!] Suspicious process found: $name (PID: $($proc.Id))" -ForegroundColor Red
    }
}


# =============================================================================
# SERVICES — What services are installed and running?
# =============================================================================
Write-Host "`n[*] Running services:" -ForegroundColor Cyan

Get-Service | Where-Object { $_.Status -eq "Running" } |
    Select-Object DisplayName, Name, Status | Sort-Object DisplayName

# Check OSSEC agent service specifically
Get-Service -Name "OssecSvc" -ErrorAction SilentlyContinue


# =============================================================================
# ENVIRONMENT — Useful paths and variables
# =============================================================================
Write-Host "`n[*] Key environment variables:" -ForegroundColor Cyan

Write-Host "USERNAME   : $env:USERNAME"
Write-Host "COMPUTERNAME: $env:COMPUTERNAME"
Write-Host "TEMP       : $env:TEMP"
Write-Host "WINDIR     : $env:WINDIR"
Write-Host "PROGRAMFILES: $env:ProgramFiles"
Write-Host "APPDATA    : $env:APPDATA"
