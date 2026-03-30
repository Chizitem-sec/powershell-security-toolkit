<#
.SYNOPSIS
    Disables Windows Defender real-time protection, IOAV scanning, script
    scanning, and adds folder/extension exclusions. Intended for use in
    controlled lab environments when executing known-safe test payloads
    that Defender would otherwise quarantine or zero out mid-transfer.

.NOTES
    Author        : Chizitem Ibeneme
    Version       : 1.0
    Last Modified : 2026-03-28

.TESTED ON
    Systems Tested  : Windows 11 24H2 (Build 26100)
    PowerShell Ver. : 5.1+

.USE CASE
    Used in the OSSEC HIDS lab to prevent Defender from blocking a
    Meterpreter reverse TCP payload (payload2.exe) during a controlled
    attack simulation against a monitored Windows 11 endpoint.

    Root issue: Defender's IOAV protection was silently zeroing out
    the exe file during download — curl returned 335 bytes instead of
    7680, making the payload appear corrupted. Disabling IOAV resolved
    this and allowed the full file to land intact in %TEMP%.

.WARNING
    ONLY run this in isolated lab or test environments.
    Never disable Defender on production or internet-facing machines.

.USAGE
    Run as Administrator:
    PS C:\> .\Disable-DefenderProtections.ps1
#>

# --- Disable real-time monitoring ---
# Prevents Defender from scanning files as they are accessed or executed.
# Without this, payload.exe is flagged and quarantined on execution.
Set-MpPreference -DisableRealtimeMonitoring $true
Write-Host "[+] Real-time monitoring disabled." -ForegroundColor Green

# --- Disable IOAV protection (Interface for On-Access Virus scanning) ---
# IOAV scans files downloaded from the internet at the point of download.
# This was the root cause of the zeroed-file issue in the OSSEC lab:
# Defender intercepted the curl transfer and replaced the file contents
# with zeros, producing a 335-byte stub instead of the expected 7680-byte exe.
Set-MpPreference -DisableIOAVProtection $true
Write-Host "[+] IOAV (download scanning) protection disabled." -ForegroundColor Green

# --- Disable script scanning ---
# Prevents Defender from scanning PowerShell and other script content
# before execution. Useful when running custom PS1 scripts in test environments.
Set-MpPreference -DisableScriptScanning $true
Write-Host "[+] Script scanning disabled." -ForegroundColor Green

# --- Disable cloud-delivered protection ---
# Stops Defender from sending file samples to Microsoft cloud for analysis.
# Prevents real-time signature updates from flagging lab payloads mid-session.
Set-MpPreference -MAPSReporting Disabled
Write-Host "[+] Cloud-delivered protection disabled." -ForegroundColor Green

# --- Add folder and extension exclusions ---
# Tells Defender to skip scanning specific directories and file types entirely.
# Files dropped in excluded paths will not be quarantined regardless of content.
Add-MpPreference -ExclusionPath "C:\Users\$env:USERNAME\Desktop"
Add-MpPreference -ExclusionPath $env:TEMP
Add-MpPreference -ExclusionExtension "exe"
Write-Host "[+] Exclusions added: Desktop, TEMP folder, and .exe extension." -ForegroundColor Green

Write-Host "`n[!] All Defender protections disabled. Re-enable after testing." -ForegroundColor Yellow
