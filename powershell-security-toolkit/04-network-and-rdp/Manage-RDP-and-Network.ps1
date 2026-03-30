<#
.SYNOPSIS
    Scripts for enabling, disabling, and verifying Remote Desktop Protocol (RDP)
    on Windows via registry edits and the Metasploit enable_rdp post-exploitation
    module. Also covers basic network connectivity testing and interface inspection
    used across lab environments.

.NOTES
    Author        : Chizitem Ibeneme
    Version       : 1.0
    Last Modified : 2026-03-28

.TESTED ON
    Systems Tested  : Windows 11 24H2 (Build 26100)
    PowerShell Ver. : 5.1+

.USE CASE
    Used in the OSSEC HIDS lab as part of post-exploitation simulation.
    Enabling RDP via the registry generates Windows System Event ID 7040
    (Terminal Services service startup mode changed from demand-start to
    auto-start), which OSSEC detects and surfaces as an alert in the Web UI.

    Also used for basic connectivity testing between VMs on the internal
    lab network (192.168.64.0/24) to troubleshoot agent/server communication.

.USAGE
    Run as Administrator:
    PS C:\> .\Manage-RDP-and-Network.ps1
#>


# =============================================================================
# ENABLE RDP via registry
# Sets fDenyTSConnections to 0 (allow connections).
# Generates Windows Event ID 7040 — detected by OSSEC.
# =============================================================================
Write-Host "[*] Enabling RDP via registry..." -ForegroundColor Cyan

reg add "HKLM\System\CurrentControlSet\Control\Terminal Server" `
    /v fDenyTSConnections `
    /t REG_DWORD `
    /d 0 `
    /f

Write-Host "[+] RDP enabled. Event ID 7040 should now appear in Windows System log." -ForegroundColor Green


# =============================================================================
# DISABLE RDP via registry
# Sets fDenyTSConnections to 1 (deny connections). Use this to restore baseline.
# =============================================================================
Write-Host "[*] Disabling RDP via registry..." -ForegroundColor Cyan

reg add "HKLM\System\CurrentControlSet\Control\Terminal Server" `
    /v fDenyTSConnections `
    /t REG_DWORD `
    /d 1 `
    /f

Write-Host "[+] RDP disabled." -ForegroundColor Green


# =============================================================================
# CHECK current RDP status
# Value 0 = RDP enabled | Value 1 = RDP disabled
# =============================================================================
Write-Host "[*] Current RDP status:" -ForegroundColor Cyan

$rdpStatus = Get-ItemProperty `
    -Path "HKLM:\System\CurrentControlSet\Control\Terminal Server" `
    -Name "fDenyTSConnections"

if ($rdpStatus.fDenyTSConnections -eq 0) {
    Write-Host "[+] RDP is currently ENABLED (fDenyTSConnections = 0)" -ForegroundColor Green
} else {
    Write-Host "[-] RDP is currently DISABLED (fDenyTSConnections = 1)" -ForegroundColor Yellow
}


# =============================================================================
# OPEN RDP firewall rule (port 3389)
# Required to allow inbound RDP connections through Windows Firewall.
# =============================================================================
Write-Host "[*] Adding firewall rule for RDP (port 3389)..." -ForegroundColor Cyan

netsh advfirewall firewall add rule `
    name="Remote Desktop" `
    protocol=TCP `
    dir=in `
    localport=3389 `
    action=allow

Write-Host "[+] Firewall rule added for port 3389." -ForegroundColor Green


# =============================================================================
# NETWORK CONNECTIVITY — basic tools used across both labs
# =============================================================================

# Check the machine's IP address and interfaces
ipconfig /all

# PowerShell equivalent — returns structured output
Get-NetIPAddress | Where-Object { $_.AddressFamily -eq "IPv4" } |
    Select-Object InterfaceAlias, IPAddress, PrefixLength

# Ping a target to test connectivity (used to verify Kali → Windows reachability)
# Replace with actual target IP as needed
ping 192.168.64.8

# Test a specific port (e.g. verify HTTP server is reachable before download)
Test-NetConnection -ComputerName 192.168.64.8 -Port 8080

# Check current network connections (useful for spotting reverse shell callbacks)
netstat -ano

# Display ARP table (useful for host discovery on local network)
arp -a
