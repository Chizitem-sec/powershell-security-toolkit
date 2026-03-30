<#
.SYNOPSIS
    Common local user account management commands used in lab environments.
    Covers creating, listing, and removing local user accounts via both
    net.exe (CMD-style) and PowerShell native cmdlets.

.NOTES
    Author        : Chizitem Ibeneme
    Version       : 1.0
    Last Modified : 2026-03-28

.TESTED ON
    Systems Tested  : Windows 11 24H2 (Build 26100)
    PowerShell Ver. : 5.1+

.USE CASE
    Used in the OSSEC HIDS lab to simulate a backdoor account creation
    as part of post-exploitation activity via a Meterpreter shell session.
    The `net user hacked /add` command triggered Windows Security Event ID
    4720 (A user account was created), which OSSEC detected and surfaced
    as a Level 8 alert (Rule 18101) in the Web UI.

    Also used for general local account administration and hardening tasks.

.USAGE
    Run as Administrator:
    PS C:\> .\Manage-LocalUsers.ps1
#>

# =============================================================================
# CREATE a new local user account
# Syntax: net user <username> <password> /add
# Generates Windows Security Event ID 4720 — monitored by OSSEC Rule 18101
# =============================================================================

# Create account with a password (standard)
net user hacked Password123 /add

# Create account with no password (lab shorthand — not recommended in production)
net user hacked /add


# =============================================================================
# ADD user to local Administrators group
# Generates Windows Security Event ID 4732 — monitored by OSSEC Rule 18101
# This escalates the backdoor account to full local admin privileges.
# =============================================================================
net localgroup administrators hacked /add


# =============================================================================
# LIST all local users on the system
# Useful for enumeration during recon or verifying account creation
# =============================================================================
net user

# PowerShell native equivalent — returns richer object output
Get-LocalUser | Select-Object Name, Enabled, LastLogon


# =============================================================================
# LIST members of the local Administrators group
# Useful for verifying group membership changes
# =============================================================================
net localgroup administrators

# PowerShell native equivalent
Get-LocalGroupMember -Group "Administrators"


# =============================================================================
# REMOVE a local user account
# Clean up after lab testing to restore baseline system state
# =============================================================================
net user hacked /delete

# PowerShell native equivalent
Remove-LocalUser -Name "hacked"


# =============================================================================
# DISABLE a local user account (without deleting it)
# Useful for temporarily locking out an account instead of removing it
# =============================================================================
net user hacked /active:no

# PowerShell native equivalent
Disable-LocalUser -Name "hacked"
