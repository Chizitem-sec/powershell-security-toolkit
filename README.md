# powershell-security-toolkit

A personal PowerShell reference library built from real lab work. Scripts are grouped by function, so I can pull exactly what I need without digging through lab-specific repos. Every script is fully commented with use cases, known gotchas, and inline explanations.

---

## Structure

```
powershell-security-toolkit/
│
├── 01-defender-antivirus/
│   └── Disable-DefenderProtections.ps1     # Disable real-time protection, IOAV, script scanning, add exclusions
│
├── 02-file-transfer/
│   └── Download-File.ps1                   # curl, certutil, and Invoke-WebRequest download methods with verification
│
├── 03-user-account-management/
│   ├── Toggle-GuestAccount.ps1             # Add/remove Guest account from local Administrators group
│   └── Manage-LocalUsers.ps1               # Create, list, disable, and delete local user accounts
│
├── 04-network-and-rdp/
│   └── Manage-RDP-and-Network.ps1          # Enable/disable RDP via registry, firewall rules, connectivity tools
│
├── 05-audit-policy/
│   └── Configure-AuditPolicy.ps1           # Enable Windows Security audit logging via auditpol
│
├── 06-registry-operations/
│   ├── Toggle-CipherSuites.ps1             # Switch between secure and insecure TLS cipher suite lists
│   └── Toggle-Protocols.ps1                # Enable/disable SSL 2.0, SSL 3.0, TLS 1.0, TLS 1.1, TLS 1.2
│
├── 07-system-recon/
│   └── System-Recon.ps1                    # Identity, OS version, local users, running processes, services
│
└── 08-application-management/
    └── Uninstall-Wireshark.ps1             # Silent uninstall of Wireshark via NSIS /S flag
```

---

## Quick Reference

| Script | One-line summary |
|--------|-----------------|
| `Disable-DefenderProtections.ps1` | Turn off Defender for lab payload testing |
| `Download-File.ps1` | Three methods to download files from a remote host via CLI |
| `Toggle-GuestAccount.ps1` | Add or remove Guest from local Administrators group |
| `Manage-LocalUsers.ps1` | Full local account lifecycle — create, modify, delete |
| `Manage-RDP-and-Network.ps1` | Enable RDP, open port 3389, test connectivity |
| `Configure-AuditPolicy.ps1` | Enable Windows Security Event logging (required for OSSEC/SIEM) |
| `Toggle-CipherSuites.ps1` | Set secure or insecure TLS cipher suite order via registry |
| `Toggle-Protocols.ps1` | Disable deprecated protocols (SSL 2/3, TLS 1.0/1.1) via SCHANNEL |
| `System-Recon.ps1` | Post-access recon — who am I, what's running, what users exist |
| `Uninstall-Wireshark.ps1` | Silently remove Wireshark as a remediation action |

---

## Usage

All scripts must be run as **Administrator**. If execution policy blocks them:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```

Then run the script:

```powershell
.\ScriptName.ps1
```

Most scripts have a **control variable at the top** (e.g. `$makeSecure`, `$secureEnvironment`, `$AddGuestToAdminGroup`) — set it before running to control the behavior without editing the script logic.

## Requirements

- Windows 10 / 11 or Windows Server 2016+
- PowerShell 5.1 or later
- Administrator privileges for most scripts

---

*Part of my cybersecurity home lab portfolio — built from hands-on work across OSSEC HIDS deployment, Metasploit post-exploitation simulation, and Windows security hardening.*
