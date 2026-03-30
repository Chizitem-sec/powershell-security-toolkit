<#
.SYNOPSIS
    Toggles cryptographic protocols (SSL 2.0, SSL 3.0, TLS 1.0, TLS 1.1, TLS 1.2)
    between enabled and disabled states by writing to the Windows SCHANNEL registry
    keys. Used for security hardening or simulating legacy/vulnerable configurations
    in a controlled test environment.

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
    Security hardening: disables SSL 2.0, SSL 3.0, TLS 1.0, and TLS 1.1
    (all deprecated and vulnerable protocols), while keeping TLS 1.2 enabled.
    This satisfies requirements from PCI-DSS, NIST SP 800-52r2, and CIS benchmarks
    that mandate disabling protocols with known vulnerabilities (POODLE, BEAST, DROWN).

    Lab/test use: $makeSecure = $false re-enables all protocols to simulate a
    legacy server configuration for vulnerability assessment or compliance testing.

.USAGE
    Set $makeSecure = $true to harden (recommended for production).
    Set $makeSecure = $false to enable all protocols (lab simulation only).
    A reboot is required for all SCHANNEL changes to take effect.
    PS C:\> .\Toggle-Protocols.ps1
#>

# Control variable — $true = harden | $false = simulate insecure config
$makeSecure = $true

# =============================================================================
# ADMIN CHECK — Script must run as Administrator to modify SCHANNEL registry
# =============================================================================
function Check-Admin {
    $identity  = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object System.Security.Principal.WindowsPrincipal($identity)
    $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
}

if (-not (Check-Admin)) {
    Write-Error "Access Denied. Please run with Administrator privileges."
    exit 1
}

Write-Host "[+] Administrator check passed." -ForegroundColor Green


# =============================================================================
# SSL 2.0 — Deprecated. Vulnerable to DROWN attack. Disable in all environments.
# Registry: HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\SSL 2.0
# =============================================================================
$serverPathSSL2 = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\SSL 2.0\Server"
$clientPathSSL2 = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\SSL 2.0\Client"

Write-Host "`n[*] Configuring SSL 2.0..." -ForegroundColor Cyan

if ($makeSecure) {
    # DISABLE SSL 2.0 — set Enabled = 0, DisabledByDefault = 1 on both server and client paths
    foreach ($path in @($serverPathSSL2, $clientPathSSL2)) {
        New-Item -Path $path -Force | Out-Null
        New-ItemProperty -Path $path -Name 'Enabled'           -Value 0 -PropertyType 'DWord' -Force | Out-Null
        New-ItemProperty -Path $path -Name 'DisabledByDefault' -Value 1 -PropertyType 'DWord' -Force | Out-Null
    }
    Write-Host "[+] SSL 2.0 DISABLED (Enabled=0, DisabledByDefault=1)" -ForegroundColor Green
} else {
    # ENABLE SSL 2.0 (lab simulation only — do not use in production)
    foreach ($path in @($serverPathSSL2, $clientPathSSL2)) {
        New-Item -Path $path -Force | Out-Null
        New-ItemProperty -Path $path -Name 'Enabled'           -Value 1 -PropertyType 'DWord' -Force | Out-Null
        New-ItemProperty -Path $path -Name 'DisabledByDefault' -Value 0 -PropertyType 'DWord' -Force | Out-Null
    }
    Write-Host "[!] SSL 2.0 ENABLED (lab mode — vulnerable configuration)" -ForegroundColor Yellow
}


# =============================================================================
# SSL 3.0 — Deprecated. Vulnerable to POODLE attack. Disable in all environments.
# =============================================================================
$serverPathSSL3 = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\SSL 3.0\Server"
$clientPathSSL3 = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\SSL 3.0\Client"

Write-Host "`n[*] Configuring SSL 3.0..." -ForegroundColor Cyan

if ($makeSecure) {
    foreach ($path in @($serverPathSSL3, $clientPathSSL3)) {
        New-Item -Path $path -Force | Out-Null
        New-ItemProperty -Path $path -Name 'Enabled'           -Value 0 -PropertyType 'DWord' -Force | Out-Null
        New-ItemProperty -Path $path -Name 'DisabledByDefault' -Value 1 -PropertyType 'DWord' -Force | Out-Null
    }
    Write-Host "[+] SSL 3.0 DISABLED" -ForegroundColor Green
} else {
    foreach ($path in @($serverPathSSL3, $clientPathSSL3)) {
        New-Item -Path $path -Force | Out-Null
        New-ItemProperty -Path $path -Name 'Enabled'           -Value 1 -PropertyType 'DWord' -Force | Out-Null
        New-ItemProperty -Path $path -Name 'DisabledByDefault' -Value 0 -PropertyType 'DWord' -Force | Out-Null
    }
    Write-Host "[!] SSL 3.0 ENABLED (lab mode — vulnerable to POODLE)" -ForegroundColor Yellow
}


# =============================================================================
# TLS 1.0 — Deprecated. Vulnerable to BEAST attack. Disable for PCI-DSS compliance.
# =============================================================================
$serverPathTLS10 = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Server"
$clientPathTLS10 = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Client"

Write-Host "`n[*] Configuring TLS 1.0..." -ForegroundColor Cyan

if ($makeSecure) {
    foreach ($path in @($serverPathTLS10, $clientPathTLS10)) {
        New-Item -Path $path -Force | Out-Null
        New-ItemProperty -Path $path -Name 'Enabled'           -Value 0 -PropertyType 'DWord' -Force | Out-Null
        New-ItemProperty -Path $path -Name 'DisabledByDefault' -Value 1 -PropertyType 'DWord' -Force | Out-Null
    }
    Write-Host "[+] TLS 1.0 DISABLED" -ForegroundColor Green
} else {
    foreach ($path in @($serverPathTLS10, $clientPathTLS10)) {
        New-Item -Path $path -Force | Out-Null
        New-ItemProperty -Path $path -Name 'Enabled'           -Value 1 -PropertyType 'DWord' -Force | Out-Null
        New-ItemProperty -Path $path -Name 'DisabledByDefault' -Value 0 -PropertyType 'DWord' -Force | Out-Null
    }
    Write-Host "[!] TLS 1.0 ENABLED (lab mode)" -ForegroundColor Yellow
}


# =============================================================================
# TLS 1.1 — Deprecated. No known critical exploits but lacks modern security
#           properties (no AEAD ciphers). Disable per NIST SP 800-52r2.
# =============================================================================
$serverPathTLS11 = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.1\Server"
$clientPathTLS11 = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.1\Client"

Write-Host "`n[*] Configuring TLS 1.1..." -ForegroundColor Cyan

if ($makeSecure) {
    foreach ($path in @($serverPathTLS11, $clientPathTLS11)) {
        New-Item -Path $path -Force | Out-Null
        New-ItemProperty -Path $path -Name 'Enabled'           -Value 0 -PropertyType 'DWord' -Force | Out-Null
        New-ItemProperty -Path $path -Name 'DisabledByDefault' -Value 1 -PropertyType 'DWord' -Force | Out-Null
    }
    Write-Host "[+] TLS 1.1 DISABLED" -ForegroundColor Green
} else {
    foreach ($path in @($serverPathTLS11, $clientPathTLS11)) {
        New-Item -Path $path -Force | Out-Null
        New-ItemProperty -Path $path -Name 'Enabled'           -Value 1 -PropertyType 'DWord' -Force | Out-Null
        New-ItemProperty -Path $path -Name 'DisabledByDefault' -Value 0 -PropertyType 'DWord' -Force | Out-Null
    }
    Write-Host "[!] TLS 1.1 ENABLED (lab mode)" -ForegroundColor Yellow
}


# =============================================================================
# TLS 1.2 — Current standard. Should always be ENABLED in both secure and
#            insecure configurations. Supports AEAD ciphers (AES-GCM) and
#            forward secrecy (ECDHE/DHE).
# =============================================================================
$serverPathTLS12 = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.2\Server"
$clientPathTLS12 = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.2\Client"

Write-Host "`n[*] Configuring TLS 1.2..." -ForegroundColor Cyan

if ($makeSecure) {
    # ENABLE TLS 1.2 — required for all modern secure configurations
    foreach ($path in @($serverPathTLS12, $clientPathTLS12)) {
        New-Item -Path $path -Force | Out-Null
        New-ItemProperty -Path $path -Name 'Enabled'           -Value 1 -PropertyType 'DWord' -Force | Out-Null
        New-ItemProperty -Path $path -Name 'DisabledByDefault' -Value 0 -PropertyType 'DWord' -Force | Out-Null
    }
    Write-Host "[+] TLS 1.2 ENABLED" -ForegroundColor Green
} else {
    # DISABLE TLS 1.2 (extreme lab scenario — simulates legacy-only server)
    foreach ($path in @($serverPathTLS12, $clientPathTLS12)) {
        New-Item -Path $path -Force | Out-Null
        New-ItemProperty -Path $path -Name 'Enabled'           -Value 0 -PropertyType 'DWord' -Force | Out-Null
        New-ItemProperty -Path $path -Name 'DisabledByDefault' -Value 1 -PropertyType 'DWord' -Force | Out-Null
    }
    Write-Host "[!] TLS 1.2 DISABLED (extreme lab mode only)" -ForegroundColor Red
}


Write-Host "`n[!] Reboot required for all SCHANNEL protocol changes to take effect." -ForegroundColor Yellow
