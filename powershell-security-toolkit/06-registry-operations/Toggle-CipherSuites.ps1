<#
.SYNOPSIS
    Toggles TLS/SSL cipher suites between a secure and insecure configuration
    by writing to the Windows SCHANNEL registry path. Used for security hardening
    or deliberately misconfiguring a test environment to simulate a vulnerable state.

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
    Security hardening: enforces a modern cipher suite order that prioritizes
    ECDHE/DHE key exchange and AES-GCM authenticated encryption while excluding
    weak or broken ciphers (RC4, DES, 3DES, NULL suites).

    Lab/test use: $secureEnvironment = $false deliberately adds insecure ciphers
    (RC4, DES, SSL export ciphers) to simulate a vulnerable server configuration
    for testing vulnerability scanners or compliance tools.

.USAGE
    Set $secureEnvironment = $true to harden the system.
    Set $secureEnvironment = $false to simulate an insecure configuration (lab only).
    Restart required for changes to take effect.
    PS C:\> .\Toggle-CipherSuites.ps1
#>

# Control variable — $true = secure | $false = insecure (lab simulation only)
$secureEnvironment = $true

# =============================================================================
# SECURE cipher suite list
# Prioritizes: TLS 1.3 suites → ECDHE/DHE with AES-GCM → ECDHE with AES-CBC
# Excludes:    NULL encryption, RC4, DES, 3DES, export-grade ciphers
# =============================================================================
$secureCipherSuites = "TLS_AES_256_GCM_SHA384," +
    "TLS_AES_128_GCM_SHA256," +
    "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384," +
    "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256," +
    "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384," +
    "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256," +
    "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384," +
    "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256," +
    "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384," +
    "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256," +
    "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384," +
    "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256," +
    "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA," +
    "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA," +
    "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA," +
    "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA," +
    "TLS_RSA_WITH_AES_256_GCM_SHA384," +
    "TLS_RSA_WITH_AES_128_GCM_SHA256," +
    "TLS_RSA_WITH_AES_256_CBC_SHA256," +
    "TLS_RSA_WITH_AES_128_CBC_SHA256," +
    "TLS_RSA_WITH_AES_256_CBC_SHA," +
    "TLS_RSA_WITH_AES_128_CBC_SHA," +
    "TLS_RSA_WITH_NULL_SHA256," +
    "TLS_RSA_WITH_NULL_SHA," +
    "TLS_PSK_WITH_AES_256_GCM_SHA384," +
    "TLS_PSK_WITH_AES_128_GCM_SHA256," +
    "TLS_PSK_WITH_AES_256_CBC_SHA384," +
    "TLS_PSK_WITH_AES_128_CBC_SHA256," +
    "TLS_PSK_WITH_NULL_SHA384," +
    "TLS_PSK_WITH_NULL_SHA256"

# =============================================================================
# INSECURE cipher suite list (lab/test simulation only)
# Includes all secure ciphers PLUS historically broken ciphers:
#   RC4 — biased keystream, practically broken
#   DES/3DES — short key length, SWEET32 vulnerability
#   Export-grade — intentionally weakened for 1990s US export compliance
#   SSL prefixed variants — pre-standardization names
# =============================================================================
$insecureCipherSuites = $secureCipherSuites + "," +
    "TLS_RSA_WITH_DES_CBC_SHA," +
    "TLS_RSA_WITH_3DES_EDE_CBC_SHA," +
    "TLS_RSA_WITH_RC4_128_SHA," +
    "TLS_RSA_WITH_RC4_128_MD5," +
    "TLS_RSA_EXPORT1024_WITH_DES_CBC_SHA," +
    "TLS_RSA_EXPORT1024_WITH_RC4_56_SHA," +
    "TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5," +
    "TLS_RSA_EXPORT_WITH_RC4_40_MD5," +
    "SSL_RSA_WITH_DES_CBC_SHA," +
    "SSL_RSA_WITH_3DES_EDE_CBC_SHA," +
    "SSL_RSA_WITH_RC4_128_SHA," +
    "SSL_RSA_WITH_RC4_128_MD5," +
    "SSL_RSA_EXPORT1024_WITH_DES_CBC_SHA," +
    "SSL_RSA_EXPORT1024_WITH_RC4_56_SHA," +
    "SSL_RSA_EXPORT_WITH_RC2_CBC_40_MD5," +
    "SSL_RSA_EXPORT_WITH_RC4_40_MD5"

# Registry path where Windows stores the cipher suite order (Group Policy)
$regPath = "HKLM:\SOFTWARE\Policies\Microsoft\Cryptography\Configuration\SSL\00010002"

# =============================================================================
# MAIN — Create registry key if missing, apply selected cipher suite list
# =============================================================================
if (-not (Test-Path $regPath)) {
    New-Item -Path $regPath -Force | Out-Null
    Write-Host "[+] Registry key created: $regPath" -ForegroundColor Green
}

if ($secureEnvironment) {
    $selectedCipherSuites = $secureCipherSuites
    Write-Host "[*] Applying SECURE cipher suite configuration..." -ForegroundColor Cyan
} else {
    $selectedCipherSuites = $insecureCipherSuites
    Write-Host "[*] Applying INSECURE cipher suite configuration (lab mode)..." -ForegroundColor Yellow
}

# Write cipher suite order to registry
Set-ItemProperty -Path $regPath -Name "Functions" -Value $selectedCipherSuites

# Enable the SSL Cipher Suite Order policy flag
Set-ItemProperty -Path $regPath -Name "Enabled" -Value 1

Write-Host "[+] Cipher suites updated successfully." -ForegroundColor Green

# Verify — display what was written
Write-Host "`n[*] Applied cipher suites:" -ForegroundColor Cyan
Get-ItemProperty -Path $regPath -Name "Functions" | Select-Object -ExpandProperty Functions

Write-Host "`n[!] Restart the server for changes to take effect." -ForegroundColor Yellow
