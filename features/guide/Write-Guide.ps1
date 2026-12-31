#Requires -Version 7.0
<#
.SYNOPSIS
    Renders the Windows trust and install guide (INSTALL.md) and SHA256SUMS.txt
    from verified build/candidate evidence and the actual public certificate.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$Directory,

    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$Evidence
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true

function Assert-AbsoluteDirectory {
    param(
        [Parameter(Mandatory = $true)][string]$PathValue,
        [Parameter(Mandatory = $true)][string]$ParameterName
    )

    if (-not [System.IO.Path]::IsPathFullyQualified($PathValue)) {
        throw "Parameter -$ParameterName must be an absolute path. Got: '$PathValue'"
    }
    if (-not (Test-Path -LiteralPath $PathValue -PathType Container)) {
        throw "Directory for -$ParameterName does not exist: '$PathValue'"
    }
    return (Resolve-Path -LiteralPath $PathValue).Path
}

function Read-RequiredJson {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath
    )

    if (-not (Test-Path -LiteralPath $FilePath -PathType Leaf)) {
        throw "Required evidence file not found: '$FilePath'"
    }
    $raw = [System.IO.File]::ReadAllText($FilePath, [System.Text.UTF8Encoding]::new($false))
    if ([string]::IsNullOrWhiteSpace($raw)) {
        throw "Evidence file is empty: '$FilePath'"
    }
    return ($raw | ConvertFrom-Json -AsHashtable:$false)
}

function Assert-HexString {
    param(
        [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Value,
        [Parameter(Mandatory = $true)][int]$Length,
        [Parameter(Mandatory = $true)][string]$Label
    )

    if ([string]::IsNullOrWhiteSpace($Value) -or $Value -notmatch "^[0-9a-fA-F]{$Length}$") {
        throw "Invalid $Label`: expected $Length-character hex string, got '$Value'."
    }
    return $Value.ToLowerInvariant()
}

function Assert-RequiredBool {
    param(
        [Parameter(Mandatory = $true)]$Object,
        [Parameter(Mandatory = $true)][string]$PropertyName,
        [Parameter(Mandatory = $true)][string]$SourceName
    )

    $prop = $Object.PSObject.Properties[$PropertyName]
    if ($null -eq $prop -or $prop.Value -isnot [bool]) {
        throw "Missing or non-boolean property '$PropertyName' in $SourceName."
    }
    return [bool]$prop.Value
}

function Assert-RequiredString {
    param(
        [Parameter(Mandatory = $true)]$Object,
        [Parameter(Mandatory = $true)][string]$PropertyName,
        [Parameter(Mandatory = $true)][string]$SourceName,
        [switch]$AllowEmpty
    )

    $prop = $Object.PSObject.Properties[$PropertyName]
    if ($null -eq $prop -or $prop.Value -isnot [string]) {
        throw "Missing or non-string property '$PropertyName' in $SourceName."
    }
    if (-not $AllowEmpty -and [string]::IsNullOrWhiteSpace($prop.Value)) {
        throw "Property '$PropertyName' in $SourceName must not be empty."
    }
    return [string]$prop.Value
}

function Get-FileSha256Lower {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath
    )

    if (-not (Test-Path -LiteralPath $FilePath -PathType Leaf)) {
        throw "Required asset file not found: '$FilePath'"
    }
    return (Get-FileHash -LiteralPath $FilePath -Algorithm SHA256).Hash.ToLowerInvariant()
}

$dirPath = Assert-AbsoluteDirectory -PathValue $Directory -ParameterName 'Directory'
$evidencePath = Assert-AbsoluteDirectory -PathValue $Evidence -ParameterName 'Evidence'

$msiName = 'Freefall-windows-x64.msi'
$cerName = 'Freefall-Windows.cer'
$guideName = 'INSTALL.md'
$sumsName = 'SHA256SUMS.txt'

$msiPath = Join-Path $dirPath $msiName
$cerPath = Join-Path $dirPath $cerName
$guidePath = Join-Path $dirPath $guideName
$sumsPath = Join-Path $dirPath $sumsName

$buildJsonPath = Join-Path $evidencePath 'build.json'
$candidateJsonPath = Join-Path $evidencePath 'candidate.json'

$build = Read-RequiredJson -FilePath $buildJsonPath
$candidate = Read-RequiredJson -FilePath $candidateJsonPath

# Validate build.json schema
$buildCommit = Assert-RequiredString -Object $build -PropertyName 'commit' -SourceName 'build.json'
$buildVersion = Assert-RequiredString -Object $build -PropertyName 'version' -SourceName 'build.json'
$buildClientSigned = Assert-RequiredBool -Object $build -PropertyName 'clientSigned' -SourceName 'build.json'
$buildReason = Assert-RequiredString -Object $build -PropertyName 'reason' -SourceName 'build.json' -AllowEmpty
if ($null -eq $build.PSObject.Properties['bytes'] -or [long]$build.bytes -le 0) {
    throw "Invalid or missing 'bytes' in build.json."
}
$buildBytes = [long]$build.bytes
$buildMsiSha256 = Assert-HexString -Value (Assert-RequiredString -Object $build -PropertyName 'msiSha256' -SourceName 'build.json') -Length 64 -Label 'build.json msiSha256'
$buildCerSha256 = Assert-HexString -Value (Assert-RequiredString -Object $build -PropertyName 'cerSha256' -SourceName 'build.json') -Length 64 -Label 'build.json cerSha256'
$buildThumbprint = Assert-HexString -Value (Assert-RequiredString -Object $build -PropertyName 'thumbprint' -SourceName 'build.json') -Length 40 -Label 'build.json thumbprint'

# Validate candidate.json schema
$candBefore = Assert-RequiredString -Object $candidate -PropertyName 'before' -SourceName 'candidate.json'
$candAfter = Assert-RequiredString -Object $candidate -PropertyName 'after' -SourceName 'candidate.json'
$candThumbprint = Assert-HexString -Value (Assert-RequiredString -Object $candidate -PropertyName 'thumbprint' -SourceName 'candidate.json') -Length 40 -Label 'candidate.json thumbprint'
if ($null -eq $candidate.PSObject.Properties['bytes'] -or [long]$candidate.bytes -le 0) {
    throw "Invalid or missing 'bytes' in candidate.json."
}
$candBytes = [long]$candidate.bytes
$candMsiSha256 = Assert-HexString -Value (Assert-RequiredString -Object $candidate -PropertyName 'msiSha256' -SourceName 'candidate.json') -Length 64 -Label 'candidate.json msiSha256'
$candClientSigned = Assert-RequiredBool -Object $candidate -PropertyName 'clientSigned' -SourceName 'candidate.json'
$candTables = Assert-RequiredBool -Object $candidate -PropertyName 'tables' -SourceName 'candidate.json'
$candInstall = Assert-RequiredBool -Object $candidate -PropertyName 'install' -SourceName 'candidate.json'
$candConnection = Assert-RequiredBool -Object $candidate -PropertyName 'connection' -SourceName 'candidate.json'
$candUninstall = Assert-RequiredBool -Object $candidate -PropertyName 'uninstall' -SourceName 'candidate.json'

# Verify candidate checks passed
if ($candAfter -ne 'Valid') {
    throw "Candidate signature verification did not report 'Valid' after root install (got '$candAfter')."
}
if (-not ($candTables -and $candInstall -and $candConnection -and $candUninstall)) {
    throw "Candidate verification checks failed: tables=$candTables, install=$candInstall, connection=$candConnection, uninstall=$candUninstall."
}

# Cross-check actual files in D
$actualMsiSha256 = Get-FileSha256Lower -FilePath $msiPath
$actualCerSha256 = Get-FileSha256Lower -FilePath $cerPath
$actualMsiBytes = (Get-Item -LiteralPath $msiPath).Length

if ($actualMsiSha256 -ne $buildMsiSha256) {
    throw "MSI SHA256 mismatch: actual '$actualMsiSha256' != build.json '$buildMsiSha256'."
}
if ($actualMsiSha256 -ne $candMsiSha256) {
    throw "MSI SHA256 mismatch: actual '$actualMsiSha256' != candidate.json '$candMsiSha256'."
}
if ($actualMsiBytes -ne $buildBytes -or $actualMsiBytes -ne $candBytes) {
    throw "MSI byte size mismatch: actual=$actualMsiBytes, build.json=$buildBytes, candidate.json=$candBytes."
}
if ($actualCerSha256 -ne $buildCerSha256) {
    throw "CER SHA256 mismatch: actual '$actualCerSha256' != build.json '$buildCerSha256'."
}
if ($buildClientSigned -ne $candClientSigned) {
    throw "clientSigned mismatch: build.json=$buildClientSigned != candidate.json=$candClientSigned."
}

# Inspect actual DER certificate
$cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($cerPath)
try {
    $certThumbprintLower = Assert-HexString -Value $cert.Thumbprint -Length 40 -Label 'certificate thumbprint'
    if ($certThumbprintLower -ne $buildThumbprint -or $certThumbprintLower -ne $candThumbprint) {
        throw "Certificate thumbprint mismatch: actual '$certThumbprintLower', build.json '$buildThumbprint', candidate.json '$candThumbprint'."
    }

    $certSubject = $cert.Subject
    $certIssuer = $cert.Issuer
    $simpleName = $cert.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
    if ($simpleName -ne 'Freefall Windows Self-Signed Build') {
        throw "Unexpected certificate subject simple name '$simpleName'; expected 'Freefall Windows Self-Signed Build'."
    }

    $certThumbprintUpper = $certThumbprintLower.ToUpperInvariant()
    $certSerial = $cert.SerialNumber.ToUpperInvariant()
    $certNotBefore = $cert.NotBefore.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss UTC')
    $certNotAfter = $cert.NotAfter.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss UTC')
}
finally {
    $cert.Dispose()
}

$msiSizeMiB = [Math]::Round($actualMsiBytes / 1MB, 2).ToString('0.00', [System.Globalization.CultureInfo]::InvariantCulture)
$msiBytesFormatted = $actualMsiBytes.ToString('N0', [System.Globalization.CultureInfo]::InvariantCulture)

$clientSigningSummary = if ($buildClientSigned) {
    "Signed (``clientSigned: true``)" + $(if ($buildReason) { " — $buildReason" } else { "" })
} else {
    "MSI-only (``clientSigned: false``)" + $(if ($buildReason) { " — $buildReason" } else { " — bundled client executable left unmodified to preserve upstream packaging/hash checks." })
}

$upstreamRepoUrl = 'https://github.com/walidboulanouar/freefall'
$upstreamTreeUrl = "$upstreamRepoUrl/tree/$buildCommit"
$upstreamReleaseUrl = "$upstreamRepoUrl/releases/tag/v$buildVersion"
$upstreamLicenseUrl = "$upstreamRepoUrl/blob/$buildCommit/LICENSE"

$guideContent = @"
# Freefall v$buildVersion — Windows Self-Signed Install & Trust Guide

## Attribution & Provenance

This release is an **independent Windows build** of upstream [walidboulanouar/freefall]($upstreamRepoUrl) packaged from tag ``v$buildVersion`` (pinned commit [``$buildCommit``]($upstreamTreeUrl)).

- **Upstream release:** [v$buildVersion]($upstreamReleaseUrl)
- **Upstream license:** [LICENSE]($upstreamLicenseUrl)
- **No upstream endorsement:** This build is not affiliated with, endorsed by, or supported by the upstream Freefall maintainers, and acceptance by Windows or any third-party security tool is not guaranteed.

## Signing Key Lifetime & Rotation

- **Private key location:** Generated ephemerally inside the CI Windows runner's user certificate store during the build job, never exported to ``.pfx``, never committed or published, and destroyed before validation.
- **Certificate validity:** ``$certNotBefore`` to ``$certNotAfter``
- **Rotation warning:** Every CI build run generates a fresh one-run self-signed certificate with a new thumbprint. If you later upgrade to a newer build, you must inspect and trust that release's new ``$cerName``.

## Verified Release Identity & CI Observations

| Property | Value |
| --- | --- |
| Publisher / Subject | ``$certSubject`` |
| Issuer | ``$certIssuer`` |
| Certificate Thumbprint (SHA-1) | ``$certThumbprintUpper`` |
| Certificate Serial Number | ``$certSerial`` |
| ``$cerName`` SHA-256 | ``$actualCerSha256`` |
| ``$msiName`` SHA-256 | ``$actualMsiSha256`` |
| ``$msiName`` Size | $msiSizeMiB MiB ($msiBytesFormatted bytes) |
| Build Commit / Version | ``$buildCommit`` (``v$buildVersion``) |
| Client Executable Signing | $clientSigningSummary |

### CI Verification Outcomes

- **Signature before trusting root:** ``$candBefore``
- **Signature after trusting root:** ``$candAfter``
- **MSI table validation:** ``$candTables``
- **Silent install check:** ``$candInstall``
- **Client / brain connection check:** ``$candConnection``
- **Clean uninstall check:** ``$candUninstall``

## Important Trust Scope & Warnings

- **Machine-local trust only:** Trusting ``$cerName`` applies **only** on Windows PCs where you explicitly install this exact root certificate into **Trusted Root Certification Authorities**.
- **SmartScreen may still warn:** Self-signed certificates have no Microsoft SmartScreen reputation, so Windows Defender SmartScreen may still display an unrecognized-app prompt.
- **Other Windows policies still apply:** AppLocker, Windows Defender Application Control (WDAC), or enterprise Group Policy can still block execution.
- **Stop on any mismatch:** Never bypass Windows security warnings or disable Defender, SmartScreen, UAC, or execution policies. If any hash, thumbprint, or signature status does not match the values above, stop immediately and do not install.

## Step-by-Step Installation

1. **Download and compare against trusted run evidence**
   Download ``$msiName``, ``$cerName``, ``$guideName``, and ``$sumsName`` from the GitHub release. Before granting machine-wide trust, compare the hashes and thumbprint below against the trusted CI run evidence, and verify the downloaded files locally in PowerShell:
   ``````powershell
   Get-FileHash -Algorithm SHA256 .\$cerName, .\$msiName | Format-List Path, Hash
   ``````
   Confirm ``$cerName`` equals ``$actualCerSha256`` and ``$msiName`` equals ``$actualMsiSha256``. Stop immediately if anything differs.

2. **Inspect the public certificate**
   Double-click ``$cerName`` (or run ``Get-PfxCertificate -FilePath .\$cerName``) and verify:
   - **Issued to / Issued by:** ``$certSubject``
   - **Thumbprint:** ``$certThumbprintUpper``
   - **Valid:** ``$certNotBefore`` to ``$certNotAfter``

3. **Install the certificate into Local Machine Trusted Root Certification Authorities (Administrator)**
   - Double-click ``$cerName`` -> **Install Certificate...**
   - Select **Local Machine** and approve the Administrator UAC prompt.
   - Choose **Place all certificates in the following store** -> **Browse...** -> **Trusted Root Certification Authorities** -> **Next** -> **Finish**.
   - *(Equivalent elevated PowerShell command)*:
     ``````powershell
     Import-Certificate -FilePath .\$cerName -CertStoreLocation Cert:\LocalMachine\Root
     ``````

4. **Verify the MSI signature is ``Valid`` and matches the signer**
   Run in PowerShell:
   ``````powershell
   Get-AuthenticodeSignature -FilePath .\$msiName | Format-List Status, SignerCertificate
   ``````
   Confirm ``Status`` is ``Valid`` and ``SignerCertificate.Thumbprint`` is ``$certThumbprintUpper``. Stop if ``Status`` is not ``Valid`` or the thumbprint differs.

5. **Run the MSI and launch Freefall**
   Run ``$msiName``, complete the installer wizard, and launch **Freefall** from the Start Menu.

6. **Remove this exact root certificate (optional)**
   To revoke machine-wide trust for this build at any time, open **Manage computer certificates** (``certlm.msc``) -> **Trusted Root Certification Authorities** -> **Certificates**, locate ``Freefall Windows Self-Signed Build`` with thumbprint ``$certThumbprintUpper``, and delete it — or run in an Administrator PowerShell prompt:
   ``````powershell
   Remove-Item -Path "Cert:\LocalMachine\Root\$certThumbprintUpper"
   ``````
"@

# Guard against any leftover template placeholders
if ($guideContent -match '\{\{.*?\}\}' -or $guideContent -match '<[A-Z0-9_]+>') {
    throw "Generated INSTALL.md contains unresolved placeholder tokens."
}

$utf8NoBom = [System.Text.UTF8Encoding]::new($false)
$normalizedGuide = ($guideContent -replace "`r`n", "`n").TrimEnd() + "`n"
[System.IO.File]::WriteAllText($guidePath, $normalizedGuide, $utf8NoBom)

# Create SHA256SUMS.txt for the three other files: SHA256 hex, two spaces, basename
$sumTargets = @($cerName, $msiName, $guideName) | Sort-Object
$sumLines = foreach ($name in $sumTargets) {
    $targetPath = Join-Path $dirPath $name
    $hash = Get-FileSha256Lower -FilePath $targetPath
    "$hash  $name"
}
$sumsContent = ($sumLines -join "`n") + "`n"
[System.IO.File]::WriteAllText($sumsPath, $sumsContent, $utf8NoBom)
