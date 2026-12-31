<#
.SYNOPSIS
  Sign the Freefall Windows MSI with a self-signed code-signing certificate
  and export only the public .cer certificate.

.DESCRIPTION
  - Uses SIGNING_CERT_PFX_B64 + SIGNING_CERT_PASSWORD from environment if set;
    otherwise generates an ephemeral self-signed CodeSigningCert in
    Cert:\CurrentUser\My (never committed or uploaded).
  - Signs ONLY the MSI (preserving upstream's unmodified build-msi.ps1 and
    check_msi.py launcher SHA-256 checks).
  - Exports the public certificate (.cer) for end-user trust installation.
  - Optionally verifies Get-AuthenticodeSignature before and after trusting
    the .cer in Cert:\LocalMachine\Root on the CI runner.
  - Scrubs any temporary .pfx and removes the imported/ephemeral key from
    Cert:\CurrentUser\My on exit.
#>
param(
  [Parameter(Mandatory = $true)] [string] $MsiPath,
  [Parameter(Mandatory = $true)] [string] $CerOutPath,
  [string] $Subject = "CN=Freefall Community Windows Build (Self-Signed)",
  [string] $TimestampUrl = "http://timestamp.digicert.com",
  [switch] $VerifyTrustInRunner
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

function Find-SignTool {
  $cmd = Get-Command signtool.exe -ErrorAction SilentlyContinue
  if ($cmd) { return $cmd.Source }

  $kitsRoot = "${env:ProgramFiles(x86)}\Windows Kits\10\bin"
  if (Test-Path -LiteralPath $kitsRoot) {
    $candidates = Get-ChildItem -Path $kitsRoot -Filter "signtool.exe" -Recurse -ErrorAction SilentlyContinue |
      Where-Object { $_.FullName -match '\\x64\\signtool\.exe$' } |
      Sort-Object FullName -Descending
    if ($candidates) { return $candidates[0].FullName }
  }
  throw "signtool.exe not found in PATH or Windows Kits 10 SDK"
}

$MsiFull = (Resolve-Path -LiteralPath $MsiPath).Path
$CerDir = Split-Path -Parent $CerOutPath
if ($CerDir -and -not (Test-Path -LiteralPath $CerDir)) {
  New-Item -ItemType Directory -Force -Path $CerDir | Out-Null
}

$SignTool = Find-SignTool
Write-Host "Using signtool: $SignTool"

$TempPfx = Join-Path ([IO.Path]::GetTempPath()) ("freefall-sign-" + [Guid]::NewGuid().ToString("N") + ".pfx")
$Cert = $null
$Thumbprint = $null

try {
  $pfxB64 = $env:SIGNING_CERT_PFX_B64
  $pfxPass = $env:SIGNING_CERT_PASSWORD

  if ($pfxB64 -and $pfxPass) {
    Write-Host "Importing signing certificate from CI secret (SIGNING_CERT_PFX_B64)"
    [IO.File]::WriteAllBytes($TempPfx, [Convert]::FromBase64String($pfxB64))
    $securePass = ConvertTo-SecureString -String $pfxPass -AsPlainText -Force
    $Cert = Import-PfxCertificate -FilePath $TempPfx -CertStoreLocation "Cert:\CurrentUser\My" -Password $securePass
    $Thumbprint = $Cert.Thumbprint
  } else {
    Write-Host "Generating ephemeral self-signed certificate: $Subject"
    $Cert = New-SelfSignedCertificate `
      -Type CodeSigningCert `
      -Subject $Subject `
      -KeyAlgorithm RSA `
      -KeyLength 2048 `
      -HashAlgorithm SHA256 `
      -KeyExportPolicy NonExportable `
      -NotAfter (Get-Date).AddYears(3) `
      -CertStoreLocation "Cert:\CurrentUser\My"
    $Thumbprint = $Cert.Thumbprint
  }

  Write-Host "Certificate Subject   : $($Cert.Subject)"
  Write-Host "Certificate Thumbprint: $Thumbprint"

  # Export ONLY the public certificate (.cer)
  Export-Certificate -Cert $Cert -FilePath $CerOutPath -Type CERT | Out-Null
  Write-Host "Exported public certificate: $CerOutPath"

  # Sign the MSI with SHA-256 (try with RFC 3161 timestamp, fallback without timestamp if offline)
  & $SignTool sign /fd SHA256 /sha1 $Thumbprint /tr $TimestampUrl /td SHA256 /d "Freefall v0.6.0" "$MsiFull"
  if ($LASTEXITCODE -ne 0) {
    Write-Warning "Timestamped signing failed (exit $LASTEXITCODE); retrying without timestamp server."
    & $SignTool sign /fd SHA256 /sha1 $Thumbprint /d "Freefall v0.6.0" "$MsiFull"
    if ($LASTEXITCODE -ne 0) {
      throw "signtool sign failed with exit code $LASTEXITCODE"
    }
  }

  $sigBefore = Get-AuthenticodeSignature -LiteralPath $MsiFull
  Write-Host "Get-AuthenticodeSignature BEFORE root trust: Status=$($sigBefore.Status), Signer=$($sigBefore.SignerCertificate.Subject)"
  if (-not $sigBefore.SignerCertificate) {
    throw "MSI has no SignerCertificate after signtool"
  }

  if ($VerifyTrustInRunner) {
    Write-Host "Installing public .cer into Cert:\LocalMachine\Root on CI runner to verify trust transition..."
    $importedRoot = Import-Certificate -FilePath $CerOutPath -CertStoreLocation "Cert:\LocalMachine\Root"
    try {
      $sigAfter = Get-AuthenticodeSignature -LiteralPath $MsiFull
      Write-Host "Get-AuthenticodeSignature AFTER root trust : Status=$($sigAfter.Status), Signer=$($sigAfter.SignerCertificate.Subject)"
      if ($sigAfter.Status -ne "Valid") {
        throw "Expected Authenticode Status 'Valid' after installing root cert, got '$($sigAfter.Status)' ($($sigAfter.StatusMessage))"
      }
    } finally {
      Remove-Item -LiteralPath "Cert:\LocalMachine\Root\$($importedRoot.Thumbprint)" -Force -ErrorAction SilentlyContinue
    }
  }
} finally {
  if (Test-Path -LiteralPath $TempPfx) {
    Remove-Item -LiteralPath $TempPfx -Force -ErrorAction SilentlyContinue
  }
  if ($Thumbprint -and (Test-Path -LiteralPath "Cert:\CurrentUser\My\$Thumbprint")) {
    Remove-Item -LiteralPath "Cert:\CurrentUser\My\$Thumbprint" -Force -ErrorAction SilentlyContinue
  }
}
