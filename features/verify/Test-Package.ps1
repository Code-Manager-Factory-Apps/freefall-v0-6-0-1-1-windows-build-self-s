param(
    [Parameter(Mandatory = $true)][string]$Source,
    [Parameter(Mandatory = $true)][string]$Directory,
    [Parameter(Mandatory = $true)][string]$Evidence,
    [Parameter(Mandatory = $true)][ValidateSet('candidate', 'draft', 'public')][string]$Phase
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Assert-AbsolutePath([string]$Path, [string]$Name) {
    if (-not [IO.Path]::IsPathRooted($Path)) { throw "$Name must be an absolute path: $Path" }
}

function Get-FileSha256([string]$Path) {
    (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Get-SignatureRecord([string]$Path) {
    $sig = Get-AuthenticodeSignature -LiteralPath $Path
    $signerSubject = ''
    $signerThumbprint = ''
    if ($null -ne $sig.SignerCertificate) {
        $signerSubject = $sig.SignerCertificate.Subject
        $signerThumbprint = $sig.SignerCertificate.Thumbprint.ToLowerInvariant()
    }
    [ordered]@{
        status = [string]$sig.Status
        message = [string]$sig.StatusMessage
        signer = $signerSubject
        signerThumbprint = $signerThumbprint
        present = ($null -ne $sig.SignerCertificate)
    }
}

function Invoke-Native([string]$File, [string[]]$Arguments, [string]$Label) {
    & $File @Arguments
    $code = $LASTEXITCODE
    if ($code -ne 0) { throw "$Label failed with exit code $code" }
    return $code
}

function Get-FreefallUninstallEntries {
    $roots = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )
    foreach ($root in $roots) {
        Get-ItemProperty -Path $root -ErrorAction SilentlyContinue |
            Where-Object { $_.DisplayName -ceq 'Freefall' }
    }
}

Assert-AbsolutePath $Source 'Source'
Assert-AbsolutePath $Directory 'Directory'
Assert-AbsolutePath $Evidence 'Evidence'
$sourceRoot = (Resolve-Path -LiteralPath $Source).Path
$assetRoot = (Resolve-Path -LiteralPath $Directory).Path
$evidenceRoot = (Resolve-Path -LiteralPath $Evidence).Path
$msi = Join-Path $assetRoot 'Freefall-windows-x64.msi'
$cer = Join-Path $assetRoot 'Freefall-Windows.cer'
$buildReceiptPath = Join-Path $evidenceRoot 'build.json'
$python = (Get-Command python -ErrorAction Stop).Source
$pythonCheck = Join-Path $sourceRoot 'scripts/ci/check_msi.py'
$packagingCheck = Join-Path $sourceRoot 'clients/windows/packaging/check-msi.ps1'
$receiptPath = Join-Path $evidenceRoot "$Phase.json"

foreach ($required in @($msi, $cer, $buildReceiptPath, $pythonCheck, $packagingCheck)) {
    if (-not (Test-Path -LiteralPath $required -PathType Leaf)) { throw "Required file missing: $required" }
}
$build = Get-Content -LiteralPath $buildReceiptPath -Raw | ConvertFrom-Json
if ([string]$build.version -ne '0.6.0') { throw "Build receipt version is not 0.6.0" }
if ([string]$build.commit -ne 'fa158a33c32015ba89e0bc81e23e38678ca09824') { throw 'Build receipt is not anchored to the required upstream commit' }
if (-not [bool]$build.clientSigned -and [string]$build.reason -notmatch '\S') { throw 'Unsigned client has no recorded reason' }

$expectedSubject = 'CN=Freefall Windows Self-Signed Build'
$expectedThumbprint = ([string]$build.thumbprint).Replace(' ', '').ToLowerInvariant()
if ($expectedThumbprint -notmatch '^[0-9a-f]{40}$') { throw 'Invalid build receipt certificate thumbprint' }
$actualHash = Get-FileSha256 $msi
$actualCerHash = Get-FileSha256 $cer
$sizeBytes = (Get-Item -LiteralPath $msi).Length
$sizeReview = ($sizeBytes -lt 20MB -or $sizeBytes -gt 50MB)
if ($sizeReview) { throw "MSI size $sizeBytes is outside the 20–50 MiB review range" }
if ($actualHash -ne ([string]$build.msiSha256).ToLowerInvariant()) { throw 'MSI SHA-256 does not match build.json' }
if ($actualCerHash -ne ([string]$build.cerSha256).ToLowerInvariant()) { throw 'DER certificate SHA-256 does not match build.json' }
if ([long]$build.bytes -ne $sizeBytes) { throw 'MSI byte count does not match build.json' }

$cert = [Security.Cryptography.X509Certificates.X509Certificate2]::new($cer)
if ($cert.Subject -ne $expectedSubject) { throw "Unexpected certificate subject: $($cert.Subject)" }
if ($cert.Thumbprint.ToLowerInvariant() -ne $expectedThumbprint) { throw 'Certificate thumbprint does not match build.json' }
if ($cert.HasPrivateKey) { throw 'Published DER certificate unexpectedly contains a private key' }

$installedBefore = @(Get-FreefallUninstallEntries)
if ($installedBefore.Count -gt 0 -or (Test-Path "$env:ProgramFiles\Freefall")) { throw 'Runner has a pre-existing Freefall install; refusing a dirty install test' }
$rootStore = [Security.Cryptography.X509Certificates.X509Store]::new('Root', 'LocalMachine')
$rootStore.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly)
try {
    $existingRoots = @($rootStore.Certificates | Where-Object { $_.Thumbprint -eq $cert.Thumbprint })
} finally { $rootStore.Close() }
if ($existingRoots.Count -gt 0) { throw 'Matching certificate is already trusted; refusing a dirty trust test' }

$before = Get-SignatureRecord $msi
if (-not $before.present -or $before.signerThumbprint -ne $expectedThumbprint -or $before.signer -ne $expectedSubject) {
    throw "MSI is unsigned or has the wrong signer before trust import: $($before | ConvertTo-Json -Compress)"
}
if ($before.status -notin @('NotTrusted', 'UnknownError')) {
    throw "Unexpected pre-trust signature state '$($before.status)': $($before.message)"
}

$tables = [ordered]@{ python = 'not-run'; packaging = 'not-run'; checks = $false }
$install = [ordered]@{ status = 'not-run'; version = ''; files = $false; clientSignature = 'not-applicable' }
$connection = [ordered]@{ status = 'not-run'; negative = $false; live = $false; brain = 'not-run'; client = 'not-run'; port = 0 }
$uninstall = [ordered]@{ status = 'not-run'; removed = $false; trustRemoved = $false }
$after = $null
$imported = $false
$brainProcess = $null
$clientProcess = $null
$msiProductCode = ''
$phaseError = $null
$packageInstallAttempted = $false

try {
    $null = Import-Certificate -FilePath $cer -CertStoreLocation 'Cert:\LocalMachine\Root'
    $imported = $true
    $after = Get-SignatureRecord $msi
    if ($after.status -ne 'Valid' -or $after.signerThumbprint -ne $expectedThumbprint -or $after.signer -ne $expectedSubject) {
        throw "MSI did not become Valid under the exact imported signer: $($after | ConvertTo-Json -Compress)"
    }

    Invoke-Native $python @('-I', $pythonCheck, 'tables', $msi) 'Python MSI table check' | Out-Null
    $tables.python = 'passed'
    $packageInstallAttempted = $true
    Invoke-Native 'pwsh' @('-NoProfile', '-File', $packagingCheck, '-Msi', $msi, '-Version', '0.6.0') 'Packaging MSI check' | Out-Null
    $tables.packaging = 'passed'
    $tables.checks = $true

    Invoke-Native 'msiexec.exe' @('/i', $msi, '/qn', '/norestart') 'MSI install' | Out-Null
    $entries = @(Get-FreefallUninstallEntries)
    $entry = $entries | Select-Object -First 1
    if ($null -eq $entry) { throw 'Installed Freefall 0.6.0 registry entry was not found' }
    $msiProductCode = [string]$entry.PSChildName
    if ($msiProductCode -notmatch '^\{[0-9A-Fa-f-]{36}\}$') { throw "Could not identify exact installed MSI product code: $msiProductCode" }
    if ($entry.DisplayVersion -ne '0.6.0') { throw "Installed version is $($entry.DisplayVersion), expected 0.6.0" }
    $programFiles = Join-Path $env:ProgramFiles 'Freefall'
    $brainExe = Join-Path $programFiles 'bin/freefall-brain.exe'
    $clientExe = Join-Path $programFiles 'bin/freefall-windows.exe'
    if (-not (Test-Path -LiteralPath $brainExe -PathType Leaf) -or -not (Test-Path -LiteralPath $clientExe -PathType Leaf)) {
        throw 'Installed brain or Windows client is missing under Program Files/Freefall'
    }
    $install.version = [string]$entry.DisplayVersion
    $install.files = $true
    $installedClientSig = Get-SignatureRecord $clientExe
    if ([bool]$build.clientSigned) {
        if ($installedClientSig.status -ne 'Valid' -or $installedClientSig.signerThumbprint -ne $expectedThumbprint) {
            throw 'Installed client signature is not Valid under the expected signer'
        }
        $install.clientSignature = 'valid-exact-signer'
    } else { $install.clientSignature = 'not-signed-as-recorded' }
    $install.status = 'passed'

    $portListener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
    $portListener.Start()
    $port = ([Net.IPEndPoint]$portListener.LocalEndpoint).Port
    $portListener.Stop()
    $connection.port = $port
    $unusedListener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
    $unusedListener.Start()
    $negativePort = ([Net.IPEndPoint]$unusedListener.LocalEndpoint).Port
    $unusedListener.Stop()
    $negative = Start-Process -FilePath $clientExe -ArgumentList @('--fake', '--brain', "ws://127.0.0.1:$negativePort/v1/session") -PassThru -NoNewWindow -RedirectStandardOutput (Join-Path $evidenceRoot "$Phase-negative.stdout.log") -RedirectStandardError (Join-Path $evidenceRoot "$Phase-negative.stderr.log")
    if (-not $negative.WaitForExit(30000)) { Stop-Process -Id $negative.Id -Force; throw 'Negative client check timed out without a listener' }
    if ($negative.ExitCode -eq 0) { throw 'Negative client check unexpectedly succeeded with no listener' }
    $connection.negative = $true

    $brainProcess = Start-Process -FilePath $brainExe -ArgumentList @('--port', [string]$port) -PassThru -NoNewWindow -RedirectStandardOutput (Join-Path $evidenceRoot "$Phase-brain.stdout.log") -RedirectStandardError (Join-Path $evidenceRoot "$Phase-brain.stderr.log")
    $deadline = [DateTime]::UtcNow.AddSeconds(45)
    $ready = $false
    while ([DateTime]::UtcNow -lt $deadline) {
        if ($brainProcess.HasExited) { throw "Installed brain exited early with code $($brainProcess.ExitCode)" }
        $probe = [Net.Sockets.TcpClient]::new()
        try { $probe.Connect('127.0.0.1', $port); $ready = $true; break } catch { Start-Sleep -Milliseconds 250 } finally { $probe.Dispose() }
    }
    if (-not $ready) { throw 'Installed brain did not open its loopback port within 45 seconds' }
    $connection.brain = 'ready-loopback'
    $clientProcess = Start-Process -FilePath $clientExe -ArgumentList @('--fake', '--brain', "ws://127.0.0.1:$port/v1/session") -PassThru -NoNewWindow -RedirectStandardOutput (Join-Path $evidenceRoot "$Phase-client.stdout.log") -RedirectStandardError (Join-Path $evidenceRoot "$Phase-client.stderr.log")
    if (-not $clientProcess.WaitForExit(60000)) { Stop-Process -Id $clientProcess.Id -Force; throw 'Installed fake client timed out against live brain' }
    if ($clientProcess.ExitCode -ne 0) { throw "Installed fake client exited $($clientProcess.ExitCode) against live brain" }
    $connection.client = 'exit-0'
    $connection.live = $true
    $connection.status = 'passed'
} catch {
    $phaseError = $_
} finally {
    foreach ($process in @($clientProcess, $brainProcess)) {
        if ($null -ne $process) {
            try { if (-not $process.HasExited) { Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue; $process.WaitForExit(5000) } } catch { }
        }
    }
    if ($packageInstallAttempted) {
        try {
            $cleanupEntries = @(Get-FreefallUninstallEntries)
            $cleanupCodes = @($cleanupEntries | ForEach-Object { [string]$_.PSChildName } | Where-Object { $_ -match '^\{[0-9A-Fa-f-]{36}\}$' } | Select-Object -Unique)
            $uninstallExitCodes = @()
            foreach ($code in $cleanupCodes) {
                & msiexec.exe /x $code /qn /norestart
                $uninstallExitCodes += $LASTEXITCODE
            }
            $leftovers = @(Get-FreefallUninstallEntries)
            $installDirRemains = Test-Path "$env:ProgramFiles\Freefall"
            if ($installDirRemains -and $leftovers.Count -eq 0) {
                Remove-Item -LiteralPath "$env:ProgramFiles\Freefall" -Recurse -Force -ErrorAction Stop
                $installDirRemains = Test-Path "$env:ProgramFiles\Freefall"
            }
            $uninstall.removed = ($leftovers.Count -eq 0 -and -not $installDirRemains -and @($uninstallExitCodes | Where-Object { $_ -ne 0 }).Count -eq 0)
            $uninstall.status = if ($uninstall.removed) { 'passed' } else { 'failed-install-remains' }
        } catch { $uninstall.status = "failed: $($_.Exception.Message)" }
    } else { $uninstall.status = 'not-installed' }
    if ($imported) {
        try {
            $store = [Security.Cryptography.X509Certificates.X509Store]::new('Root', 'LocalMachine')
            $store.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
            try {
                $matches = @($store.Certificates | Where-Object { $_.Thumbprint -eq $cert.Thumbprint })
                foreach ($match in $matches) { $store.Remove($match) }
            } finally { $store.Close() }
            $checkStore = [Security.Cryptography.X509Certificates.X509Store]::new('Root', 'LocalMachine')
            $checkStore.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly)
            try { $uninstall.trustRemoved = -not (@($checkStore.Certificates | Where-Object { $_.Thumbprint -eq $cert.Thumbprint }).Count -gt 0) } finally { $checkStore.Close() }
            if ($uninstall.trustRemoved) { $uninstall.status = if ($uninstall.status -eq 'not-installed') { 'cleaned' } else { $uninstall.status } }
        } catch { $uninstall.trustRemoved = $false }
    } else { $uninstall.trustRemoved = $true }
    if (-not $uninstall.removed -and $msiProductCode) { $uninstall.status = 'failed-install-remains' }
    if (-not $uninstall.trustRemoved) { $uninstall.status = 'failed-trust-remains' }
}

$result = [ordered]@{
    before = $before
    after = if ($null -ne $after) { $after } else { [ordered]@{ status = 'not-run'; message = ''; signer = ''; signerThumbprint = ''; present = $false } }
    thumbprint = $expectedThumbprint
    bytes = $sizeBytes
    msiSha256 = $actualHash
    clientSigned = [bool]$build.clientSigned
    tables = $tables
    install = $install
    connection = $connection
    uninstall = $uninstall
}
$json = ConvertTo-Json -InputObject $result -Depth 8
[IO.File]::WriteAllText($receiptPath, $json + [Environment]::NewLine, [Text.UTF8Encoding]::new($false))

if ($null -ne $phaseError) { throw $phaseError }
if (-not $tables.checks -or $install.status -ne 'passed' -or $connection.status -ne 'passed' -or -not $uninstall.trustRemoved -or ($packageInstallAttempted -and -not $uninstall.removed)) {
    throw "Verification failed; inspect phase evidence at $receiptPath"
}
