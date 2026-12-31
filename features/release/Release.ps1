[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet('audit', 'stage', 'publish', 'fetch')]
    [string]$Mode,

    [Parameter(Mandatory)]
    [string]$Directory,

    [Parameter(Mandatory)]
    [string]$Evidence,

    [Parameter(Mandatory)]
    [string]$Revision,

    [string]$Repository = $(
        if ($env:FREEFALL_RELEASE_REPO) { $env:FREEFALL_RELEASE_REPO }
        elseif ($env:GITHUB_REPOSITORY) { $env:GITHUB_REPOSITORY }
        else { 'Code-Manager-Factory-Apps/freefall-windows-self-signed' }
    ),

    [string]$Tag = 'v0.6.0',

    [string]$WrapperRoot = '',

    [string]$ApiBaseUrl = $(
        if ($env:GITHUB_API_URL) { $env:GITHUB_API_URL }
        else { 'https://api.github.com' }
    )
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Constants matching MODULE CONTRACT
$script:UpstreamRepo = 'walidboulanouar/freefall'
$script:UpstreamTag = 'v0.6.0'
$script:UpstreamCommit = 'fa158a33c32015ba89e0bc81e23e38678ca09824'
$script:ExpectedVersion = '0.6.0'
$script:ExpectedSubject = 'CN=Freefall Windows Self-Signed Build'
$script:ExpectedTag = 'v0.6.0'
$script:AllowedOrg = 'Code-Manager-Factory-Apps'

$script:RequiredWrapperFiles = @(
    '.github/workflows/windows.yml',
    'README.md',
    'features/build/Build.ps1',
    'features/guide/Write-Guide.ps1',
    'features/release/Release.ps1',
    'features/verify/Test-Package.ps1',
    'shared/Signing.psm1'
)

$script:OptionalWrapperFiles = @(
    '.gitignore'
)

$script:RequiredReleaseAssets = @(
    'Freefall-windows-x64.msi',
    'Freefall-Windows.cer',
    'INSTALL.md',
    'SHA256SUMS.txt'
)

$script:ChecksumAssets = @(
    'Freefall-windows-x64.msi',
    'Freefall-Windows.cer',
    'INSTALL.md'
)

function Assert-AbsolutePath {
    param(
        [Parameter(Mandatory)][string]$PathValue,
        [Parameter(Mandatory)][string]$ParameterName
    )
    if ([string]::IsNullOrWhiteSpace($PathValue)) {
        throw "Parameter -$ParameterName must not be empty."
    }
    if (-not [System.IO.Path]::IsPathRooted($PathValue)) {
        throw "Parameter -$ParameterName must be an absolute path. Got: '$PathValue'"
    }
    return [System.IO.Path]::GetFullPath($PathValue)
}

function Assert-PathOutsideWrapper {
    param(
        [Parameter(Mandatory)][string]$TargetPath,
        [Parameter(Mandatory)][string]$WrapperPath,
        [Parameter(Mandatory)][string]$ParameterName
    )
    $normTarget = $TargetPath.TrimEnd('\', '/') + [System.IO.Path]::DirectorySeparatorChar
    $normWrapper = $WrapperPath.TrimEnd('\', '/') + [System.IO.Path]::DirectorySeparatorChar
    $comparison = if ($IsWindows) { [System.StringComparison]::OrdinalIgnoreCase } else { [System.StringComparison]::Ordinal }
    if ($normTarget.StartsWith($normWrapper, $comparison)) {
        throw "Parameter -$ParameterName ('$TargetPath') must be outside the wrapper root ('$WrapperPath')."
    }
}

function Assert-ValidRevision {
    param([Parameter(Mandatory)][string]$Sha)
    if ($Sha -notmatch '^[0-9a-fA-F]{40}$') {
        throw "Parameter -Revision must be a 40-character hex Git SHA. Got: '$Sha'"
    }
    return $Sha.ToLowerInvariant()
}

function Assert-ValidTargetRepoAndTag {
    param(
        [Parameter(Mandatory)][string]$Repo,
        [Parameter(Mandatory)][string]$ReleaseTag
    )
    if ($Repo -eq $script:UpstreamRepo) {
        throw "Wrong repository '$Repo': must not target upstream '$($script:UpstreamRepo)'."
    }
    $pattern = '^' + [regex]::Escape($script:AllowedOrg) + '/[A-Za-z0-9._-]+$'
    if ($Repo -notmatch $pattern) {
        throw "Wrong repository '$Repo': must be under '$($script:AllowedOrg)/<repo>'."
    }
    if ($ReleaseTag -ne $script:ExpectedTag) {
        throw "Invalid tag '$ReleaseTag': expected '$($script:ExpectedTag)'."
    }
}

function Test-IsLinkOrReparsePoint {
    param([Parameter(Mandatory)][System.IO.FileSystemInfo]$Item)
    if (($Item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        return $true
    }
    if ($Item.PSObject.Properties['LinkType'] -and -not [string]::IsNullOrEmpty($Item.LinkType)) {
        return $true
    }
    return $false
}

function Get-FileSha256Hex {
    param([Parameter(Mandatory)][string]$FilePath)
    return (Get-FileHash -LiteralPath $FilePath -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Read-Utf8Json {
    param([Parameter(Mandatory)][string]$FilePath)
    if (-not (Test-Path -LiteralPath $FilePath -PathType Leaf)) {
        throw "Required JSON evidence file not found: '$FilePath'"
    }
    $raw = [System.IO.File]::ReadAllText($FilePath, [System.Text.UTF8Encoding]::new($false))
    try {
        return ($raw | ConvertFrom-Json -ErrorAction Stop)
    }
    catch {
        throw "Failed to parse UTF-8 JSON in '$FilePath': $($_.Exception.Message)"
    }
}

function Write-Utf8Json {
    param(
        [Parameter(Mandatory)][string]$FilePath,
        [Parameter(Mandatory)]$Data
    )
    $parent = Split-Path -Parent $FilePath
    if ($parent -and -not (Test-Path -LiteralPath $parent -PathType Container)) {
        $null = New-Item -ItemType Directory -Path $parent -Force
    }
    $json = $Data | ConvertTo-Json -Depth 10
    [System.IO.File]::WriteAllText($FilePath, $json + "`n", [System.Text.UTF8Encoding]::new($false))
}

function Test-SecretPatternsInText {
    param(
        [Parameter(Mandatory)][string]$Content,
        [Parameter(Mandatory)][string]$ContextLabel
    )
    # Build patterns dynamically so this script does not trigger its own secret scanner.
    $pkPattern = '-----BEGIN ' + '(?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?:\s+BLOCK)?-----'
    $pkcs12Pattern = '-----BEGIN ' + 'PKCS12-----'
    $ghPattern = '(?:gh' + 'p|gh' + 'o|gh' + 'u|gh' + 's|gh' + 'r)_[A-Za-z0-9]{20,}|github_' + 'pat_[A-Za-z0-9_]{20,}'
    $awsPattern = 'AK' + 'IA[0-9A-Z]{16}'

    foreach ($pat in @($pkPattern, $pkcs12Pattern, $ghPattern, $awsPattern)) {
        if ($Content -match $pat) {
            throw "Detected key material or credential pattern in '$ContextLabel'."
        }
    }
}

function Invoke-GitChecked {
    param(
        [Parameter(Mandatory)][string]$RepoRoot,
        [Parameter(Mandatory)][string[]]$Arguments
    )
    $output = & git -C $RepoRoot @Arguments 2>&1
    if ($LASTEXITCODE -ne 0) {
        $joined = ($output | Out-String).Trim()
        throw "git $($Arguments -join ' ') failed (exit $LASTEXITCODE): $joined"
    }
    return $output
}

function Invoke-WrapperAudit {
    param(
        [Parameter(Mandatory)][string]$WrapperPath,
        [Parameter(Mandatory)][string]$ExpectedSha
    )
    if (-not (Test-Path -LiteralPath $WrapperPath -PathType Container)) {
        throw "Wrapper root directory does not exist: '$WrapperPath'"
    }

    $allowedFiles = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    foreach ($f in $script:RequiredWrapperFiles) { $null = $allowedFiles.Add($f) }
    foreach ($f in $script:OptionalWrapperFiles) { $null = $allowedFiles.Add($f) }

    $allowedDirs = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    foreach ($f in $allowedFiles) {
        $dir = [System.IO.Path]::GetDirectoryName($f)
        while (-not [string]::IsNullOrEmpty($dir)) {
            $normDir = $dir.Replace('\', '/')
            $null = $allowedDirs.Add($normDir)
            $dir = [System.IO.Path]::GetDirectoryName($dir)
        }
    }

    # 1. Filesystem walk (including hidden paths, excluding root .git, without following links)
    $foundFiles = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    $queue = [System.Collections.Generic.Queue[string]]::new()
    $queue.Enqueue($WrapperPath)

    while ($queue.Count -gt 0) {
        $currentDir = $queue.Dequeue()
        $dirInfo = [System.IO.DirectoryInfo]::new($currentDir)
        foreach ($entry in $dirInfo.EnumerateFileSystemInfos('*', [System.IO.SearchOption]::TopDirectoryOnly)) {
            $relPath = [System.IO.Path]::GetRelativePath($WrapperPath, $entry.FullName).Replace('\', '/')

            # Exclude git metadata at root only
            if ($relPath -eq '.git') {
                continue
            }

            if (Test-IsLinkOrReparsePoint -Item $entry) {
                throw "Rejected link or reparse point in wrapper: '$relPath'"
            }

            if ($entry -is [System.IO.DirectoryInfo]) {
                if (-not $allowedDirs.Contains($relPath)) {
                    throw "Rejected unexpected directory in wrapper: '$relPath'"
                }
                $queue.Enqueue($entry.FullName)
            }
            elseif ($entry -is [System.IO.FileInfo]) {
                if (-not $allowedFiles.Contains($relPath)) {
                    throw "Rejected unexpected file in wrapper: '$relPath'"
                }
                $ext = $entry.Extension.ToLowerInvariant()
                if ($ext -in @('.pfx', '.p12', '.key', '.pem', '.jks', '.kdbx', '.snk')) {
                    throw "Rejected key material file in wrapper: '$relPath'"
                }
                $text = [System.IO.File]::ReadAllText($entry.FullName, [System.Text.UTF8Encoding]::new($false))
                Test-SecretPatternsInText -Content $text -ContextLabel $relPath
                $null = $foundFiles.Add($relPath)
            }
        }
    }

    foreach ($req in $script:RequiredWrapperFiles) {
        if (-not $foundFiles.Contains($req)) {
            throw "Missing required six-slice wrapper file: '$req'"
        }
    }

    # 2. Git verification: clean status, HEAD == ExpectedSha, staged modes, outgoing commit tree
    $null = Invoke-GitChecked -RepoRoot $WrapperPath -Arguments @('rev-parse', '--verify', "$ExpectedSha^{commit}")
    $headSha = (Invoke-GitChecked -RepoRoot $WrapperPath -Arguments @('rev-parse', 'HEAD') | Out-String).Trim().ToLowerInvariant()
    if ($headSha -ne $ExpectedSha) {
        throw "Wrapper HEAD ('$headSha') does not match reviewed revision ('$ExpectedSha')."
    }

    $porcelain = Invoke-GitChecked -RepoRoot $WrapperPath -Arguments @('status', '--porcelain=v1')
    $porcelainText = ($porcelain | Out-String).Trim()
    if (-not [string]::IsNullOrEmpty($porcelainText)) {
        throw "Wrapper working tree is not clean:`n$porcelainText"
    }

    # Staged modes check (NUL-delimited)
    $stageRaw = (& git -C $WrapperPath ls-files --stage -z)
    if ($LASTEXITCODE -ne 0) {
        throw "git ls-files --stage -z failed with exit $LASTEXITCODE"
    }
    $stageEntries = ($stageRaw -join "`n") -split "`0" | Where-Object { -not [string]::IsNullOrEmpty($_) }
    $stagedFiles = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    foreach ($line in $stageEntries) {
        if ($line -match '^([0-9]{6})\s+[0-9a-fA-F]{40}\s+[0-3]\t(.+)$') {
            $modeVal = $Matches[1]
            $pathVal = $Matches[2]
            if ($modeVal -eq '120000') {
                throw "Rejected staged symlink (mode 120000): '$pathVal'"
            }
            if ($modeVal -eq '160000') {
                throw "Rejected staged gitlink (mode 160000): '$pathVal'"
            }
            if ($modeVal -notin @('100644', '100755')) {
                throw "Rejected staged mode '$modeVal' for '$pathVal'"
            }
            if (-not $allowedFiles.Contains($pathVal)) {
                throw "Rejected unexpected staged path: '$pathVal'"
            }
            $null = $stagedFiles.Add($pathVal)
        }
        else {
            throw "Unexpected git ls-files --stage entry: '$line'"
        }
    }
    foreach ($req in $script:RequiredWrapperFiles) {
        if (-not $stagedFiles.Contains($req)) {
            throw "Missing required file in staged index: '$req'"
        }
    }

    # Outgoing commit tree check
    $treeRaw = (& git -C $WrapperPath ls-tree -r --full-tree -z $ExpectedSha)
    if ($LASTEXITCODE -ne 0) {
        throw "git ls-tree failed for '$ExpectedSha' with exit $LASTEXITCODE"
    }
    $treeEntries = ($treeRaw -join "`n") -split "`0" | Where-Object { -not [string]::IsNullOrEmpty($_) }
    $treeFiles = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    foreach ($line in $treeEntries) {
        if ($line -match '^([0-9]{6})\s+(blob|tree|commit)\s+[0-9a-fA-F]{40}\t(.+)$') {
            $modeVal = $Matches[1]
            $typeVal = $Matches[2]
            $pathVal = $Matches[3]
            if ($modeVal -eq '120000') {
                throw "Rejected symlink in commit tree $ExpectedSha (mode 120000): '$pathVal'"
            }
            if ($modeVal -eq '160000' -or $typeVal -eq 'commit') {
                throw "Rejected gitlink in commit tree $ExpectedSha (mode $modeVal): '$pathVal'"
            }
            if ($typeVal -ne 'blob' -or $modeVal -notin @('100644', '100755')) {
                throw "Rejected tree entry ($modeVal $typeVal) in $ExpectedSha`: '$pathVal'"
            }
            if (-not $allowedFiles.Contains($pathVal)) {
                throw "Rejected unexpected path in commit tree $ExpectedSha`: '$pathVal'"
            }
            $null = $treeFiles.Add($pathVal)
        }
        else {
            throw "Unexpected git ls-tree entry: '$line'"
        }
    }
    foreach ($req in $script:RequiredWrapperFiles) {
        if (-not $treeFiles.Contains($req)) {
            throw "Missing required file in commit tree $ExpectedSha`: '$req'"
        }
    }
}

function Get-ValidatedAssetsAndEvidence {
    param(
        [Parameter(Mandatory)][string]$AssetDir,
        [Parameter(Mandatory)][string]$EvidenceDir
    )
    if (-not (Test-Path -LiteralPath $AssetDir -PathType Container)) {
        throw "Release asset directory D does not exist: '$AssetDir'"
    }
    if (-not (Test-Path -LiteralPath $EvidenceDir -PathType Container)) {
        throw "Evidence directory E does not exist: '$EvidenceDir'"
    }

    $dirInfo = [System.IO.DirectoryInfo]::new($AssetDir)
    $expectedSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    foreach ($a in $script:RequiredReleaseAssets) { $null = $expectedSet.Add($a) }

    $actualFiles = @{}
    foreach ($entry in $dirInfo.EnumerateFileSystemInfos('*', [System.IO.SearchOption]::TopDirectoryOnly)) {
        if (Test-IsLinkOrReparsePoint -Item $entry) {
            throw "Rejected link or reparse point in release directory D: '$($entry.Name)'"
        }
        if ($entry -is [System.IO.DirectoryInfo]) {
            throw "Rejected unexpected subdirectory in release directory D: '$($entry.Name)'"
        }
        if (-not $expectedSet.Contains($entry.Name)) {
            throw "Rejected unexpected file in release directory D: '$($entry.Name)'"
        }
        if ($entry.Length -le 0) {
            throw "Release asset is empty (0 bytes): '$($entry.Name)'"
        }
        $actualFiles[$entry.Name] = $entry
    }

    foreach ($req in $script:RequiredReleaseAssets) {
        if (-not $actualFiles.ContainsKey($req)) {
            throw "Missing required release asset in D: '$req'"
        }
    }

    # Check text assets for accidental key material/credentials
    foreach ($txtName in @('INSTALL.md', 'SHA256SUMS.txt')) {
        $txtContent = [System.IO.File]::ReadAllText($actualFiles[$txtName].FullName, [System.Text.UTF8Encoding]::new($false))
        Test-SecretPatternsInText -Content $txtContent -ContextLabel $txtName
    }

    # Validate SHA256SUMS.txt format and hashes
    $sumsPath = $actualFiles['SHA256SUMS.txt'].FullName
    $sumsLines = [System.IO.File]::ReadAllLines($sumsPath, [System.Text.UTF8Encoding]::new($false)) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
    $recordedSums = @{}
    foreach ($line in $sumsLines) {
        if ($line -match '^([0-9a-fA-F]{64})  (Freefall-windows-x64\.msi|Freefall-Windows\.cer|INSTALL\.md)$') {
            $hashHex = $Matches[1].ToLowerInvariant()
            $fileName = $Matches[2]
            if ($recordedSums.ContainsKey($fileName)) {
                throw "Duplicate entry for '$fileName' in SHA256SUMS.txt"
            }
            $recordedSums[$fileName] = $hashHex
        }
        else {
            throw "Invalid line in SHA256SUMS.txt: '$line'"
        }
    }

    $actualHashes = @{}
    foreach ($name in $script:RequiredReleaseAssets) {
        $actualHashes[$name] = Get-FileSha256Hex -FilePath $actualFiles[$name].FullName
    }

    foreach ($name in $script:ChecksumAssets) {
        if (-not $recordedSums.ContainsKey($name)) {
            throw "SHA256SUMS.txt is missing entry for '$name'."
        }
        if ($recordedSums[$name] -ne $actualHashes[$name]) {
            throw "SHA256SUMS.txt digest mismatch for '$name': expected '$($recordedSums[$name])', actual '$($actualHashes[$name])'."
        }
    }

    # Validate build.json & candidate.json
    $buildJson = Read-Utf8Json -FilePath (Join-Path $EvidenceDir 'build.json')
    foreach ($prop in @('commit', 'version', 'clientSigned', 'reason', 'bytes', 'msiSha256', 'cerSha256', 'thumbprint')) {
        if ($null -eq $buildJson.PSObject.Properties[$prop]) {
            throw "build.json is missing required property '$prop'."
        }
    }
    if ([string]$buildJson.version -ne $script:ExpectedVersion) {
        throw "build.json version '$($buildJson.version)' does not match '$($script:ExpectedVersion)'."
    }
    if ([string]$buildJson.commit -ne $script:UpstreamCommit) {
        throw "build.json commit '$($buildJson.commit)' does not match upstream '$($script:UpstreamCommit)'."
    }
    $msiFile = $actualFiles['Freefall-windows-x64.msi']
    if ([int64]$buildJson.bytes -ne $msiFile.Length) {
        throw "build.json bytes ($($buildJson.bytes)) does not match MSI size ($($msiFile.Length))."
    }
    if (([string]$buildJson.msiSha256).ToLowerInvariant() -ne $actualHashes['Freefall-windows-x64.msi']) {
        throw "build.json msiSha256 ('$($buildJson.msiSha256)') does not match actual MSI SHA256 ('$($actualHashes['Freefall-windows-x64.msi'])')."
    }
    if (([string]$buildJson.cerSha256).ToLowerInvariant() -ne $actualHashes['Freefall-Windows.cer']) {
        throw "build.json cerSha256 ('$($buildJson.cerSha256)') does not match actual CER SHA256 ('$($actualHashes['Freefall-Windows.cer'])')."
    }

    $candidateJson = Read-Utf8Json -FilePath (Join-Path $EvidenceDir 'candidate.json')
    Assert-ValidVerifyJson -VerifyJson $candidateJson -PhaseName 'candidate' -ExpectedMsiSha256 $actualHashes['Freefall-windows-x64.msi'] -ExpectedBytes $msiFile.Length -ExpectedThumbprint ([string]$buildJson.thumbprint)

    return @{
        Files         = $actualFiles
        Hashes        = $actualHashes
        BuildJson     = $buildJson
        CandidateJson = $candidateJson
    }
}

function Assert-ValidVerifyJson {
    param(
        [Parameter(Mandatory)]$VerifyJson,
        [Parameter(Mandatory)][string]$PhaseName,
        [Parameter(Mandatory)][string]$ExpectedMsiSha256,
        [Parameter(Mandatory)][int64]$ExpectedBytes,
        [Parameter(Mandatory)][string]$ExpectedThumbprint
    )
    foreach ($prop in @('before', 'after', 'thumbprint', 'bytes', 'msiSha256', 'clientSigned', 'tables', 'install', 'connection', 'uninstall')) {
        if ($null -eq $VerifyJson.PSObject.Properties[$prop]) {
            throw "$PhaseName.json is missing required property '$prop'."
        }
    }
    if ([string]$VerifyJson.after -ne 'Valid') {
        throw "$PhaseName.json verification failed: 'after' status is '$($VerifyJson.after)', expected 'Valid'."
    }
    foreach ($boolProp in @('install', 'connection', 'uninstall')) {
        if ($VerifyJson.$boolProp -isnot [bool] -or -not $VerifyJson.$boolProp) {
            throw "$PhaseName.json verification failed: '$boolProp' is not true."
        }
    }
    if ([int64]$VerifyJson.bytes -ne $ExpectedBytes) {
        throw "$PhaseName.json bytes ($($VerifyJson.bytes)) does not match expected ($ExpectedBytes)."
    }
    if (([string]$VerifyJson.msiSha256).ToLowerInvariant() -ne $ExpectedMsiSha256.ToLowerInvariant()) {
        throw "$PhaseName.json msiSha256 ('$($VerifyJson.msiSha256)') does not match expected ('$ExpectedMsiSha256')."
    }
    if (-not [string]::IsNullOrEmpty($ExpectedThumbprint) -and ([string]$VerifyJson.thumbprint).ToLowerInvariant() -ne $ExpectedThumbprint.ToLowerInvariant()) {
        throw "$PhaseName.json thumbprint ('$($VerifyJson.thumbprint)') does not match expected ('$ExpectedThumbprint')."
    }
}

function Get-SanitizedEndpoint {
    param([Parameter(Mandatory)][string]$UriString)
    $builder = [System.UriBuilder]::new($UriString)
    $builder.UserName = ''
    $builder.Password = ''
    if ($builder.Query -match 'access_token|token=|signature=|sig=') {
        $builder.Query = ''
    }
    return $builder.Uri.AbsoluteUri
}

function Get-SanitizedResponseSnippet {
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) {
        return '<empty>'
    }
    $sanitized = $Text -replace 'Bearer\s+[A-Za-z0-9._\-]+', 'Bearer [REDACTED]'
    $ghPat = '(?:gh' + 'p|gh' + 'o|gh' + 'u|gh' + 's|gh' + 'r)_[A-Za-z0-9]{10,}|github_' + 'pat_[A-Za-z0-9_]{10,}'
    $sanitized = $sanitized -replace $ghPat, '[REDACTED_TOKEN]'
    if ($sanitized.Length -gt 500) {
        $sanitized = $sanitized.Substring(0, 500) + '...(truncated)'
    }
    return $sanitized
}

function Invoke-GitHubRequest {
    param(
        [Parameter(Mandatory)][string]$Method,
        [Parameter(Mandatory)][string]$Uri,
        [string]$Token = '',
        [string]$Body = '',
        [string]$InFile = '',
        [string]$OutFile = '',
        [string]$ContentType = 'application/json',
        [string]$Accept = 'application/vnd.github+json',
        [int[]]$AllowedStatusCodes = @(200, 201),
        [int]$MaxAttempts = 3
    )

    $sanitizedUri = Get-SanitizedEndpoint -UriString $Uri
    $headers = @{
        'Accept'               = $Accept
        'User-Agent'           = 'Freefall-Windows-Release/0.6.0'
        'X-GitHub-Api-Version' = '2022-11-28'
    }
    if (-not [string]::IsNullOrEmpty($Token)) {
        $headers['Authorization'] = "Bearer $Token"
    }

    for ($attempt = 1; $attempt -le $MaxAttempts; $attempt++) {
        $params = @{
            Method             = $Method
            Uri                = $Uri
            Headers            = $headers
            SkipHttpErrorCheck = $true
            TimeoutSec         = 60
        }
        if (-not [string]::IsNullOrEmpty($Body)) {
            $params['Body'] = $Body
            $params['ContentType'] = $ContentType
        }
        elseif (-not [string]::IsNullOrEmpty($InFile)) {
            $params['InFile'] = $InFile
            $params['ContentType'] = $ContentType
        }
        if (-not [string]::IsNullOrEmpty($OutFile)) {
            $params['OutFile'] = $OutFile
        }

        try {
            $resp = Invoke-WebRequest @params
            $status = [int]$resp.StatusCode
            if ($status -in $AllowedStatusCodes) {
                return $resp
            }

            if (-not [string]::IsNullOrEmpty($OutFile) -and (Test-Path -LiteralPath $OutFile)) {
                Remove-Item -LiteralPath $OutFile -Force -ErrorAction SilentlyContinue
            }

            $respText = if ($resp.PSObject.Properties['Content'] -and $null -ne $resp.Content) {
                if ($resp.Content -is [byte[]]) { [System.Text.Encoding]::UTF8.GetString($resp.Content) }
                else { [string]$resp.Content }
            } else { '' }

            $isTransient = ($status -eq 429 -or $status -ge 500)
            if ($isTransient -and $attempt -lt $MaxAttempts) {
                Start-Sleep -Seconds ([Math]::Pow(2, $attempt - 1))
                continue
            }

            $snippet = Get-SanitizedResponseSnippet -Text $respText
            throw "GitHub API request failed: $Method $sanitizedUri -> HTTP $status. Response: $snippet"
        }
        catch {
            if ($_.Exception.Message -like 'GitHub API request failed:*') {
                throw
            }
            if (-not [string]::IsNullOrEmpty($OutFile) -and (Test-Path -LiteralPath $OutFile)) {
                Remove-Item -LiteralPath $OutFile -Force -ErrorAction SilentlyContinue
            }
            if ($attempt -lt $MaxAttempts) {
                Start-Sleep -Seconds ([Math]::Pow(2, $attempt - 1))
                continue
            }
            throw "GitHub API transport error on $Method $sanitizedUri -> $($_.Exception.Message)"
        }
    }
}

function Assert-EmptySiblingDirectory {
    param(
        [Parameter(Mandatory)][string]$BaseDir,
        [Parameter(Mandatory)][string]$SiblingName
    )
    $parent = Split-Path -Parent $BaseDir
    $siblingPath = Join-Path $parent $SiblingName
    if (Test-Path -LiteralPath $siblingPath) {
        $info = Get-Item -LiteralPath $siblingPath -Force
        if (Test-IsLinkOrReparsePoint -Item $info) {
            throw "Sibling directory '$siblingPath' must not be a link or reparse point."
        }
        if (-not ($info -is [System.IO.DirectoryInfo])) {
            throw "Sibling path '$siblingPath' exists and is not a directory."
        }
        $existing = @(Get-ChildItem -LiteralPath $siblingPath -Force)
        if ($existing.Count -gt 0) {
            throw "Sibling directory '$siblingPath' is not empty (no-clobber policy)."
        }
    }
    else {
        $null = New-Item -ItemType Directory -Path $siblingPath -Force
    }
    return $siblingPath
}

function New-ReleaseBodyMarkdown {
    param(
        [Parameter(Mandatory)]$BuildJson,
        [Parameter(Mandatory)]$CandidateJson,
        [Parameter(Mandatory)][string]$WrapperSha,
        [Parameter(Mandatory)][string]$TargetRepo,
        [Parameter(Mandatory)][string]$ReleaseTag
    )
    $guideUrl = "https://github.com/$TargetRepo/blob/$ReleaseTag/README.md"
    $lines = @(
        "## Freefall v0.6.0 — Windows Self-Signed Build",
        "",
        "### Source Attribution",
        "- **Upstream**: ``$($script:UpstreamRepo)`` at tag ``$($script:UpstreamTag)`` (commit ``$($script:UpstreamCommit)``)",
        "- **Wrapper Revision**: ``$WrapperSha``",
        "",
        "### Signing & Certificate Identity",
        "- **Signer Subject**: ``$($script:ExpectedSubject)``",
        "- **Certificate Thumbprint**: ``$($BuildJson.thumbprint)``",
        "- **Public Certificate (``Freefall-Windows.cer``) SHA256**: ``$($BuildJson.cerSha256)``",
        "- **Signing Scope**: ``clientSigned=$($BuildJson.clientSigned)`` ($($BuildJson.reason))",
        "",
        "### MSI Digest & Size",
        "- **Asset**: ``Freefall-windows-x64.msi``",
        "- **Size**: ``$($BuildJson.bytes)`` bytes",
        "- **SHA256**: ``$($BuildJson.msiSha256)``",
        "- Verify all release assets with ``SHA256SUMS.txt``.",
        "",
        "### Candidate CI Observations",
        "- **Authenticode Before Root Trust**: ``$($CandidateJson.before)``",
        "- **Authenticode After Root Trust**: ``$($CandidateJson.after)``",
        "- **MSI Tables / Install / Connection / Uninstall**: tables=``$($CandidateJson.tables)``, install=``$($CandidateJson.install)``, connection=``$($CandidateJson.connection)``, uninstall=``$($CandidateJson.uninstall)``",
        "",
        "### Trust & Install Guide",
        "- Follow the attached ``INSTALL.md`` or the repository guide at $guideUrl to install ``Freefall-Windows.cer`` into Trusted Root Certification Authorities before running the MSI."
    )
    return ($lines -join "`n")
}

function Invoke-VerifyDownloadedAssets {
    param(
        [Parameter(Mandatory)][string]$DownloadDir,
        [Parameter(Mandatory)][hashtable]$ExpectedSizes,
        [Parameter(Mandatory)][hashtable]$ExpectedHashes
    )
    $dirInfo = [System.IO.DirectoryInfo]::new($DownloadDir)
    $downloaded = @{}
    foreach ($entry in $dirInfo.EnumerateFileSystemInfos('*', [System.IO.SearchOption]::TopDirectoryOnly)) {
        if (Test-IsLinkOrReparsePoint -Item $entry) {
            throw "Downloaded entry '$($entry.Name)' is a link or reparse point."
        }
        $downloaded[$entry.Name] = $entry
    }
    if ($downloaded.Count -ne $script:RequiredReleaseAssets.Count) {
        throw "Downloaded asset count ($($downloaded.Count)) does not match expected ($($script:RequiredReleaseAssets.Count))."
    }
    foreach ($name in $script:RequiredReleaseAssets) {
        if (-not $downloaded.ContainsKey($name)) {
            throw "Missing downloaded asset: '$name'"
        }
        $actualSize = $downloaded[$name].Length
        if ($actualSize -ne $ExpectedSizes[$name]) {
            throw "Downloaded size mismatch for '$name': expected $($ExpectedSizes[$name]), got $actualSize."
        }
        $actualHash = Get-FileSha256Hex -FilePath $downloaded[$name].FullName
        if ($actualHash -ne $ExpectedHashes[$name]) {
            throw "Downloaded SHA256 mismatch for '$name': expected '$($ExpectedHashes[$name])', got '$actualHash'."
        }
    }
}

function Resolve-TagCommitSha {
    param(
        [Parameter(Mandatory)][string]$BaseUrl,
        [Parameter(Mandatory)][string]$Repo,
        [Parameter(Mandatory)][string]$ReleaseTag,
        [string]$Token = ''
    )
    $refResp = Invoke-GitHubRequest -Method 'GET' -Uri "$BaseUrl/repos/$Repo/git/ref/tags/$ReleaseTag" -Token $Token -AllowedStatusCodes @(200)
    $refObj = $refResp.Content | ConvertFrom-Json
    $objType = [string]$refObj.object.type
    $objSha = ([string]$refObj.object.sha).ToLowerInvariant()
    if ($objType -eq 'commit') {
        return $objSha
    }
    if ($objType -eq 'tag') {
        $tagResp = Invoke-GitHubRequest -Method 'GET' -Uri "$BaseUrl/repos/$Repo/git/tags/$objSha" -Token $Token -AllowedStatusCodes @(200)
        $tagObj = $tagResp.Content | ConvertFrom-Json
        return ([string]$tagObj.object.sha).ToLowerInvariant()
    }
    throw "Unexpected git tag ref object type '$objType' for tag '$ReleaseTag'."
}

function Assert-RemoteAssetSet {
    param(
        [Parameter(Mandatory)]$ReleaseObj,
        [Parameter(Mandatory)][hashtable]$ExpectedSizes
    )
    $assets = @($ReleaseObj.assets)
    if ($assets.Count -ne $script:RequiredReleaseAssets.Count) {
        throw "Remote release asset count ($($assets.Count)) does not match expected ($($script:RequiredReleaseAssets.Count))."
    }
    $byName = @{}
    foreach ($a in $assets) {
        $aName = [string]$a.name
        if ($byName.ContainsKey($aName)) {
            throw "Duplicate remote release asset: '$aName'"
        }
        $byName[$aName] = $a
    }
    foreach ($req in $script:RequiredReleaseAssets) {
        if (-not $byName.ContainsKey($req)) {
            throw "Missing remote release asset: '$req'"
        }
        $a = $byName[$req]
        if ([string]$a.state -ne 'uploaded') {
            throw "Remote release asset '$req' state is '$($a.state)', expected 'uploaded'."
        }
        if ($ExpectedSizes.ContainsKey($req) -and [int64]$a.size -ne $ExpectedSizes[$req]) {
            throw "Remote release asset '$req' size ($($a.size)) does not match expected ($($ExpectedSizes[$req]))."
        }
    }
    return $byName
}

# --- Main Entrypoint ---
if ([string]::IsNullOrWhiteSpace($WrapperRoot)) {
    $WrapperRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
}
$WrapperRoot = Assert-AbsolutePath -PathValue $WrapperRoot -ParameterName 'WrapperRoot'
$Directory = Assert-AbsolutePath -PathValue $Directory -ParameterName 'Directory'
$Evidence = Assert-AbsolutePath -PathValue $Evidence -ParameterName 'Evidence'
Assert-PathOutsideWrapper -TargetPath $Directory -WrapperPath $WrapperRoot -ParameterName 'Directory'
Assert-PathOutsideWrapper -TargetPath $Evidence -WrapperPath $WrapperRoot -ParameterName 'Evidence'
$Revision = Assert-ValidRevision -Sha $Revision
Assert-ValidTargetRepoAndTag -Repo $Repository -ReleaseTag $Tag
$ApiBaseUrl = $ApiBaseUrl.TrimEnd('/')

switch ($Mode) {
    'audit' {
        Invoke-WrapperAudit -WrapperPath $WrapperRoot -ExpectedSha $Revision
        $null = Get-ValidatedAssetsAndEvidence -AssetDir $Directory -EvidenceDir $Evidence
        Write-Host "Audit passed: wrapper ($Revision), 4 release assets, and evidence verified for $Repository@$Tag."
    }

    'stage' {
        $token = $env:GH_TOKEN
        if ([string]::IsNullOrWhiteSpace($token)) {
            throw "GH_TOKEN environment variable is required for -Mode stage."
        }

        $validated = Get-ValidatedAssetsAndEvidence -AssetDir $Directory -EvidenceDir $Evidence
        $draftDir = Assert-EmptySiblingDirectory -BaseDir $Directory -SiblingName 'draft'

        # Verify target repo is public and matches
        $repoResp = Invoke-GitHubRequest -Method 'GET' -Uri "$ApiBaseUrl/repos/$Repository" -Token $token -AllowedStatusCodes @(200)
        $repoObj = $repoResp.Content | ConvertFrom-Json
        if ($repoObj.private -eq $true) {
            throw "Target repository '$Repository' is private; release target must be a public repository."
        }
        if ([string]$repoObj.full_name -ne $Repository) {
            throw "Repository mismatch: API returned '$($repoObj.full_name)', expected '$Repository'."
        }

        # Reject existing tag or release (no clobber / no replacement)
        $tagCheck = Invoke-GitHubRequest -Method 'GET' -Uri "$ApiBaseUrl/repos/$Repository/git/ref/tags/$Tag" -Token $token -AllowedStatusCodes @(200, 404)
        if ([int]$tagCheck.StatusCode -eq 200) {
            throw "Target tag '$Tag' already exists on '$Repository' (no-clobber policy)."
        }
        $relTagCheck = Invoke-GitHubRequest -Method 'GET' -Uri "$ApiBaseUrl/repos/$Repository/releases/tags/$Tag" -Token $token -AllowedStatusCodes @(200, 404)
        if ([int]$relTagCheck.StatusCode -eq 200) {
            throw "Release for tag '$Tag' already exists on '$Repository' (no-clobber policy)."
        }
        $relListResp = Invoke-GitHubRequest -Method 'GET' -Uri "$ApiBaseUrl/repos/$Repository/releases?per_page=30" -Token $token -AllowedStatusCodes @(200)
        $relList = @($relListResp.Content | ConvertFrom-Json)
        foreach ($existingRel in $relList) {
            if ([string]$existingRel.tag_name -eq $Tag) {
                throw "Existing release (id=$($existingRel.id), draft=$($existingRel.draft)) already targets tag '$Tag' (no replacement allowed)."
            }
        }

        # Create draft release
        $bodyMd = New-ReleaseBodyMarkdown -BuildJson $validated.BuildJson -CandidateJson $validated.CandidateJson -WrapperSha $Revision -TargetRepo $Repository -ReleaseTag $Tag
        $createPayload = @{
            tag_name         = $Tag
            target_commitish = $Revision
            name             = "Freefall $Tag (Windows Self-Signed Build)"
            body             = $bodyMd
            draft            = $true
            prerelease       = $false
        } | ConvertTo-Json -Depth 5

        $createResp = Invoke-GitHubRequest -Method 'POST' -Uri "$ApiBaseUrl/repos/$Repository/releases" -Token $token -Body $createPayload -AllowedStatusCodes @(201)
        $created = $createResp.Content | ConvertFrom-Json
        if ($created.draft -ne $true) {
            throw "Created release id=$($created.id) is not a draft."
        }
        if ([string]$created.tag_name -ne $Tag -or ([string]$created.target_commitish).ToLowerInvariant() -ne $Revision) {
            throw "Created release tag/target mismatch: tag='$($created.tag_name)', target='$($created.target_commitish)'."
        }

        $releaseId = [string]$created.id
        $uploadBase = ([string]$created.upload_url) -replace '\{\?.*\}$', ''

        # Upload ONLY the 4 regular release assets from D (never E)
        $expectedSizes = @{}
        foreach ($name in $script:RequiredReleaseAssets) {
            $fileInfo = $validated.Files[$name]
            $expectedSizes[$name] = $fileInfo.Length
            $contentType = switch ($fileInfo.Extension.ToLowerInvariant()) {
                '.md'   { 'text/markdown; charset=utf-8' }
                '.txt'  { 'text/plain; charset=utf-8' }
                default { 'application/octet-stream' }
            }
            $uploadUri = "${uploadBase}?name=$([uri]::EscapeDataString($name))"
            $upResp = Invoke-GitHubRequest -Method 'POST' -Uri $uploadUri -Token $token -InFile $fileInfo.FullName -ContentType $contentType -AllowedStatusCodes @(201)
            $upObj = $upResp.Content | ConvertFrom-Json
            if ([string]$upObj.name -ne $name -or [int64]$upObj.size -ne $fileInfo.Length) {
                throw "Uploaded asset verification failed for '$name': remote name='$($upObj.name)', size=$($upObj.size)."
            }
        }

        # Download assets from draft release via authenticated API and verify byte hashes
        $draftGetResp = Invoke-GitHubRequest -Method 'GET' -Uri "$ApiBaseUrl/repos/$Repository/releases/$releaseId" -Token $token -AllowedStatusCodes @(200)
        $draftObj = $draftGetResp.Content | ConvertFrom-Json
        $remoteAssets = Assert-RemoteAssetSet -ReleaseObj $draftObj -ExpectedSizes $expectedSizes

        foreach ($name in $script:RequiredReleaseAssets) {
            $assetId = [string]$remoteAssets[$name].id
            $destPath = Join-Path $draftDir $name
            $null = Invoke-GitHubRequest -Method 'GET' -Uri "$ApiBaseUrl/repos/$Repository/releases/assets/$assetId" -Token $token -Accept 'application/octet-stream' -OutFile $destPath -AllowedStatusCodes @(200)
        }
        Invoke-VerifyDownloadedAssets -DownloadDir $draftDir -ExpectedSizes $expectedSizes -ExpectedHashes $validated.Hashes

        # Persist E/release.json
        $assetRecords = @{}
        foreach ($name in $script:RequiredReleaseAssets) {
            $assetRecords[$name] = @{
                sha256 = $validated.Hashes[$name]
                bytes  = $expectedSizes[$name]
            }
        }
        $releaseRecord = @{
            id         = $created.id
            url        = [string]$draftObj.url
            html_url   = [string]$draftObj.html_url
            repository = $Repository
            tag        = $Tag
            revision   = $Revision
            draft      = $true
            assets     = $assetRecords
        }
        Write-Utf8Json -FilePath (Join-Path $Evidence 'release.json') -Data $releaseRecord
        Write-Host "Staged draft release id=$releaseId for $Repository@$Tag and verified downloads in '$draftDir'."
    }

    'publish' {
        $token = $env:GH_TOKEN
        if ([string]::IsNullOrWhiteSpace($token)) {
            throw "GH_TOKEN environment variable is required for -Mode publish."
        }

        $releaseJsonPath = Join-Path $Evidence 'release.json'
        $releaseJson = Read-Utf8Json -FilePath $releaseJsonPath
        $draftJson = Read-Utf8Json -FilePath (Join-Path $Evidence 'draft.json')

        if ([string]$releaseJson.repository -ne $Repository -or [string]$releaseJson.tag -ne $Tag) {
            throw "release.json repo/tag ('$($releaseJson.repository)@$($releaseJson.tag)') does not match '$Repository@$Tag'."
        }
        if (([string]$releaseJson.revision).ToLowerInvariant() -ne $Revision) {
            throw "release.json revision ('$($releaseJson.revision)') does not match '$Revision'."
        }

        $expectedMsiSha = ([string]$releaseJson.assets.'Freefall-windows-x64.msi'.sha256).ToLowerInvariant()
        $expectedMsiBytes = [int64]$releaseJson.assets.'Freefall-windows-x64.msi'.bytes
        $buildJsonPath = Join-Path $Evidence 'build.json'
        $expectedThumbprint = ''
        if (Test-Path -LiteralPath $buildJsonPath -PathType Leaf) {
            $buildJson = Read-Utf8Json -FilePath $buildJsonPath
            $expectedThumbprint = [string]$buildJson.thumbprint
        }
        Assert-ValidVerifyJson -VerifyJson $draftJson -PhaseName 'draft' -ExpectedMsiSha256 $expectedMsiSha -ExpectedBytes $expectedMsiBytes -ExpectedThumbprint $expectedThumbprint

        $releaseId = [string]$releaseJson.id
        $expectedSizes = @{}
        foreach ($name in $script:RequiredReleaseAssets) {
            $expectedSizes[$name] = [int64]$releaseJson.assets.$name.bytes
        }

        # Verify draft still exists and is unpublished
        $preResp = Invoke-GitHubRequest -Method 'GET' -Uri "$ApiBaseUrl/repos/$Repository/releases/$releaseId" -Token $token -AllowedStatusCodes @(200)
        $preObj = $preResp.Content | ConvertFrom-Json
        if ($preObj.draft -ne $true) {
            throw "Release id=$releaseId is not a draft; refusing to republish."
        }
        if ([string]$preObj.tag_name -ne $Tag -or ([string]$preObj.target_commitish).ToLowerInvariant() -ne $Revision) {
            throw "Draft release id=$releaseId tag/target mismatch."
        }
        $null = Assert-RemoteAssetSet -ReleaseObj $preObj -ExpectedSizes $expectedSizes

        # Verify tag does not already exist before promoting
        $tagCheck = Invoke-GitHubRequest -Method 'GET' -Uri "$ApiBaseUrl/repos/$Repository/git/ref/tags/$Tag" -Token $token -AllowedStatusCodes @(200, 404)
        if ([int]$tagCheck.StatusCode -eq 200) {
            throw "Tag '$Tag' already exists on '$Repository' before publish."
        }

        # Promote the exact same draft ID
        $patchBody = @{ draft = $false } | ConvertTo-Json
        $pubResp = Invoke-GitHubRequest -Method 'PATCH' -Uri "$ApiBaseUrl/repos/$Repository/releases/$releaseId" -Token $token -Body $patchBody -AllowedStatusCodes @(200)
        $pubObj = $pubResp.Content | ConvertFrom-Json
        if ([string]$pubObj.id -ne $releaseId -or $pubObj.draft -ne $false) {
            throw "Failed to promote draft release id=$releaseId (draft=$($pubObj.draft))."
        }

        # Verify published git tag points to reviewed wrapper SHA
        $tagTargetSha = Resolve-TagCommitSha -BaseUrl $ApiBaseUrl -Repo $Repository -ReleaseTag $Tag -Token $token
        if ($tagTargetSha -ne $Revision) {
            throw "Published tag '$Tag' points to '$tagTargetSha', expected '$Revision'."
        }

        $updatedRecord = @{
            id         = $pubObj.id
            url        = [string]$pubObj.url
            html_url   = [string]$pubObj.html_url
            repository = $Repository
            tag        = $Tag
            revision   = $Revision
            draft      = $false
            tagSha     = $tagTargetSha
            assets     = $releaseJson.assets
        }
        Write-Utf8Json -FilePath $releaseJsonPath -Data $updatedRecord
        Write-Host "Published release id=$releaseId at $Repository@$Tag ($tagTargetSha)."
    }

    'fetch' {
        # Anonymous public download only (never use GH_TOKEN)
        $publicDir = Assert-EmptySiblingDirectory -BaseDir $Directory -SiblingName 'public'

        $expectedHashes = @{}
        $expectedSizes = @{}
        $expectedId = $null

        $releaseJsonPath = Join-Path $Evidence 'release.json'
        if (Test-Path -LiteralPath $releaseJsonPath -PathType Leaf) {
            $releaseJson = Read-Utf8Json -FilePath $releaseJsonPath
            $expectedId = [string]$releaseJson.id
            foreach ($name in $script:RequiredReleaseAssets) {
                $expectedHashes[$name] = ([string]$releaseJson.assets.$name.sha256).ToLowerInvariant()
                $expectedSizes[$name] = [int64]$releaseJson.assets.$name.bytes
            }
        }
        else {
            foreach ($name in $script:RequiredReleaseAssets) {
                $localFile = Join-Path $Directory $name
                if (-not (Test-Path -LiteralPath $localFile -PathType Leaf)) {
                    throw "Cannot verify public download without release.json or local asset '$localFile'."
                }
                $expectedHashes[$name] = Get-FileSha256Hex -FilePath $localFile
                $expectedSizes[$name] = (Get-Item -LiteralPath $localFile).Length
            }
        }

        # Verify public release and tag target anonymously
        $pubRelResp = Invoke-GitHubRequest -Method 'GET' -Uri "$ApiBaseUrl/repos/$Repository/releases/tags/$Tag" -AllowedStatusCodes @(200)
        $pubRelObj = $pubRelResp.Content | ConvertFrom-Json
        if ($pubRelObj.draft -eq $true) {
            throw "Public release for '$Tag' is still marked as draft."
        }
        if ($null -ne $expectedId -and [string]$pubRelObj.id -ne $expectedId) {
            throw "Public release id ($($pubRelObj.id)) does not match staged id ($expectedId)."
        }
        if ([string]$pubRelObj.tag_name -ne $Tag -or ([string]$pubRelObj.target_commitish).ToLowerInvariant() -ne $Revision) {
            throw "Public release tag/target mismatch: tag='$($pubRelObj.tag_name)', target='$($pubRelObj.target_commitish)'."
        }

        $tagTargetSha = Resolve-TagCommitSha -BaseUrl $ApiBaseUrl -Repo $Repository -ReleaseTag $Tag
        if ($tagTargetSha -ne $Revision) {
            throw "Public tag '$Tag' resolves to '$tagTargetSha', expected '$Revision'."
        }

        $remoteAssets = Assert-RemoteAssetSet -ReleaseObj $pubRelObj -ExpectedSizes $expectedSizes
        foreach ($name in $script:RequiredReleaseAssets) {
            $dlUrl = [string]$remoteAssets[$name].browser_download_url
            if ([string]::IsNullOrWhiteSpace($dlUrl)) {
                throw "Missing browser_download_url for public asset '$name'."
            }
            $destPath = Join-Path $publicDir $name
            $null = Invoke-GitHubRequest -Method 'GET' -Uri $dlUrl -Accept 'application/octet-stream' -OutFile $destPath -AllowedStatusCodes @(200)
        }

        Invoke-VerifyDownloadedAssets -DownloadDir $publicDir -ExpectedSizes $expectedSizes -ExpectedHashes $expectedHashes
        Write-Host "Fetched and verified 4 public release assets for $Repository@$Tag into '$publicDir'."
    }
}
