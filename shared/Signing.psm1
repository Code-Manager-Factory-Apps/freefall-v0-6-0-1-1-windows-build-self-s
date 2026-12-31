Set-StrictMode -Version Latest

function Assert-AbsolutePath {
    param(
        [Parameter(Mandatory = $true)]
        [string] $Value,
        [Parameter(Mandatory = $true)]
        [string] $ParameterName
    )

    if ([string]::IsNullOrWhiteSpace($Value) -or -not [System.IO.Path]::IsPathRooted($Value)) {
        throw "$ParameterName must be an absolute path."
    }
}

function ConvertTo-NormalizedThumbprint {
    param(
        [Parameter(Mandatory = $true)]
        [string] $Thumbprint
    )

    $normalized = ($Thumbprint -replace '\s', '').ToUpperInvariant()
    if ($normalized -notmatch '^[0-9A-F]{40}$') {
        throw 'Thumbprint must be a 40-character certificate thumbprint.'
    }
    return $normalized
}

function Get-BuildSignerByThumbprint {
    param(
        [Parameter(Mandatory = $true)]
        [string] $Thumbprint
    )

    $normalized = ConvertTo-NormalizedThumbprint -Thumbprint $Thumbprint
    $matches = @(Get-ChildItem -Path 'Cert:\CurrentUser\My' -ErrorAction Stop |
        Where-Object { $_.Thumbprint -eq $normalized })
    if ($matches.Count -ne 1) {
        throw "Expected exactly one signing certificate for thumbprint $normalized in CurrentUser\My; found $($matches.Count)."
    }
    return $matches[0]
}

function New-BuildSigner {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string] $Directory
    )

    $ErrorActionPreference = 'Stop'
    Assert-AbsolutePath -Value $Directory -ParameterName 'Directory'

    $resolvedDirectory = [System.IO.Path]::GetFullPath($Directory)
    if (-not (Test-Path -LiteralPath $resolvedDirectory -PathType Container)) {
        throw 'Directory must already exist.'
    }

    $certificatePath = Join-Path -Path $resolvedDirectory -ChildPath 'Freefall-Windows.cer'
    if (Test-Path -LiteralPath $certificatePath) {
        throw "Refusing to overwrite existing certificate file: $certificatePath"
    }

    $existingThumbprints = @{}
    foreach ($existing in (Get-ChildItem -Path 'Cert:\CurrentUser\My' -ErrorAction Stop)) {
        $existingThumbprints[$existing.Thumbprint] = $true
    }

    $createdCertificate = $null
    try {
        $createdCertificate = New-SelfSignedCertificate `
            -Type CodeSigningCert `
            -Subject 'CN=Freefall Windows Self-Signed Build' `
            -CertStoreLocation 'Cert:\CurrentUser\My' `
            -KeyAlgorithm RSA `
            -KeyLength 3072 `
            -HashAlgorithm SHA256 `
            -KeyExportPolicy NonExportable `
            -KeyUsage DigitalSignature `
            -ErrorAction Stop

        if (-not $createdCertificate.HasPrivateKey) {
            throw 'The generated signing certificate has no private key.'
        }
        if ($createdCertificate.Subject -ne 'CN=Freefall Windows Self-Signed Build') {
            throw 'The generated signing certificate has an unexpected subject.'
        }
        $publicKey = $createdCertificate.GetRSAPublicKey()
        if ($null -eq $publicKey) {
            throw 'The generated signing certificate does not use RSA.'
        }
        try {
            if ($publicKey.KeySize -ne 3072) {
                throw 'The generated signing certificate does not use a 3072-bit RSA key.'
            }
        }
        finally {
            $publicKey.Dispose()
        }
        if ($createdCertificate.SignatureAlgorithm.Value -ne '1.2.840.113549.1.1.11') {
            throw 'The generated signing certificate is not signed with SHA256 and RSA.'
        }

        $thumbprint = ConvertTo-NormalizedThumbprint -Thumbprint $createdCertificate.Thumbprint
        Export-Certificate -Cert $createdCertificate -FilePath $certificatePath -Type CERT -Force -ErrorAction Stop | Out-Null

        if (-not (Test-Path -LiteralPath $certificatePath -PathType Leaf)) {
            throw 'Certificate export did not create the expected DER certificate file.'
        }
        $exportedCertificate = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($certificatePath)
        try {
            if ($exportedCertificate.Thumbprint -ne $thumbprint -or $exportedCertificate.HasPrivateKey) {
                throw 'Exported certificate does not match the signer or unexpectedly contains a private key.'
            }
        }
        finally {
            $exportedCertificate.Dispose()
        }

        return $thumbprint
    }
    catch {
        if (Test-Path -LiteralPath $certificatePath -PathType Leaf) {
            Remove-Item -LiteralPath $certificatePath -Force -ErrorAction SilentlyContinue
        }

        $partialCertificates = Get-ChildItem -Path 'Cert:\CurrentUser\My' -ErrorAction SilentlyContinue |
            Where-Object { -not $existingThumbprints.ContainsKey($_.Thumbprint) }
        foreach ($item in $partialCertificates) {
            Remove-Item -LiteralPath $item.PSPath -DeleteKey -Force -ErrorAction SilentlyContinue
        }
        throw
    }
}

function Set-BuildSignature {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string] $Path,
        [Parameter(Mandatory = $true)]
        [string] $Thumbprint
    )

    $ErrorActionPreference = 'Stop'
    Assert-AbsolutePath -Value $Path -ParameterName 'Path'
    $resolvedPath = [System.IO.Path]::GetFullPath($Path)
    if (-not (Test-Path -LiteralPath $resolvedPath -PathType Leaf)) {
        throw 'Path must identify an existing file.'
    }

    $normalizedThumbprint = ConvertTo-NormalizedThumbprint -Thumbprint $Thumbprint
    $certificate = Get-BuildSignerByThumbprint -Thumbprint $normalizedThumbprint
    if (-not $certificate.HasPrivateKey) {
        throw 'The matching signing certificate does not have its private key.'
    }
    if ($certificate.Subject -ne 'CN=Freefall Windows Self-Signed Build') {
        throw 'The matching certificate has an unexpected subject.'
    }

    Set-AuthenticodeSignature -FilePath $resolvedPath -Certificate $certificate -HashAlgorithm SHA256 -ErrorAction Stop | Out-Null

    $signature = Get-AuthenticodeSignature -FilePath $resolvedPath -ErrorAction Stop
    if ($null -eq $signature.SignerCertificate) {
        throw 'The signed file has no embedded signer certificate.'
    }
    if ($signature.SignerCertificate.Thumbprint -ne $normalizedThumbprint) {
        throw 'The embedded signer does not match the requested thumbprint.'
    }
    if ($signature.Status -notin @('Valid', 'NotTrusted')) {
        throw "Authenticode signature or file digest verification failed with status $($signature.Status)."
    }
}

function Remove-BuildSigner {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string] $Thumbprint
    )

    $ErrorActionPreference = 'Stop'
    $normalizedThumbprint = ConvertTo-NormalizedThumbprint -Thumbprint $Thumbprint
    $matches = @(Get-ChildItem -Path 'Cert:\CurrentUser\My' -ErrorAction Stop |
        Where-Object { $_.Thumbprint -eq $normalizedThumbprint })

    foreach ($certificate in $matches) {
        Remove-Item -LiteralPath $certificate.PSPath -DeleteKey -Force -ErrorAction Stop
    }

    $remaining = @(Get-ChildItem -Path 'Cert:\CurrentUser\My' -ErrorAction Stop |
        Where-Object { $_.Thumbprint -eq $normalizedThumbprint })
    if ($remaining.Count -ne 0) {
        throw 'Signing certificate remains in CurrentUser\My after cleanup.'
    }
}

Export-ModuleMember -Function New-BuildSigner, Set-BuildSignature, Remove-BuildSigner
