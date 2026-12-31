# Freefall v0.6.0 — Windows Self-Signed Build

Independent Windows MSI build and trust guide for [walidboulanouar/freefall](https://github.com/walidboulanouar/freefall) at tag [`v0.6.0`](https://github.com/walidboulanouar/freefall/releases/tag/v0.6.0) (pinned commit [`fa158a33c32015ba89e0bc81e23e38678ca09824`](https://github.com/walidboulanouar/freefall/tree/fa158a33c32015ba89e0bc81e23e38678ca09824)).

- **Upstream source (pinned):** [walidboulanouar/freefall @ `fa158a33`](https://github.com/walidboulanouar/freefall/tree/fa158a33c32015ba89e0bc81e23e38678ca09824)
- **Upstream license:** [LICENSE](https://github.com/walidboulanouar/freefall/blob/fa158a33c32015ba89e0bc81e23e38678ca09824/LICENSE)
- **Releases & install guide:** Download the release assets (`Freefall-windows-x64.msi`, `Freefall-Windows.cer`, `INSTALL.md`, and `SHA256SUMS.txt`) from the [GitHub Releases](../../releases) page and follow the generated [`INSTALL.md`](../../releases/latest/download/INSTALL.md) guide included with that exact release.

## What This Build Changes

- Upstream source, UI, version (`0.6.0`), and behavior are kept 1:1 with `walidboulanouar/freefall` `v0.6.0`.
- The only addition is self-signed Authenticode signing (`CN=Freefall Windows Self-Signed Build`) and the release-specific `INSTALL.md` + `SHA256SUMS.txt`.

## Key Location, Lifetime & Rotation

- **Private key location & lifetime:** Each CI build generates an ephemeral self-signed code-signing key inside the Windows runner's certificate store (`Cert:\CurrentUser\My`), never exports a `.pfx` or private key, and destroys the private key immediately after signing—before candidate verification runs.
- **Rotation warning:** Every build run generates a new certificate with a different thumbprint. If you upgrade to a newer release, you must inspect and trust that release's new `Freefall-Windows.cer`.

## Trust Scope & Disclaimers

- **Independent build:** Not affiliated with, endorsed by, or supported by the upstream Freefall maintainers, and acceptance by Windows or third-party security software is not guaranteed.
- **Local trust only:** Installing `Freefall-Windows.cer` into **Trusted Root Certification Authorities** applies **only** on the Windows PCs where you explicitly install that exact root certificate.
- **SmartScreen & Windows policies:** Windows Defender SmartScreen may still warn (self-signed certificates lack SmartScreen reputation), and AppLocker, WDAC, or enterprise Group Policy can still block execution.
- **Stop on mismatch:** Never bypass Windows security warnings or disable security features. Always compare the downloaded `.cer` and `.msi` SHA-256 hashes and thumbprint against `SHA256SUMS.txt` and the release's `INSTALL.md` before granting trust, and stop immediately if anything differs.

## Repository Layout

- `shared/Signing.psm1` — Ephemeral one-run signing certificate lifecycle.
- `features/build/Build.ps1` — Pinned upstream build and MSI signing.
- `features/guide/Write-Guide.ps1` — Renders `INSTALL.md` and `SHA256SUMS.txt` from verified evidence and the actual `.cer`.
- `features/verify/Test-Package.ps1` — Trust transition and installed smoke verification.
- `features/release/Release.ps1` — Export audit and GitHub release lifecycle.
- `.github/workflows/windows.yml` — Windows CI build, verification, and release workflow.
