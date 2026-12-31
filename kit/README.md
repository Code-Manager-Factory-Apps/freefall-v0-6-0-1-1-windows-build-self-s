# Freefall v0.6.0 — Windows Self-Signed Build

A **1:1 Windows build** of upstream [`walidboulanouar/freefall`](https://github.com/walidboulanouar/freefall) at tag [`v0.6.0`](https://github.com/walidboulanouar/freefall/releases/tag/v0.6.0) (commit `fa158a33c32015ba89e0bc81e23e38678ca09824`), packaged with the unmodified upstream WiX 5 + embeddable Python 3.13.17 pipeline and signed with a self-signed Authenticode certificate.

## What Is Changed From Upstream
- **Source code, UI, features, bundled brain, and dependencies:** **0 changes** (exact `v0.6.0` checkout).
- **Additions:**
  - `.github/workflows/build-self-signed-msi.yml` — builds on `windows-latest` using upstream `clients/windows/packaging/build-msi.ps1`, runs `scripts/ci/check_msi.py tables` and `clients/windows/packaging/check-msi.ps1`, then signs the resulting MSI.
  - `scripts/sign-msi.ps1` — signs `Freefall-windows-x64.msi` with `CN=Freefall Community Windows Build (Self-Signed)`, exports only `Freefall-v0.6.0-SelfSigned-Root.cer`, verifies `Get-AuthenticodeSignature` transitions to `Valid` when `.cer` is trusted, and scrubs all private key material.
  - `TRUST-GUIDE.md` — one-page Windows trust and installation guide.

## Signing Scope & Secret Hygiene
- **Only the MSI is signed:** Upstream's `scripts/ci/check_msi.py launchers` asserts exact SHA-256 hashes on `bin/freefall.exe` and `bin/freefall-brain.exe` (`t64.exe` stub). Signing only the MSI keeps all upstream build and packaging assertions intact.
- **Zero secrets in the repo or releases:** The `.pfx` / private key is either held in GitHub Actions Secrets (`SIGNING_CERT_PFX_B64`, `SIGNING_CERT_PASSWORD`) or generated ephemerally per workflow run and deleted immediately after `signtool.exe` completes.

## Installing
See [TRUST-GUIDE.md](./TRUST-GUIDE.md) for step-by-step instructions on installing `Freefall-v0.6.0-SelfSigned-Root.cer` into **Trusted Root Certification Authorities** and running `Freefall-windows-x64.msi`.
