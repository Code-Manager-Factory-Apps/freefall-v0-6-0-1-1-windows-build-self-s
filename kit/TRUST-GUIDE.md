# Freefall v0.6.0 — Windows Self-Signed MSI Trust & Install Guide

This build is a **1:1 copy** of upstream [`walidboulanouar/freefall`](https://github.com/walidboulanouar/freefall) at tag `v0.6.0` (commit `fa158a33c32015ba89e0bc81e23e38678ca09824`). Zero upstream features, UI, or runtime files were modified; the only additions are Authenticode signing of `Freefall-windows-x64.msi` and this guide.

- **Certificate Subject / Publisher:** `CN=Freefall Community Windows Build (Self-Signed)`
- **Public Certificate File:** `Freefall-v0.6.0-SelfSigned-Root.cer`
- **Installer File:** `Freefall-windows-x64.msi`
- **Private Key / `.pfx`:** Never published. Ephemerally generated or held in CI secrets and scrubbed after signing.

---

## Step 1: Download the Release Files
Download both files from the GitHub Release into the same folder (for example, `Downloads`):
1. `Freefall-windows-x64.msi`
2. `Freefall-v0.6.0-SelfSigned-Root.cer`

---

## Step 2: Install the Public Certificate into Trusted Root Certification Authorities

Choose **either** the GUI method **or** the PowerShell method:

### Option A — Windows GUI (Double-Click)
1. Double-click `Freefall-v0.6.0-SelfSigned-Root.cer`.
2. Click **Install Certificate...**
3. Select **Local Machine** (not Current User), then click **Next** and approve the UAC prompt.
4. Select **Place all certificates in the following store**, then click **Browse...**
5. Choose **Trusted Root Certification Authorities** and click **OK**.
6. Click **Next** -> **Finish**. You should see *"The import was successful."*

### Option B — PowerShell (Run as Administrator)
```powershell
Import-Certificate -FilePath "$HOME\Downloads\Freefall-v0.6.0-SelfSigned-Root.cer" -CertStoreLocation "Cert:\LocalMachine\Root"
```

---

## Step 3: Verify the Signature & Run the MSI

Verify that Windows now trusts the MSI signature:
```powershell
Get-AuthenticodeSignature "$HOME\Downloads\Freefall-windows-x64.msi"
```
**Expected result:**
- `Status`: `Valid`
- `SignerCertificate.Subject`: `CN=Freefall Community Windows Build (Self-Signed)`

Now double-click `Freefall-windows-x64.msi` (or run `msiexec /i "$HOME\Downloads\Freefall-windows-x64.msi"`). The installer will show `Freefall Community Windows Build (Self-Signed)` as the verified publisher instead of `Unknown publisher`.

---

## Important Limitations (Read Before Installing)
1. **SmartScreen may still warn:** Installing the `.cer` removes the *"Unknown publisher"* / untrusted-root block, but **Windows Defender SmartScreen** checks Microsoft's cloud reputation independently of your local trust store. If SmartScreen shows *"Windows protected your PC"*, click **More info** -> **Run anyway**.
2. **Per-PC trust only:** This signature is trusted **only on Windows PCs where `Freefall-v0.6.0-SelfSigned-Root.cer` has been installed** into **Trusted Root Certification Authorities**.
3. **Only the MSI is signed:** To preserve upstream `v0.6.0` launcher SHA-256 checks (`check_msi.py launchers`), only `Freefall-windows-x64.msi` is signed.
