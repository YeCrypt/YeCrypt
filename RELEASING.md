# Releasing YeCrypt (Windows)

## 1. Update signing key (already set up)

In-app updates are verified against the public key in `src-tauri/tauri.conf.json` (`plugins.updater.pubkey`).
The matching **private key** is `%USERPROFILE%\.tauri\yecrypt-updater.key`. It was created without a
password: **move it somewhere safe, set a password if you can, and never commit it.** If it is lost, installed
apps can no longer accept updates and need a manual reinstall.

To protect it with a password, generate a new pair, put the new public key in `tauri.conf.json` and ship that
build as a manual install (older apps cannot verify updates signed with a new key):

```powershell
pnpm tauri signer generate -w $env:USERPROFILE\.tauri\yecrypt-updater.key
```

## 2. Build the installer and the update files

```powershell
$env:TAURI_SIGNING_PRIVATE_KEY = "$env:USERPROFILE\.tauri\yecrypt-updater.key"
$env:TAURI_SIGNING_PRIVATE_KEY_PASSWORD = "support@yedawa.com"      # the key's password, if it has one
pnpm tauri build
```

This produces, under `src-tauri/target-dev/release/bundle/`, the NSIS (`.exe`) and MSI installers, plus the
update packages with their `.sig` files.

## 3. Publish

Create a GitHub release (tag `vX.Y.Z`) and upload the installers, the update packages and their `.sig`
files, plus a `latest.json` like this (the `signature` is the text inside the `.sig` file):

```json
{
  "version": "0.2.0",
  "notes": "What changed.",
  "pub_date": "2026-01-01T00:00:00Z",
  "platforms": {
    "windows-x86_64": {
      "signature": "<contents of the .nsis.zip / setup .sig file>",
      "url": "https://github.com/YeDawa/YeCrypt/releases/download/v0.2.0/YeCrypt_0.2.0_x64-setup.exe"
    }
  }
}
```

The app looks for `https://github.com/YeDawa/YeCrypt/releases/latest/download/latest.json`, so `latest.json`
must be a file of the newest release. Bump `version` in `package.json`, `src-tauri/Cargo.toml` and
`src-tauri/tauri.conf.json` first.

## 4. Windows code signing (removes the SmartScreen warning)

This needs a code-signing certificate that only you can buy (an OV or EV certificate, or Azure Trusted
Signing). Once you have one, add to `bundle.windows` in `src-tauri/tauri.conf.json`:

```json
"windows": {
  "certificateThumbprint": "<SHA-1 thumbprint of the certificate in your Windows store>",
  "digestAlgorithm": "sha256",
  "timestampUrl": "http://timestamp.digicert.com"
}
```

or use `signCommand` for a cloud service. Sign `yec-bridge.exe` and `yec.exe` too: Tauri signs every binary it
bundles (the app and the extra programs of the package) together. Without a certificate the installer still works, but Windows
shows "Unknown publisher".

## 5. Browser extension

`pnpm pack:extension` builds the store zip from `browser-extension/` (no keys, no private files). Store
text and permission justifications are in `browser-extension/README.md`.
