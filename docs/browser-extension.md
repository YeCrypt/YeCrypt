# YeCrypt Browser Extension

The **YeCrypt Browser Extension** (`browser-extension/`) connects Chrome, Edge, Brave, and Firefox to your local YeCrypt vault via a native messaging host (`yec-bridge`). It fills logins, 2FA TOTP codes, Credit Cards, Identities, and Passkeys (`ES256`), and generates masked email aliases — without ever giving the browser direct read access to your vault files.

---

## Architecture & Security Model

- **Zero direct vault access:** The extension never reads vault files from disk. It communicates exclusively over Chrome/Firefox `nativeMessaging` with `yec-bridge.exe` on the same machine.
- **Independent session:** `yec-bridge` opens and decrypts only the item you choose, so the extension works even when the YeCrypt desktop window is closed or locked.
- **Session timeout & panic lock:** The popup asks for your Master Lock passphrase once per session (configurable idle timeout from 5 minutes to 4 hours, or until browser close). Triggering YeCrypt's **Global Panic Hotkey** (`Ctrl+Alt+Shift+L`) or **Dead Man's Switch** writes `panic.stamp` and immediately invalidates the extension's active session.
- **Passphrases stay in the popup:** Master Lock and PQC key passphrases are only entered in the extension popup, never inside web page DOMs, preventing page scripts from capturing them.
- **Audit logging:** Every credential reveal/fill is recorded in YeCrypt's **Access Report**.

> **Platform support:** Windows 10 and 11 only (native host registration uses the Windows Registry for Chrome, Edge, Brave, and Firefox).

---

## Installation & Registration

### 1. Enable the Native Host in YeCrypt
1. Open YeCrypt desktop and go to **Settings → Extension**.
2. Enable **Browser Extension** integration and click **Register**.

### 2. Chrome / Edge / Brave (Development / Unpacked)
1. Open `chrome://extensions` (or `edge://extensions` / `brave://extensions`).
2. Enable **Developer mode**.
3. Click **Load unpacked** and select the `browser-extension/` directory.
4. YeCrypt automatically detects unpacked extension IDs in Chrome, Edge, and Brave the next time you open **Settings → Extension** — click **Register** once if prompted.
5. For other Chromium-based browsers, paste the extension ID into **Other extension IDs**.

### 3. Firefox
1. Open `about:debugging#/runtime/this-firefox`.
2. Click **Load Temporary Add-on...** and select `browser-extension/manifest.firefox.json` (Firefox uses background `scripts`, whereas Chromium uses a `service_worker`).
3. Permanent Firefox installations require a signed XPI via AMO.

### 4. Packaging for Store Distribution
Run from the repository root:
```powershell
pnpm pack:extension
```
This packages only the runtime extension files and strips development keys/artifacts.

---

## Features

### 1. Login & 2FA Auto-Fill
- **Popup fill:** Click the toolbar icon (or press `Ctrl+Shift+L` on a login page) to list matching logins and TOTP codes for the current domain.
- **In-page button:** Enable **Show a YeCrypt button in login fields** in the popup to show an inline button inside username, password, and 2FA fields.
- **Automatic fill on page load (opt-in):** Disabled by default. Requires enabling both **Fill automatically when a page loads** in the popup and **Skip the passphrase, and allow automatic fill on page load** in YeCrypt Settings. Only triggers over **HTTPS** when the form posts to the same origin and **exactly one** login matches.

### 2. Saving & Updating Logins
- Open the popup and use **Save a login for this site** to store a new login directly in the Password Vault.
- With the in-page button enabled, submitting a login or sign-up form displays a **Save this login?** card (top-right) offering **Save**, **Not now**, or **Replace** (when the password changed for an existing username).
- Saving is disabled while a decoy vault is active.

### 3. Credit Cards & Identities Auto-Fill
- Access structured items from **Cards, IDs & Keys** directly inside the extension popup under the **Cards & Identities** section.
- One click fills payment card fields (cardholder name, number, expiry, CVV) or address/identity fields (full name, email, phone, address, postal code, country) into web checkout and sign-up forms.

### 4. Passkeys (`ES256` WebAuthn)
- When the in-page button is enabled on Chrome 111+ or Firefox 128+ (HTTPS, top-level frame, domain-matched), the extension intercepts `navigator.credentials.create` and `navigator.credentials.get`:
  - **Registration:** Prompts with **Save a passkey?**; generates an `ES256` keypair inside `yec-bridge` and stores it in your vault under category *Passkey* protected by your PQC key.
  - **Authentication:** Lists matching passkeys and signs the WebAuthn challenge inside `yec-bridge` so the private key never touches the page or browser extension memory.
  - Hardware security keys, attestation requests, and non-`ES256` algorithms are passed through to the browser.

### 5. Email Alias Generator
- Generate a masked email address paired with a strong random password during sign-up, using optional API integrations configured in the extension:
  - **SimpleLogin**
  - **Addy.io**
  - **DuckDuckGo Email Protection**

### 6. Built-in Password Generator
- On sign-up forms (`new-password` or confirmation fields), the in-page YeCrypt menu offers **Generate a strong password** (20 random characters from the browser's CSPRNG, respecting `maxlength`) and fills both password and confirmation fields.

### 7. Look-alike / Typosquatting Protection
- If a page has no exact saved match, the extension checks for look-alike domains (such as `paypa1.com`, `rnicrosoft.com`, or Punycode `xn--` homoglyphs) and warns you in both the popup and in-page menu before you enter credentials.

---

## Permissions Explained

| Permission | Purpose |
| --- | --- |
| `nativeMessaging` | Communicates with the local `yec-bridge` host process. |
| `activeTab`, `scripting` | Fills chosen credentials, cards, identities, or generated passwords into the active form. |
| `storage` | Stores extension preferences (idle timeout, toggles, alias provider settings) and transient in-memory save prompts. |
| Optional `http(s)://*/*` | Requested only if you enable the in-page button or automatic fill on page load. |
