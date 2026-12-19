# YeCrypt privacy policy

Applies to the YeCrypt desktop app and the YeCrypt browser extension.

## What we collect

Nothing. YeCrypt has no accounts, no analytics, no telemetry and no servers of its own. The developers
never receive your passwords, logins, 2FA codes, files, browsing history or any other data.

## What the browser extension does with your data

The extension fills and saves logins and 2FA codes from **your own vault**, which lives on your computer
in the YeCrypt desktop app.

- It talks only to the YeCrypt app on the same computer, through the browser's native messaging. No
  network request is made by the extension.
- The vault is opened by a small local program (`yec-bridge`) that the browser starts. Your Master Lock
  passphrase is typed in the extension popup, used to unlock the vault, and never stored. The unlocked
  session lives only in that program's memory and ends after the idle time you choose, with "Lock now",
  or when the browser closes.
- Page access is optional. It is requested only when you turn on the in-page button or automatic fill.
  The address of the page you are on is used to find the logins for that site. Page content is not read
  or sent anywhere, except that when you submit a login or sign-up form the extension keeps the typed
  username and password in memory for a few minutes so it can offer to save them. It is saved to your
  vault only when you press Save, and is discarded otherwise.
- The extension's local storage holds your settings (idle time, switches) and a list of salted,
  slow hashes of logins you were already asked about, so it does not ask again. They cannot be turned
  back into a login.

- Passkeys: when you choose to save one, the key pair is made on your computer and stored encrypted in your
  vault. The website receives only the public key. The private key never leaves your computer.

## Data sharing

None. Nothing is sold, shared or transferred. Optional features of the desktop app that you turn on
yourself (cloud sync to your own Google Drive, Dropbox, OneDrive, S3, R2 or SFTP, and peer-to-peer
sync) send only encrypted data to the destination you choose.

## Contact

Open an issue at https://github.com/YeDawa/YeCrypt/issues.
