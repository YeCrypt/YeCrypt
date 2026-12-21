# Sync & Sharing

## Secret Sharing (Shamir & Paper Backup Kits)
- Split any master passphrase or recovery secret into `N` shares over `GF(2^8)` requiring `K` shares to reconstruct.
- **Printable Paper Backup & QR Kits:** Generate A4-formatted HTML/PDF recovery kits with one dedicated page per holder (editable holder names), offline QR codes, active PQC key SHA3-256 fingerprints, and step-by-step offline restoration instructions.

## Contacts & Sharing (`.yec-share`)
- Maintain a contact book of recipients' PQC public keys and signing keys.
- Seal passwords, notes, or `.env` projects into signed `.yec-share` files readable only by selected recipients.

## Heir / Emergency Access
- Designate a trusted contact and inactivity threshold (7–3650 days).
- Generates a sealed recovery package and a keyed-MAC heartbeat file (`heir-heartbeat.json`) updated on owner unlocks. The heir's YeCrypt opens the package only after the heartbeat exceeds the configured day threshold.

## Cloud Sync
- Zero-knowledge encrypted vault sync (only sealed ciphertext is uploaded) supporting **Google Drive**, **Dropbox**, **OneDrive**, **Amazon S3**, **Cloudflare R2**, and **SFTP**.
- Includes version history, side-by-side diff, and conflict resolution.

## Direct Sync (LAN)
- Peer-to-peer vault synchronization over the local network with short-word pairing verification and no cloud intermediary.
