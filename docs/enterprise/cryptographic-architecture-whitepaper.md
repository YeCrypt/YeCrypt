# YeCrypt — Cryptographic Architecture & Zero-Knowledge Whitepaper

**Executive Summary**  
YeCrypt is a local-first, post-quantum security and secrets platform engineered in **Rust** and **Tauri**. It combines NIST-standardized post-quantum cryptography (**ML-KEM-1024** and **ML-DSA-87**) with battle-tested classical primitives (**X25519**, **Ed25519**, **XChaCha20-Poly1305**, **AES-256-GCM**, **Argon2id**, and **BLAKE3**) in a strict **zero-knowledge local architecture**—ensuring that plaintext secrets, private keys, and passphrases never leave the endpoint unencrypted.

---

## 1. Local-First Zero-Knowledge Model

Unlike cloud-hosted password managers or SaaS secret vaults where vendor infrastructure holds encrypted blobs and metadata on third-party servers, YeCrypt executes **all cryptographic operations locally** on the user's workstation:

- **No Central Key Escrow:** YeCrypt has no backend servers storing user master keys, recovery seeds, or vault indexes.
- **Encryption At-Rest:** All sensitive vault stores (PQC keys, passwords, 2FA TOTP seeds, `.env` projects, SSH keys, secure notes, and quarantined binaries) are sealed at rest using **XChaCha20-Poly1305** with a master key derived from the Master Lock passphrase, Windows Hello / TPM, or FIDO2 hardware key.
- **Memory Hygiene:** Sensitive key material, passphrases, and decrypted buffers are wrapped in `zeroize::Zeroizing` containers so memory is deterministically wiped on drop.
- **Plausible Deniability & Duress Protection:** Master Lock supports a secondary **Decoy Passphrase** that opens a believable decoy vault while optionally triggering a silent **Duress Webhook** and wiping local operation logs.

---

## 2. Cryptographic Primitives & Hybrid Post-Quantum Design

YeCrypt adopts a **defense-in-depth hybrid model** so security holds even if either the classical or post-quantum assumption is weakened in the future.

| Layer | Classical Primitive | Post-Quantum Primitive | Purpose |
| :--- | :--- | :--- | :--- |
| **Key Encapsulation (KEM)** | **X25519** (ECDH) | **ML-KEM-1024** (NIST FIPS 203) | Hybrid shared secret derivation for `.yec` files, Team Vaults, and P2P transfers |
| **Digital Signatures** | **Ed25519** | **ML-DSA-87** (NIST FIPS 204) | Detached `.yesig` signatures for files, Release Checksums, Forensics & Compliance Reports |
| **Symmetric AEAD** | **XChaCha20-Poly1305** / **AES-256-GCM** | — | Authenticated encryption with 192-bit/96-bit nonces and integrity tags |
| **Key Derivation (KDF)** | **Argon2id** | — | Memory-hard password/passphrase stretching against GPU/ASIC brute-force |
| **Hashing & Integrity** | **SHA-256** / **SHA3-512** | **BLAKE3** | High-throughput file integrity, FIM baselines, deduplication, and audit chains |
| **Trusted Time** | **RFC 3161** (ASN.1 DER TSA) | — | Cryptographic proof-of-existence timestamps bound to `.yesig` signatures |

### Hybrid Key Encapsulation (`.yec` Container)
1. An ephemeral **X25519** keypair and an **ML-KEM-1024** encapsulation are performed against each authorized recipient's public key.
2. Both shared secrets are combined via domain-separated KDF to unwrap the per-file **Content Encryption Key (CEK)**.
3. File contents are compressed (optional **Smart Encrypt** with Zstd/LZ4/Brotli) and encrypted in authenticated chunks using **XChaCha20-Poly1305** or **AES-256-GCM**.
4. **Multi-Recipient & Team Vaults:** Every secret in a Team Vault is wrapped simultaneously for all authorized members' ML-KEM-1024 public keys, supporting immediate key rotation upon member revocation.

### Hybrid Signatures (`.yesig`) & RFC 3161 Timestamping
- Every signature computes a canonical digest over the target artifact and produces **both** an **Ed25519** and an **ML-DSA-87** signature.
- Verification requires **both** signatures and the file digest to match.
- Optional **RFC 3161 Timestamping** sends a pure-Rust ASN.1 DER `TimeStampReq` (SHA-256) to a configured Time Stamping Authority (TSA) and embeds the `TimeStampResp` directly inside the `.yesig` manifest.

---

## 3. Endpoint Defense & Data Privacy Controls

Beyond cryptography at rest, YeCrypt protects secrets throughout their operational lifecycle:

- **Secret Runner & CI/CD Sync:** Injects `.env` and API keys directly into child process memory (`npm`, `cargo`, `docker`) or encrypted CI/CD secrets (GitHub Actions, GitLab, Cloudflare) without writing plaintext `.env` files to disk.
- **Real-Time Endpoint Watchdogs:**
  - **File Integrity Monitor (FIM):** BLAKE3 baseline monitoring for `.ssh`, `.kube`, `.aws`, and critical directories.
  - **Download Shield & Pre-Execution Guard:** Real-time Authenticode, double-extension, and threat-feed inspection on `Downloads` with 1-click **Encrypted Quarantine**.
  - **Network & DNS Protection:** Process & Socket Guard, Hosts & Firewall Sinkhole, VPN Kill-Switch, LAN Rogue Device Scanner, and DoH DNSSEC/SPF/DMARC Hijack Guard.
- **AI & Data Privacy:** Offline PII/Secret Redactor, Prompt Sanitizer with local re-hydration, and Shell History Inspector (PowerShell, Bash, Zsh, WSL).

---

## 4. Compliance & Auditability

YeCrypt maps active endpoint controls directly to **LGPD**, **GDPR**, **SOC 2 Type II**, and **ISO/IEC 27001:2022** scorecards, and exports self-contained **Executive Compliance Reports** (HTML / Print-to-PDF) signed with **ML-DSA-87** and timestamped via **RFC 3161** for external auditors and clients.
