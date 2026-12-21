# Privacy & Utilities

## Privacy & Stealth

### Steganography
- Hide `.yec` payloads inside `PNG` (RGB-LSB) and `WAV` (16-bit PCM LSB) carrier files, verified with `SHA3-256`.

### Hidden Disks & In-Memory Virtual Drive Mount
- Create VeraCrypt-style deniable `.yec-disk` containers with an outer volume and an invisible inner hidden volume.
- **Virtual Drive Mount (RAM):** Mount `.yec` containers or Hidden Disks as a Windows drive letter (e.g., `Z:\`) directly from memory without writing decrypted temporaries to physical disk. Includes Windows Explorer integration (custom icon/name) and automatic Explorer/network drive cleanup on dismount.

### Metadata Stripper (Batch Before / After)
- Drag and drop files or entire folders (`JPG`, `PNG`, `WebP`, `WAV`, `MP3`, `PDF`, `DOCX`, `XLSX`, `PPTX`) to strip EXIF/GPS, camera, XMP, ID3/LIST, PDF Info, and Office revision/author metadata.
- Re-inspects cleaned outputs to show a **Before / After Batch Report** (copyable as Markdown) and offers 1-click **Encrypt Clean Batch (.yec)**.

### OS Trace Cleaner & Shredder
- **OS Trace Cleaner:** Clears Windows recent file lists, jump lists, and clipboard traces.
- **Shredder:** Irreversibly overwrites files or folders (1, 3, or 7 passes).

### Privacy Blur & Windows Explorer Context Menu
- **Privacy Blur:** Toggles screen blurring of sensitive fields from the header or Command Palette.
- **Windows Explorer Context Menu:** Cascading right-click menu on files and folders (`Encrypt with YeCrypt`, `Sign (.yecsig)`, `Strip Metadata`, `Shred with Shredder`).

---

## Utilities

- **File Hashes:** Compute and verify file checksums across 20 algorithms.
- **Split / Merge:** Split large files into parts and reassemble them.
- **Crypto Benchmark:** Measures local CPU throughput (`XChaCha20-Poly1305` vs `AES-256-GCM`), compression speed/ratio (`LZ4`, `Zstd`, `Brotli`, `XZ`), and `Argon2id` latency, recommending optimal profiles for large files and backups.
- **Duplicate Shredder:** Scans folders (defaulting to `Downloads`, `Desktop`, `Documents`) using `BLAKE3` to detect duplicate copies of sensitive keys, `.env` files, documents, and archives, and sends selected extra copies straight to the Shredder.
