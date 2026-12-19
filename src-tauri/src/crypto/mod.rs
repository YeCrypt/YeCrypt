pub mod compress;
pub mod container;
pub mod generator;
pub mod hasher;
pub mod hidden_disk;
pub mod kdf;
pub mod manifest;
pub mod metadata;
pub mod password_check;
pub mod pqc;
pub mod shamir;
pub mod shredder;
pub mod signatures;
pub mod splitter;
pub mod stego;
pub mod text_armor;
pub mod types;

#[cfg(test)]
mod tests {
    use super::container::{
        decrypt_from_binary, decrypt_to_memory_preview, encrypt_to_binary, inspect_binary,
        list_archive_from_binary,
    };
    use super::compress;
    use super::pqc::generate_hybrid_keypair;
    use super::types::*;
    use std::fs;
    use std::path::PathBuf;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("yecrypt_test_{name}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn generate_diceware_and_password() {
        let dw = super::generator::generate_secret_impl(&super::generator::GenerateSecretRequest {
            mode: super::generator::GeneratorMode::Diceware,
            word_count: Some(8),
            separator: Some("-".into()),
            capitalize: Some(true),
            append_number: Some(true),
            length: None,
            uppercase: None,
            lowercase: None,
            digits: None,
            symbols: None,
        })
        .unwrap();
        assert_eq!(dw.secret.split('-').count(), 9);
        assert!(dw.entropy_bits > 70.0);

        let pw = super::generator::generate_secret_impl(&super::generator::GenerateSecretRequest {
            mode: super::generator::GeneratorMode::Password,
            word_count: None,
            separator: None,
            capitalize: None,
            append_number: None,
            length: Some(24),
            uppercase: Some(true),
            lowercase: Some(true),
            digits: Some(true),
            symbols: Some(true),
        })
        .unwrap();
        assert_eq!(pw.secret.len(), 24);
        assert!(pw.entropy_bits >= 128.0);
    }

    #[test]
    fn shred_file_and_folder_removes_data() {
        let dir = temp_dir("shred");
        let file = dir.join("secret.txt");
        fs::write(&file, b"sensitive payload").unwrap();
        super::shredder::shred_path(&file, 3).unwrap();
        assert!(!file.exists());

        let sub = dir.join("folder");
        fs::create_dir_all(sub.join("nested")).unwrap();
        fs::write(sub.join("a.bin"), vec![1u8; 4096]).unwrap();
        fs::write(sub.join("nested/b.bin"), vec![2u8; 4096]).unwrap();
        let wiped = super::shredder::shred_path(&sub, 3).unwrap();
        assert_eq!(wiped, 2);
        assert!(!sub.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn compute_20_hashes_known_vectors() {
        let dir = temp_dir("hashes");
        let file = dir.join("abc.txt");
        fs::write(&file, b"abc").unwrap();

        let report = super::hasher::compute_file_hashes(&file.display().to_string(), |_| {}).unwrap();
        assert_eq!(report.hashes.len(), 20);
        assert_eq!(
            report.hashes[0].digest,
            "900150983cd24fb0d6963f7d28e17f72"
        ); // MD5("abc")
        assert_eq!(
            report.hashes[3].digest,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        ); // SHA-256("abc")
        assert_eq!(report.hashes[6].digest, "352441c2"); // CRC32("abc")
        assert_eq!(report.hashes[8].digest, "024d0127"); // Adler32("abc")

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn verify_checksum_manifest_batch() {
        let dir = temp_dir("verify_manifest");
        let f1 = dir.join("one.bin");
        let f2 = dir.join("two.bin");
        fs::write(&f1, b"abc").unwrap();
        fs::write(&f2, b"tampered").unwrap();

        let manifest = dir.join("batch.sha256");
        let content = concat!(
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  one.bin\n",
            "0000000000000000000000000000000000000000000000000000000000000000  two.bin\n",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  missing.bin\n"
        );
        fs::write(&manifest, content).unwrap();

        let rep = super::hasher::verify_checksum_manifest(&manifest.display().to_string(), |_| {})
            .unwrap();
        assert_eq!(rep.total_entries, 3);
        assert_eq!(rep.passed_count, 1);
        assert_eq!(rep.failed_count, 1);
        assert_eq!(rep.missing_count, 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn roundtrip_file_passphrase_xchacha() {
        let dir = temp_dir("file_pw");
        let src = dir.join("secret.txt");
        let bin = dir.join("secret.yec");
        let out = dir.join("restored");
        let content = b"Dados ultra secretos protegidos contra computadores quanticos!";
        fs::write(&src, content).unwrap();

        let enc_req = EncryptRequest {
            input_path: src.display().to_string(),
            output_path: bin.display().to_string(),
            cipher: CipherSuite::XChaCha20Poly1305,
            key_mode: KeyMode::Passphrase,
            kdf_preset: KdfPreset::Standard,
            compress: true,
            passphrase: Some("CorrectHorseBatteryStaple!99".into()),
            recipient_public_keys_b64: vec![],
            keyfile_path: None,
            shred_original: false,
            shred_passes: 3,
            max_failed_attempts: 0,
            expires_at_unix: 0,
            shred_on_expiry: false,
            anonymize_metadata: false,
            compression_algo: None,
            zstd_level: None,
        };
        let enc_res = encrypt_to_binary(&enc_req, |_| {}).unwrap();
        assert_eq!(enc_res.source_kind, SourceKind::SingleFile);

        let report = inspect_binary(&bin.display().to_string()).unwrap();
        assert_eq!(report.magic, "YECR");
        assert!(report.compressed);

        let dec_req = DecryptRequest {
            input_path: bin.display().to_string(),
            output_dir: out.display().to_string(),
            passphrase: Some("CorrectHorseBatteryStaple!99".into()),
            key_id: None,
            key_passphrase: None,
            keyfile_path: None,
            selected_paths: None,
            allow_extreme_ratio: false,
        };
        let dec_res = decrypt_from_binary(&dec_req, None, |_| {}).unwrap();
        assert_eq!(fs::read(&dec_res.restored_path).unwrap(), content);

        // Wrong password must fail
        let bad_req = DecryptRequest {
            passphrase: Some("WrongPassword".into()),
            ..dec_req
        };
        assert!(decrypt_from_binary(&bad_req, None, |_| {}).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn roundtrip_folder_pqc_hybrid_and_dual_factor() {
        let dir = temp_dir("folder_pqc");
        let folder = dir.join("meu_cofre");
        fs::create_dir_all(folder.join("sub")).unwrap();
        fs::write(folder.join("a.txt"), b"arquivo A").unwrap();
        fs::write(folder.join("sub/b.bin"), vec![42u8; 100_000]).unwrap();

        let keypair = generate_hybrid_keypair("Test PQC Key", Some("key-secret")).unwrap();
        let bin = dir.join("meu_cofre.bin");
        let out = dir.join("out_folder");

        let enc_req = EncryptRequest {
            input_path: folder.display().to_string(),
            output_path: bin.display().to_string(),
            cipher: CipherSuite::Aes256Gcm,
            key_mode: KeyMode::DualFactor,
            kdf_preset: KdfPreset::Standard,
            compress: true,
            passphrase: Some("file-secret".into()),
            recipient_public_keys_b64: vec![keypair.public_key_b64.clone()],
            keyfile_path: None,
            shred_original: false,
            shred_passes: 3,
            max_failed_attempts: 0,
            expires_at_unix: 0,
            shred_on_expiry: false,
            anonymize_metadata: false,
            compression_algo: None,
            zstd_level: None,
        };
        let enc_res = encrypt_to_binary(&enc_req, |_| {}).unwrap();
        assert_eq!(enc_res.source_kind, SourceKind::FolderArchive);

        let dec_req = DecryptRequest {
            input_path: bin.display().to_string(),
            output_dir: out.display().to_string(),
            passphrase: Some("file-secret".into()),
            key_id: Some(keypair.id.clone()),
            key_passphrase: Some("key-secret".into()),
            keyfile_path: None,
            selected_paths: None,
            allow_extreme_ratio: false,
        };
        let dec_res = decrypt_from_binary(&dec_req, Some(&keypair), |_| {}).unwrap();
        assert_eq!(
            fs::read(PathBuf::from(&dec_res.restored_path).join("a.txt")).unwrap(),
            b"arquivo A"
        );
        assert_eq!(
            fs::read(PathBuf::from(&dec_res.restored_path).join("sub/b.bin")).unwrap(),
            vec![42u8; 100_000]
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn roundtrip_multi_recipient_and_keyfile_3fa() {
        let dir = temp_dir("multi_3fa");
        let src = dir.join("vault.txt");
        let keyfile = dir.join("token.png");
        let wrong_kf = dir.join("wrong.png");
        let bin = dir.join("vault.yec");
        let out1 = dir.join("out1");
        let out2 = dir.join("out2");
        fs::write(&src, b"Top secret 3FA multi-recipient payload").unwrap();
        fs::write(&keyfile, b"arbitrary-binary-keyfile-entropy-12345").unwrap();
        fs::write(&wrong_kf, b"different-keyfile").unwrap();

        let kp1 = generate_hybrid_keypair("Recipient 1", None).unwrap();
        let kp2 = generate_hybrid_keypair("Recipient 2", Some("pw2")).unwrap();
        let kp3 = generate_hybrid_keypair("Outsider 3", None).unwrap();

        let enc_req = EncryptRequest {
            input_path: src.display().to_string(),
            output_path: bin.display().to_string(),
            cipher: CipherSuite::XChaCha20Poly1305,
            key_mode: KeyMode::DualFactor,
            kdf_preset: KdfPreset::Standard,
            compress: true,
            passphrase: Some("master-pass".into()),
            recipient_public_keys_b64: vec![kp1.public_key_b64.clone(), kp2.public_key_b64.clone()],
            keyfile_path: Some(keyfile.display().to_string()),
            shred_original: false,
            shred_passes: 3,
            max_failed_attempts: 0,
            expires_at_unix: 0,
            shred_on_expiry: false,
            anonymize_metadata: false,
            compression_algo: None,
            zstd_level: None,
        };
        encrypt_to_binary(&enc_req, |_| {}).unwrap();

        let report = inspect_binary(&bin.display().to_string()).unwrap();
        assert!(report.has_keyfile);
        assert_eq!(report.recipient_count, 2);

        // Recipient 1 decrypts
        let d1 = decrypt_from_binary(
            &DecryptRequest {
                input_path: bin.display().to_string(),
                output_dir: out1.display().to_string(),
                passphrase: Some("master-pass".into()),
                key_id: Some(kp1.id.clone()),
                key_passphrase: None,
                keyfile_path: Some(keyfile.display().to_string()),
                selected_paths: None,
                allow_extreme_ratio: false,
            },
            Some(&kp1),
            |_| {},
        )
        .unwrap();
        assert_eq!(fs::read(&d1.restored_path).unwrap(), b"Top secret 3FA multi-recipient payload");

        // Recipient 2 decrypts
        let d2 = decrypt_from_binary(
            &DecryptRequest {
                input_path: bin.display().to_string(),
                output_dir: out2.display().to_string(),
                passphrase: Some("master-pass".into()),
                key_id: Some(kp2.id.clone()),
                key_passphrase: Some("pw2".into()),
                keyfile_path: Some(keyfile.display().to_string()),
                selected_paths: None,
                allow_extreme_ratio: false,
            },
            Some(&kp2),
            |_| {},
        )
        .unwrap();
        assert_eq!(fs::read(&d2.restored_path).unwrap(), b"Top secret 3FA multi-recipient payload");

        // Outsider 3 must fail
        assert!(decrypt_from_binary(
            &DecryptRequest {
                input_path: bin.display().to_string(),
                output_dir: out1.display().to_string(),
                passphrase: Some("master-pass".into()),
                key_id: Some(kp3.id.clone()),
                key_passphrase: None,
                keyfile_path: Some(keyfile.display().to_string()),
                selected_paths: None,
                allow_extreme_ratio: false,
            },
            Some(&kp3),
            |_| {},
        )
        .is_err());

        // Wrong keyfile must fail
        assert!(decrypt_from_binary(
            &DecryptRequest {
                input_path: bin.display().to_string(),
                output_dir: out1.display().to_string(),
                passphrase: Some("master-pass".into()),
                key_id: Some(kp1.id.clone()),
                key_passphrase: None,
                keyfile_path: Some(wrong_kf.display().to_string()),
                selected_paths: None,
                allow_extreme_ratio: false,
            },
            Some(&kp1),
            |_| {},
        )
        .is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn roundtrip_ml_dsa_87_and_ed25519_signature() {
        let dir = temp_dir("ml_dsa_sig");
        let file = dir.join("payload.yec");
        let sig_file = dir.join("payload.yec.yesig");
        fs::write(&file, b"post-quantum signed payload").unwrap();

        let kp = super::signatures::generate_signing_keypair("Signer 1", Some("sig-pw")).unwrap();
        super::signatures::sign_file_hybrid(
            &file.display().to_string(),
            &sig_file.display().to_string(),
            &kp,
            Some("sig-pw"),
        )
        .unwrap();

        let ok_rep = super::signatures::verify_file_hybrid(
            &file.display().to_string(),
            &sig_file.display().to_string(),
        )
        .unwrap();
        assert!(ok_rep.valid && ok_rep.ml_dsa_valid && ok_rep.ed25519_valid && ok_rep.file_matches);

        // Tamper file -> verification must fail
        fs::write(&file, b"tampered payload").unwrap();
        let bad_rep = super::signatures::verify_file_hybrid(
            &file.display().to_string(),
            &sig_file.display().to_string(),
        )
        .unwrap();
        assert!(!bad_rep.valid && !bad_rep.file_matches);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn shamir_split_and_combine_3_of_5() {
        let secret = "Correct-Horse-Battery-Staple-Quantum-2026!";
        let shares = super::shamir::split_secret(secret, 3, 5).unwrap();
        assert_eq!(shares.len(), 5);

        // Any 3 shares reconstruct the exact secret
        let rec1 = super::shamir::combine_shares(&[
            shares[0].clone(),
            shares[2].clone(),
            shares[4].clone(),
        ])
        .unwrap();
        assert_eq!(rec1, secret);

        // Only 2 shares must fail
        assert!(super::shamir::combine_shares(&[shares[1].clone(), shares[3].clone()]).is_err());

        // Tampered share must fail checksum
        let mut tampered = shares[0].clone();
        tampered.pop();
        tampered.push(if shares[0].ends_with('A') { 'B' } else { 'A' });
        assert!(super::shamir::combine_shares(&[
            tampered,
            shares[1].clone(),
            shares[2].clone(),
        ])
        .is_err());
    }

    #[test]
    fn split_and_auto_merge_decrypt_yec() {
        let dir = temp_dir("split_merge");
        let src = dir.join("big.txt");
        let bin = dir.join("big.yec");
        let out = dir.join("out");
        let payload = vec![0x5Au8; 1_500_000];
        fs::write(&src, &payload).unwrap();

        encrypt_to_binary(
            &EncryptRequest {
                input_path: src.display().to_string(),
                output_path: bin.display().to_string(),
                cipher: CipherSuite::XChaCha20Poly1305,
                key_mode: KeyMode::Passphrase,
                kdf_preset: KdfPreset::Standard,
                compress: false,
                passphrase: Some("split-secret".into()),
                recipient_public_keys_b64: vec![],
                keyfile_path: None,
                shred_original: false,
                shred_passes: 3,
                max_failed_attempts: 0,
                expires_at_unix: 0,
                shred_on_expiry: false,
            anonymize_metadata: false,
                compression_algo: None,
                zstd_level: None,
            },
            |_| {},
        )
        .unwrap();

        let split_res = super::splitter::split_binary_file(&bin.display().to_string(), 1, |_| {}).unwrap();
        assert_eq!(split_res.part_count, 2);
        let _ = fs::remove_file(&bin);

        // Inspecting part001 works seamlessly
        let rep = inspect_binary(&split_res.part_paths[0]).unwrap();
        assert_eq!(rep.magic, "YECR");

        // Decrypting from part001 auto-merges all parts
        let dec = decrypt_from_binary(
            &DecryptRequest {
                input_path: split_res.part_paths[0].clone(),
                output_dir: out.display().to_string(),
                passphrase: Some("split-secret".into()),
                key_id: None,
                key_passphrase: None,
                keyfile_path: None,
                selected_paths: None,
                allow_extreme_ratio: false,
            },
            None,
            |_| {},
        )
        .unwrap();
        assert_eq!(fs::read(&dec.restored_path).unwrap(), payload);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn stego_png_and_wav_roundtrip() {
        let dir = temp_dir("stego");
        let payload_path = dir.join("secret.yec");
        let secret = b"YECR-mock-encrypted-payload-1234567890-abcdef";
        fs::write(&payload_path, secret).unwrap();

        // 1. PNG carrier (100x100 RGB-LSB -> ~3700 bytes capacity)
        let png_in = dir.join("cover.png");
        let png_out = dir.join("stego.png");
        let png_ext = dir.join("extracted_png.yec");
        let img = image::RgbaImage::from_pixel(100, 100, image::Rgba([40, 80, 120, 255]));
        img.save(&png_in).unwrap();

        let cap = super::stego::measure_stego_capacity(&png_in).unwrap();
        assert!(cap.capacity_bytes > 3000);
        super::stego::embed_in_carrier(&png_in, &payload_path, &png_out).unwrap();
        let ext = super::stego::extract_from_carrier(&png_out, &png_ext).unwrap();
        assert_eq!(ext.payload_size, secret.len() as u64);
        assert_eq!(fs::read(&png_ext).unwrap(), secret);

        // 2. WAV carrier (16-bit PCM, 2000 samples -> ~200 bytes capacity)
        let wav_in = dir.join("cover.wav");
        let wav_out = dir.join("stego.wav");
        let wav_ext = dir.join("extracted_wav.yec");
        let samples = 2000u32;
        let data_size = samples * 2;
        let mut wav = Vec::with_capacity(44 + data_size as usize);
        wav.extend_from_slice(b"RIFF");
        wav.extend_from_slice(&(36 + data_size).to_le_bytes());
        wav.extend_from_slice(b"WAVEfmt ");
        wav.extend_from_slice(&16u32.to_le_bytes());
        wav.extend_from_slice(&1u16.to_le_bytes()); // PCM
        wav.extend_from_slice(&1u16.to_le_bytes()); // mono
        wav.extend_from_slice(&44100u32.to_le_bytes());
        wav.extend_from_slice(&(44100u32 * 2).to_le_bytes());
        wav.extend_from_slice(&2u16.to_le_bytes());
        wav.extend_from_slice(&16u16.to_le_bytes());
        wav.extend_from_slice(b"data");
        wav.extend_from_slice(&data_size.to_le_bytes());
        wav.resize(44 + data_size as usize, 0);
        fs::write(&wav_in, &wav).unwrap();

        super::stego::embed_in_carrier(&wav_in, &payload_path, &wav_out).unwrap();
        super::stego::extract_from_carrier(&wav_out, &wav_ext).unwrap();
        assert_eq!(fs::read(&wav_ext).unwrap(), secret);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn metadata_strip_png_and_jpeg_lossless() {
        let dir = temp_dir("metadata");

        // Minimal synthetic JPEG with APP1 (EXIF) + COM + SOS
        let jpg_in = dir.join("photo.jpg");
        let jpg_out = dir.join("photo_clean.jpg");
        let mut jpg = Vec::new();
        jpg.extend_from_slice(&[0xff, 0xd8]); // SOI
        jpg.extend_from_slice(&[0xff, 0xe1, 0x00, 0x08, b'E', b'x', b'i', b'f', 0, 0]); // APP1
        jpg.extend_from_slice(&[0xff, 0xfe, 0x00, 0x05, b'G', b'P', b'S']); // COM
        jpg.extend_from_slice(&[0xff, 0xda, 0x00, 0x04, 0x01, 0x02, 0xff, 0xd9]); // SOS + EOI
        fs::write(&jpg_in, &jpg).unwrap();

        let rep = super::metadata::inspect_file_metadata(&jpg_in).unwrap();
        assert!(rep.has_metadata);
        assert_eq!(rep.found_tags.len(), 2);

        let strip = super::metadata::strip_file_metadata(&jpg_in, &jpg_out).unwrap();
        assert_eq!(strip.removed_tags.len(), 2);
        assert!(strip.bytes_removed > 0);

        let rep_after = super::metadata::inspect_file_metadata(&jpg_out).unwrap();
        assert!(!rep_after.has_metadata);

        // PNG with tEXt chunk injected before IEND
        let png_base = dir.join("base.png");
        let png_meta = dir.join("with_text.png");
        let png_clean = dir.join("clean.png");
        image::RgbaImage::from_pixel(4, 4, image::Rgba([10, 20, 30, 255]))
            .save(&png_base)
            .unwrap();
        let raw_png = fs::read(&png_base).unwrap();
        let iend_pos = raw_png.len() - 12;
        let mut injected = raw_png[..iend_pos].to_vec();
        let text_data = b"Author\0Secret";
        injected.extend_from_slice(&(text_data.len() as u32).to_be_bytes());
        injected.extend_from_slice(b"tEXt");
        injected.extend_from_slice(text_data);
        injected.extend_from_slice(&[0u8; 4]); // dummy CRC
        injected.extend_from_slice(&raw_png[iend_pos..]);
        fs::write(&png_meta, &injected).unwrap();

        let png_strip = super::metadata::strip_file_metadata(&png_meta, &png_clean).unwrap();
        assert_eq!(png_strip.removed_tags, vec!["tEXt"]);
        assert!(!super::metadata::inspect_file_metadata(&png_clean)
            .unwrap()
            .has_metadata);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn time_locked_expiry_blocks_and_shreds() {
        let dir = temp_dir("expiry");
        let src = dir.join("secret.txt");
        let bin_block = dir.join("expired_block.yec");
        let bin_shred = dir.join("expired_shred.yec");
        let out_dir = dir.join("out");
        fs::create_dir_all(&out_dir).unwrap();
        fs::write(&src, b"time-sensitive payload").unwrap();

        let past_ts = 1_577_836_800u64;

        encrypt_to_binary(
            &EncryptRequest {
                input_path: src.display().to_string(),
                output_path: bin_block.display().to_string(),
                cipher: CipherSuite::XChaCha20Poly1305,
                key_mode: KeyMode::Passphrase,
                kdf_preset: KdfPreset::Standard,
                compress: true,
                passphrase: Some("exp-pass".into()),
                recipient_public_keys_b64: vec![],
                keyfile_path: None,
                shred_original: false,
                shred_passes: 1,
                max_failed_attempts: 0,
                expires_at_unix: past_ts,
                shred_on_expiry: false,
            anonymize_metadata: false,
                compression_algo: None,
                zstd_level: None,
            },
            |_| {},
        )
        .unwrap();

        let rep = inspect_binary(&bin_block.display().to_string()).unwrap();
        assert_eq!(rep.expires_at_unix, past_ts);
        assert!(rep.is_expired);

        let dec_err = decrypt_from_binary(
            &DecryptRequest {
                input_path: bin_block.display().to_string(),
                output_dir: out_dir.display().to_string(),
                passphrase: Some("exp-pass".into()),
                key_id: None,
                key_passphrase: None,
                keyfile_path: None,
                selected_paths: None,
                allow_extreme_ratio: false,
            },
            None,
            |_| {},
        );
        assert!(dec_err.is_err());
        assert!(bin_block.exists());

        encrypt_to_binary(
            &EncryptRequest {
                input_path: src.display().to_string(),
                output_path: bin_shred.display().to_string(),
                cipher: CipherSuite::XChaCha20Poly1305,
                key_mode: KeyMode::Passphrase,
                kdf_preset: KdfPreset::Standard,
                compress: true,
                passphrase: Some("exp-pass".into()),
                recipient_public_keys_b64: vec![],
                keyfile_path: None,
                shred_original: false,
                shred_passes: 1,
                max_failed_attempts: 0,
                expires_at_unix: past_ts,
                shred_on_expiry: true,
                anonymize_metadata: false,
                compression_algo: None,
                zstd_level: None,
            },
            |_| {},
        )
        .unwrap();

        let dec_shred = decrypt_from_binary(
            &DecryptRequest {
                input_path: bin_shred.display().to_string(),
                output_dir: out_dir.display().to_string(),
                passphrase: Some("exp-pass".into()),
                key_id: None,
                key_passphrase: None,
                keyfile_path: None,
                selected_paths: None,
                allow_extreme_ratio: false,
            },
            None,
            |_| {},
        );
        assert!(dec_shred.is_err());
        assert!(!bin_shred.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn folder_manifest_sign_and_detect_diff() {
        let dir = temp_dir("manifest");
        let target_dir = dir.join("project");
        fs::create_dir_all(target_dir.join("sub")).unwrap();
        fs::write(target_dir.join("a.txt"), b"alpha").unwrap();
        fs::write(target_dir.join("sub/b.bin"), b"beta").unwrap();

        let kp = super::signatures::generate_signing_keypair("Manifest Key", None).unwrap();
        let manifest_path = dir.join("snapshot.yec-manifest");

        let created = super::manifest::create_folder_manifest(
            &target_dir.display().to_string(),
            &manifest_path.display().to_string(),
            &kp,
            None,
        )
        .unwrap();
        assert_eq!(created.file_count, 2);

        // Clean verification
        let clean = super::manifest::verify_folder_manifest(
            &target_dir.display().to_string(),
            &manifest_path.display().to_string(),
        )
        .unwrap();
        assert!(clean.signature_valid);
        assert!(clean.is_clean);
        assert_eq!(clean.matched_count, 2);

        // Modify a.txt, remove sub/b.bin, add c.txt
        fs::write(target_dir.join("a.txt"), b"alpha-modified").unwrap();
        fs::remove_file(target_dir.join("sub/b.bin")).unwrap();
        fs::write(target_dir.join("c.txt"), b"gamma").unwrap();

        let diff = super::manifest::verify_folder_manifest(
            &target_dir.display().to_string(),
            &manifest_path.display().to_string(),
        )
        .unwrap();
        assert!(diff.signature_valid);
        assert!(!diff.is_clean);
        assert_eq!(diff.modified.len(), 1);
        assert_eq!(diff.modified[0].relative_path, "a.txt");
        assert_eq!(diff.removed, vec!["sub/b.bin"]);
        assert_eq!(diff.added, vec!["c.txt"]);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn text_armor_pqc_and_passphrase_roundtrip() {
        let kp = generate_hybrid_keypair("Text Key", None).unwrap();
        let armored = super::text_armor::encrypt_text_impl(&super::text_armor::TextEncryptRequest {
            plaintext: "Meet at 09:00 UTC — post-quantum channel.".into(),
            cipher: CipherSuite::XChaCha20Poly1305,
            key_mode: KeyMode::DualFactor,
            kdf_preset: KdfPreset::Standard,
            passphrase: Some("chat-secret-99".into()),
            recipient_public_keys_b64: vec![kp.public_key_b64.clone()],
        })
        .unwrap();

        assert!(armored.starts_with("-----BEGIN YECRYPT MESSAGE-----"));
        assert!(armored.ends_with("-----END YECRYPT MESSAGE-----"));

        let info = super::text_armor::inspect_text_impl(&armored).unwrap();
        assert!(info.requires_passphrase);
        assert!(info.requires_pqc_key);
        assert_eq!(info.recipient_count, 1);

        let dec = super::text_armor::decrypt_text_impl(
            &super::text_armor::TextDecryptRequest {
                armored_message: armored,
                passphrase: Some("chat-secret-99".into()),
                key_id: Some(kp.id.clone()),
                key_passphrase: None,
            },
            Some(&kp),
        )
        .unwrap();
        assert_eq!(dec.plaintext, "Meet at 09:00 UTC — post-quantum channel.");
    }

    #[test]
    fn zstd_compression_roundtrip_all_levels() {
        let dir = temp_dir("zstd");
        let src = dir.join("big_notes.txt");
        let out_dir = dir.join("out");
        fs::create_dir_all(&out_dir).unwrap();
        let data = b"YeCrypt Zstandard test payload repeated ".repeat(200);
        fs::write(&src, &data).unwrap();

        for level in [ZstdLevel::Fast, ZstdLevel::Balanced, ZstdLevel::Max] {
            let bin = dir.join(format!("out_{:?}.yec", level));
            encrypt_to_binary(
                &EncryptRequest {
                    input_path: src.display().to_string(),
                    output_path: bin.display().to_string(),
                    cipher: CipherSuite::XChaCha20Poly1305,
                    key_mode: KeyMode::Passphrase,
                    kdf_preset: KdfPreset::Standard,
                    compress: true,
                    compression_algo: Some(CompressionAlgo::Zstd),
                    zstd_level: Some(level),
                    passphrase: Some("zstd-secret".into()),
                    recipient_public_keys_b64: vec![],
                    keyfile_path: None,
                    shred_original: false,
                    shred_passes: 1,
                    max_failed_attempts: 0,
                    expires_at_unix: 0,
                    shred_on_expiry: false,
            anonymize_metadata: false,
                },
                |_| {},
            )
            .unwrap();

            let rep = inspect_binary(&bin.display().to_string()).unwrap();
            assert_eq!(rep.compression_label, "Zstandard (zstd)");
            assert!(rep.compressed);

            let dec = decrypt_from_binary(
                &DecryptRequest {
                    input_path: bin.display().to_string(),
                    output_dir: out_dir.display().to_string(),
                    passphrase: Some("zstd-secret".into()),
                    key_id: None,
                    key_passphrase: None,
                    keyfile_path: None,
                    selected_paths: None,
                    allow_extreme_ratio: false,
                },
                None,
                |_| {},
            )
            .unwrap();
            assert_eq!(fs::read(&dec.restored_path).unwrap(), data);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    fn enc_req(src: &std::path::Path, bin: &std::path::Path, algo: CompressionAlgo) -> EncryptRequest {
        EncryptRequest {
            input_path: src.display().to_string(),
            output_path: bin.display().to_string(),
            cipher: CipherSuite::XChaCha20Poly1305,
            key_mode: KeyMode::Passphrase,
            kdf_preset: KdfPreset::Standard,
            compress: true,
            compression_algo: Some(algo),
            zstd_level: None,
            passphrase: Some("algo-secret".into()),
            recipient_public_keys_b64: vec![],
            keyfile_path: None,
            shred_original: false,
            shred_passes: 1,
            max_failed_attempts: 0,
            expires_at_unix: 0,
            shred_on_expiry: false,
            anonymize_metadata: false,
        }
    }

    fn dec_req(bin: &std::path::Path, out: &std::path::Path, allow_extreme: bool) -> DecryptRequest {
        DecryptRequest {
            input_path: bin.display().to_string(),
            output_dir: out.display().to_string(),
            passphrase: Some("algo-secret".into()),
            key_id: None,
            key_passphrase: None,
            keyfile_path: None,
            selected_paths: None,
            allow_extreme_ratio: allow_extreme,
        }
    }

    #[test]
    fn every_compression_algorithm_round_trips_files_and_folders() {
        let dir = temp_dir("algos");
        let file = dir.join("notes.txt");
        let data = b"YeCrypt compression test payload, repeated for the algorithms ".repeat(500);
        fs::write(&file, &data).unwrap();
        let folder = dir.join("proj");
        fs::create_dir_all(folder.join("sub")).unwrap();
        fs::write(folder.join("a.txt"), &data).unwrap();
        fs::write(folder.join("sub").join("b.txt"), b"small").unwrap();

        for algo in compress::ALL {
            let out_dir = dir.join(format!("out_{:?}", algo));
            fs::create_dir_all(&out_dir).unwrap();

            let bin = dir.join(format!("file_{:?}.yec", algo));
            encrypt_to_binary(&enc_req(&file, &bin, algo), |_| {}).unwrap();
            let rep = inspect_binary(&bin.display().to_string()).unwrap();
            assert_eq!(rep.compression_label, compress::label(algo));
            let dec = decrypt_from_binary(&dec_req(&bin, &out_dir, false), None, |_| {}).unwrap();
            assert_eq!(fs::read(&dec.restored_path).unwrap(), data, "{algo:?} file");

            let bin = dir.join(format!("dir_{:?}.yec", algo));
            encrypt_to_binary(&enc_req(&folder, &bin, algo), |_| {}).unwrap();
            let out_dir2 = dir.join(format!("out2_{:?}", algo));
            fs::create_dir_all(&out_dir2).unwrap();
            decrypt_from_binary(&dec_req(&bin, &out_dir2, false), None, |_| {}).unwrap();
            assert_eq!(fs::read(out_dir2.join("proj").join("a.txt")).unwrap(), data, "{algo:?} folder");
            assert_eq!(fs::read(out_dir2.join("proj").join("sub").join("b.txt")).unwrap(), b"small");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    /// Writes 1.2 GiB of zeros: slow and disk-heavy, so it only runs on request
    /// (`cargo test -- --ignored decrypting_a_bomb`).
    #[test]
    #[ignore]
    fn decrypting_a_bomb_container_is_stopped_and_leaves_nothing_behind() {
        let dir = temp_dir("bomb");
        let src = dir.join("zeros.bin");
        {
            use std::io::Write;
            let mut f = fs::File::create(&src).unwrap();
            let chunk = vec![0u8; 8 * 1024 * 1024];
            for _ in 0..154 {
                f.write_all(&chunk).unwrap();
            }
        }
        let bin = dir.join("zeros.yec");
        encrypt_to_binary(&enc_req(&src, &bin, CompressionAlgo::Xz), |_| {}).unwrap();
        fs::remove_file(&src).unwrap();
        let out = dir.join("out");
        fs::create_dir_all(&out).unwrap();

        let err = decrypt_from_binary(&dec_req(&bin, &out, false), None, |_| {}).unwrap_err();
        assert!(err.to_string().contains("Decompression bomb"), "{err}");
        assert!(!out.join("zeros.bin").exists(), "a stopped bomb leaves no partial file");

        let ok = decrypt_from_binary(&dec_req(&bin, &out, true), None, |_| {}).unwrap();
        assert_eq!(fs::metadata(&ok.restored_path).unwrap().len(), 154 * 8 * 1024 * 1024);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn selective_archive_listing_and_extraction() {
        let dir = temp_dir("selective_archive");
        let folder = dir.join("vault_docs");
        fs::create_dir_all(folder.join("finance")).unwrap();
        fs::create_dir_all(folder.join("personal")).unwrap();
        fs::write(folder.join("readme.txt"), b"hello root").unwrap();
        fs::write(folder.join("finance/ledger.csv"), b"id,amount\n1,100").unwrap();
        fs::write(folder.join("personal/notes.txt"), b"private note").unwrap();

        let bin = dir.join("vault_docs.yec");
        let out_dir = dir.join("selective_out");

        encrypt_to_binary(
            &EncryptRequest {
                input_path: folder.display().to_string(),
                output_path: bin.display().to_string(),
                cipher: CipherSuite::XChaCha20Poly1305,
                key_mode: KeyMode::Passphrase,
                kdf_preset: KdfPreset::Standard,
                compress: true,
                compression_algo: Some(CompressionAlgo::Zstd),
                zstd_level: Some(ZstdLevel::Fast),
                passphrase: Some("archive-pass".into()),
                recipient_public_keys_b64: vec![],
                keyfile_path: None,
                shred_original: false,
                shred_passes: 1,
                max_failed_attempts: 0,
                expires_at_unix: 0,
                shred_on_expiry: false,
            anonymize_metadata: false,
            },
            |_| {},
        )
        .unwrap();

        let listing = list_archive_from_binary(
            &DecryptRequest {
                input_path: bin.display().to_string(),
                output_dir: String::new(),
                passphrase: Some("archive-pass".into()),
                key_id: None,
                key_passphrase: None,
                keyfile_path: None,
                selected_paths: None,
                allow_extreme_ratio: false,
            },
            None,
            |_| {},
        )
        .unwrap();
        assert!(listing.entries.iter().any(|e| e.path == "vault_docs/finance/ledger.csv" && !e.is_dir));
        assert!(listing.entries.iter().any(|e| e.path == "vault_docs/personal/notes.txt" && !e.is_dir));

        let dec = decrypt_from_binary(
            &DecryptRequest {
                input_path: bin.display().to_string(),
                output_dir: out_dir.display().to_string(),
                passphrase: Some("archive-pass".into()),
                key_id: None,
                key_passphrase: None,
                keyfile_path: None,
                selected_paths: Some(vec!["vault_docs/finance/ledger.csv".into()]),
                allow_extreme_ratio: false,
            },
            None,
            |_| {},
        )
        .unwrap();
        assert_eq!(dec.item_count, 1);
        assert!(out_dir.join("vault_docs/finance/ledger.csv").is_file());
        assert!(!out_dir.join("vault_docs/personal/notes.txt").exists());
        assert!(!out_dir.join("vault_docs/readme.txt").exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn blind_container_anonymizes_names_and_timestamps() {
        let dir = temp_dir("blind_container");
        let folder = dir.join("SecretTaxReturns2026");
        fs::create_dir_all(&folder).unwrap();
        fs::write(folder.join("w2.pdf"), b"tax-data").unwrap();

        let bin = dir.join("vault_blind.yec");
        let out_dir = dir.join("blind_out");

        encrypt_to_binary(
            &EncryptRequest {
                input_path: folder.display().to_string(),
                output_path: bin.display().to_string(),
                cipher: CipherSuite::XChaCha20Poly1305,
                key_mode: KeyMode::Passphrase,
                kdf_preset: KdfPreset::Standard,
                compress: true,
                compression_algo: Some(CompressionAlgo::Zstd),
                zstd_level: Some(ZstdLevel::Fast),
                passphrase: Some("blind-pass".into()),
                recipient_public_keys_b64: vec![],
                keyfile_path: None,
                shred_original: false,
                shred_passes: 1,
                max_failed_attempts: 0,
                expires_at_unix: 0,
                shred_on_expiry: false,
                anonymize_metadata: true,
            },
            |_| {},
        )
        .unwrap();

        let listing = list_archive_from_binary(
            &DecryptRequest {
                input_path: bin.display().to_string(),
                output_dir: String::new(),
                passphrase: Some("blind-pass".into()),
                key_id: None,
                key_passphrase: None,
                keyfile_path: None,
                selected_paths: None,
                allow_extreme_ratio: false,
            },
            None,
            |_| {},
        )
        .unwrap();

        assert!(listing.original_name.starts_with("vault_"));
        assert!(!listing.original_name.contains("SecretTaxReturns2026"));
        assert!(listing.entries.iter().all(|e| e.modified_unix == 0));

        let dec = decrypt_from_binary(
            &DecryptRequest {
                input_path: bin.display().to_string(),
                output_dir: out_dir.display().to_string(),
                passphrase: Some("blind-pass".into()),
                key_id: None,
                key_passphrase: None,
                keyfile_path: None,
                selected_paths: None,
                allow_extreme_ratio: false,
            },
            None,
            |_| {},
        )
        .unwrap();
        assert!(dec.original_name.starts_with("vault_"));
        assert!(PathBuf::from(&dec.restored_path).join("w2.pdf").is_file());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn in_memory_preview_zero_disk_write_image_and_archive_text() {
        let dir = temp_dir("mem_preview");
        let png_src = dir.join("secret.png");
        fs::write(&png_src, b"\x89PNG\r\n\x1a\nfake-png-body").unwrap();
        let png_yec = dir.join("secret.png.yec");

        encrypt_to_binary(
            &EncryptRequest {
                input_path: png_src.display().to_string(),
                output_path: png_yec.display().to_string(),
                cipher: CipherSuite::XChaCha20Poly1305,
                key_mode: KeyMode::Passphrase,
                kdf_preset: KdfPreset::Standard,
                compress: true,
                compression_algo: Some(CompressionAlgo::Zstd),
                zstd_level: Some(ZstdLevel::Fast),
                passphrase: Some("mem-pass".into()),
                recipient_public_keys_b64: vec![],
                keyfile_path: None,
                shred_original: false,
                shred_passes: 1,
                max_failed_attempts: 0,
                expires_at_unix: 0,
                shred_on_expiry: false,
                anonymize_metadata: false,
            },
            |_| {},
        )
        .unwrap();

        let prev = decrypt_to_memory_preview(
            &DecryptRequest {
                input_path: png_yec.display().to_string(),
                output_dir: String::new(),
                passphrase: Some("mem-pass".into()),
                key_id: None,
                key_passphrase: None,
                keyfile_path: None,
                selected_paths: None,
                allow_extreme_ratio: false,
            },
            None,
            |_| {},
        )
        .unwrap();
        assert_eq!(prev.preview_kind, "image");
        assert_eq!(prev.mime_type, "image/png");
        assert!(prev.data_b64.is_some());

        // Folder archive single-entry text preview
        let folder = dir.join("proj");
        fs::create_dir_all(&folder).unwrap();
        fs::write(folder.join("notes.md"), b"# Top Secret").unwrap();
        let folder_yec = dir.join("proj.yec");

        encrypt_to_binary(
            &EncryptRequest {
                input_path: folder.display().to_string(),
                output_path: folder_yec.display().to_string(),
                cipher: CipherSuite::XChaCha20Poly1305,
                key_mode: KeyMode::Passphrase,
                kdf_preset: KdfPreset::Standard,
                compress: true,
                compression_algo: Some(CompressionAlgo::Zstd),
                zstd_level: Some(ZstdLevel::Fast),
                passphrase: Some("mem-pass".into()),
                recipient_public_keys_b64: vec![],
                keyfile_path: None,
                shred_original: false,
                shred_passes: 1,
                max_failed_attempts: 0,
                expires_at_unix: 0,
                shred_on_expiry: false,
                anonymize_metadata: false,
            },
            |_| {},
        )
        .unwrap();

        let prev_txt = decrypt_to_memory_preview(
            &DecryptRequest {
                input_path: folder_yec.display().to_string(),
                output_dir: String::new(),
                passphrase: Some("mem-pass".into()),
                key_id: None,
                key_passphrase: None,
                keyfile_path: None,
                selected_paths: Some(vec!["proj/notes.md".into()]),
                allow_extreme_ratio: false,
            },
            None,
            |_| {},
        )
        .unwrap();
        assert_eq!(prev_txt.preview_kind, "text");
        assert_eq!(prev_txt.text_content.as_deref(), Some("# Top Secret"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn metadata_strip_pdf_office_and_folder_batch() {
        use super::metadata::{
            collect_supported_metadata_files, inspect_file_metadata, strip_file_metadata,
        };
        use std::io::Write as _;
        use zip::write::SimpleFileOptions;
        use zip::ZipWriter;

        let dir = temp_dir("meta_pdf_office");
        let sub = dir.join("docs");
        fs::create_dir_all(&sub).unwrap();

        // 1. Minimal PDF with /Author, /Creator, /CreationDate and XMP
        let pdf_path = sub.join("report.pdf");
        let pdf_bytes = b"%PDF-1.4\n1 0 obj\n<< /Author (Alice Smith) /Creator (Acrobat) /CreationDate (D:20260101120000Z) >>\nendobj\n<x:xmpmeta><rdf:RDF>secret</rdf:RDF></x:xmpmeta>\n%%EOF\n";
        fs::write(&pdf_path, pdf_bytes).unwrap();

        let pdf_rep = inspect_file_metadata(&pdf_path).unwrap();
        assert!(pdf_rep.has_metadata);
        assert!(pdf_rep.found_tags.iter().any(|t| t == "/Author"));
        assert!(pdf_rep.found_tags.iter().any(|t| t == "XMP Metadata"));

        let pdf_clean = sub.join("report_clean.pdf");
        let pdf_res = strip_file_metadata(&pdf_path, &pdf_clean).unwrap();
        assert_eq!(pdf_res.original_size, pdf_res.cleaned_size);
        let cleaned_pdf_bytes = fs::read(&pdf_clean).unwrap();
        assert!(!String::from_utf8_lossy(&cleaned_pdf_bytes).contains("Alice Smith"));
        assert!(!String::from_utf8_lossy(&cleaned_pdf_bytes).contains("Acrobat"));

        // 2. Minimal DOCX with core.xml, app.xml, and custom.xml
        let docx_path = sub.join("memo.docx");
        {
            let f = fs::File::create(&docx_path).unwrap();
            let mut zw = ZipWriter::new(f);
            let opts = SimpleFileOptions::default();
            zw.start_file("[Content_Types].xml", opts).unwrap();
            zw.write_all(b"<Types/>").unwrap();
            zw.start_file("docProps/core.xml", opts).unwrap();
            zw.write_all(b"<cp:coreProperties><dc:creator>Bob</dc:creator></cp:coreProperties>").unwrap();
            zw.start_file("docProps/app.xml", opts).unwrap();
            zw.write_all(b"<Properties><Company>Acme Corp</Company></Properties>").unwrap();
            zw.start_file("docProps/custom.xml", opts).unwrap();
            zw.write_all(b"<Properties/>").unwrap();
            zw.finish().unwrap();
        }

        let docx_clean = sub.join("memo_clean.docx");
        let docx_res = strip_file_metadata(&docx_path, &docx_clean).unwrap();
        assert!(docx_res.removed_tags.len() >= 2);
        let docx_rep_after = inspect_file_metadata(&docx_clean).unwrap();
        assert!(!docx_rep_after.has_metadata);

        // 3. Folder batch scan skips *_clean.* and finds supported files
        let found = collect_supported_metadata_files(&[sub.display().to_string()]);
        assert_eq!(found.len(), 2);

        let _ = fs::remove_dir_all(&dir);
    }
}
