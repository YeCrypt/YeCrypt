pub mod container;
pub mod generator;
pub mod hasher;
pub mod kdf;
pub mod pqc;
pub mod shamir;
pub mod shredder;
pub mod signatures;
pub mod splitter;
pub mod types;

#[cfg(test)]
mod tests {
    use super::container::{decrypt_from_binary, encrypt_to_binary, inspect_binary};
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
            },
            None,
            |_| {},
        )
        .unwrap();
        assert_eq!(fs::read(&dec.restored_path).unwrap(), payload);

        let _ = fs::remove_dir_all(&dir);
    }
}
