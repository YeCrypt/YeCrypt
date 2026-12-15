pub mod container;
pub mod kdf;
pub mod pqc;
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
            recipient_public_key_b64: None,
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
            recipient_public_key_b64: Some(keypair.public_key_b64.clone()),
        };
        let enc_res = encrypt_to_binary(&enc_req, |_| {}).unwrap();
        assert_eq!(enc_res.source_kind, SourceKind::FolderArchive);

        let dec_req = DecryptRequest {
            input_path: bin.display().to_string(),
            output_dir: out.display().to_string(),
            passphrase: Some("file-secret".into()),
            key_id: Some(keypair.id.clone()),
            key_passphrase: Some("key-secret".into()),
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
}
