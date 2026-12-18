//! SFTP destination (any SSH server). Authenticates with a password or a private key and pins the
//! server's host key on first use: if it ever changes, the connection is refused.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::Path;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD_NO_PAD;
use base64::Engine as _;
use rand::rngs::SysRng;
use rand_core::{Rng as _, UnwrapErr};
use ssh2::{HashType, OpenFlags, OpenType, RenameFlags, Session, Sftp};

use crate::error::{Result, YeCryptError};

#[derive(Debug, Clone)]
pub struct SftpConfig {
    pub host: String,
    pub port: u16,
    pub username: String,
    /// Directory on the server, relative to the login directory unless it starts with `/`.
    pub remote_dir: String,
    pub password: Option<String>,
    /// PEM text of a private key (used instead of the password when present).
    pub private_key: Option<String>,
    pub key_passphrase: Option<String>,
    /// Pinned host key fingerprint (`SHA256:...`); `None` on first connection.
    pub known_host_key: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SftpEntry {
    pub path: String,
    pub name: String,
    pub size: u64,
    pub modified_unix: u64,
}

pub struct SftpConnection {
    sftp: Sftp,
    _session: Session,
    dir: String,
    /// Fingerprint the server presented, in OpenSSH's `SHA256:` format.
    pub host_key: String,
}

fn ssh_err(what: &str, e: impl std::fmt::Display) -> YeCryptError {
    YeCryptError::PqcError(format!("SFTP {what}: {e}"))
}

/// OpenSSH-style fingerprint of a SHA-256 host key hash.
pub fn format_fingerprint(sha256: &[u8]) -> String {
    format!("SHA256:{}", STANDARD_NO_PAD.encode(sha256))
}

fn join_remote(dir: &str, name: &str) -> String {
    let dir = dir.trim_end_matches('/');
    if dir.is_empty() {
        name.to_string()
    } else {
        format!("{dir}/{name}")
    }
}

impl SftpConfig {
    pub fn from_settings(
        secret: &str,
        settings: &std::collections::HashMap<String, String>,
    ) -> Result<Self> {
        let get = |k: &str| settings.get(k).map(|s| s.trim().to_string()).unwrap_or_default();
        let host = get("host");
        let username = get("username");
        if host.is_empty() || username.is_empty() {
            return Err(YeCryptError::InvalidKey("Enter the SFTP host and username.".into()));
        }
        if secret.trim().is_empty() {
            return Err(YeCryptError::InvalidKey("Enter a password or paste a private key.".into()));
        }
        let port = match get("port").as_str() {
            "" => 22,
            p => p
                .parse::<u16>()
                .ok()
                .filter(|p| *p > 0)
                .ok_or_else(|| YeCryptError::InvalidKey("The port must be between 1 and 65535.".into()))?,
        };
        let is_key = get("authMethod") == "key";
        let key_pass = settings.get("secret_keyPassphrase").filter(|s| !s.is_empty()).cloned();
        let dir = get("remoteDir");
        Ok(Self {
            host,
            port,
            username,
            remote_dir: if dir.is_empty() { "yecrypt".into() } else { dir },
            password: (!is_key).then(|| secret.to_string()),
            private_key: is_key.then(|| secret.to_string()),
            key_passphrase: key_pass,
            known_host_key: Some(get("hostKey")).filter(|s| !s.is_empty()),
        })
    }

    pub fn connect(&self) -> Result<SftpConnection> {
        let addr = (self.host.as_str(), self.port)
            .to_socket_addrs()
            .map_err(|e| ssh_err("host lookup", e))?
            .next()
            .ok_or_else(|| ssh_err("host lookup", "no address found"))?;
        let tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(15))
            .map_err(|e| ssh_err("connection", e))?;
        tcp.set_read_timeout(Some(Duration::from_secs(60))).ok();
        tcp.set_write_timeout(Some(Duration::from_secs(60))).ok();

        let mut session = Session::new().map_err(|e| ssh_err("session", e))?;
        session.set_tcp_stream(tcp);
        session.handshake().map_err(|e| ssh_err("handshake", e))?;

        let hash = session
            .host_key_hash(HashType::Sha256)
            .ok_or_else(|| ssh_err("host key", "the server did not present one"))?;
        let host_key = format_fingerprint(hash);
        if let Some(known) = &self.known_host_key {
            if known != &host_key {
                return Err(YeCryptError::PqcError(format!(
                    "SFTP host key changed for {}! Expected {known}, got {host_key}. \
Someone may be intercepting the connection; clear the pinned key in the settings only if you trust the change.",
                    self.host
                )));
            }
        }

        if let Some(pem) = &self.private_key {
            // libssh2 only reads keys from files on every platform, so the key touches disk
            // briefly (owner-only, shredded right after authentication).
            let mut raw = [0u8; 8];
            UnwrapErr(SysRng).fill_bytes(&mut raw);
            let tmp = std::env::temp_dir().join(format!("yec-sftp-{}.key", hex::encode(raw)));
            std::fs::write(&tmp, pem).map_err(|e| ssh_err("key file", e))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
            }
            let result = session.userauth_pubkey_file(
                &self.username,
                None,
                &tmp,
                self.key_passphrase.as_deref(),
            );
            let _ = crate::crypto::shredder::shred_path(&tmp, 1);
            let _ = std::fs::remove_file(&tmp);
            result.map_err(|e| ssh_err("key authentication", e))?;
        } else {
            session
                .userauth_password(&self.username, self.password.as_deref().unwrap_or(""))
                .map_err(|e| ssh_err("password authentication", e))?;
        }
        if !session.authenticated() {
            return Err(ssh_err("authentication", "the server rejected the credentials"));
        }

        let sftp = session.sftp().map_err(|e| ssh_err("subsystem", e))?;
        let dir = self.remote_dir.clone();
        if !dir.is_empty() && sftp.stat(Path::new(&dir)).is_err() {
            sftp.mkdir(Path::new(&dir), 0o700)
                .map_err(|e| ssh_err("create directory", e))?;
        }
        Ok(SftpConnection { sftp, _session: session, dir, host_key })
    }
}

impl SftpConnection {
    pub fn list(&self) -> Result<Vec<SftpEntry>> {
        let dir = if self.dir.is_empty() { "." } else { self.dir.as_str() };
        let entries = self.sftp.readdir(Path::new(dir)).map_err(|e| ssh_err("listing", e))?;
        Ok(entries
            .into_iter()
            .filter(|(_, st)| st.is_file())
            .filter_map(|(p, st)| {
                let name = p.file_name()?.to_string_lossy().into_owned();
                Some(SftpEntry {
                    path: join_remote(&self.dir, &name),
                    name,
                    size: st.size.unwrap_or(0),
                    modified_unix: st.mtime.unwrap_or(0),
                })
            })
            .collect())
    }

    /// Uploads via a `.part` file and renames it, so a failed upload never replaces a good file.
    pub fn put(&self, name: &str, data: &[u8]) -> Result<SftpEntry> {
        let path = join_remote(&self.dir, name);
        let part = format!("{path}.part");
        let total = data.len() as u64;
        {
            let mut f = self
                .sftp
                .open_mode(
                    Path::new(&part),
                    OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::TRUNCATE,
                    0o600,
                    OpenType::File,
                )
                .map_err(|e| ssh_err("upload", e))?;
            let mut done = 0u64;
            for chunk in data.chunks(256 * 1024) {
                if let Err(e) = crate::jobs::check_cancelled() {
                    drop(f);
                    let _ = self.sftp.unlink(Path::new(&part));
                    return Err(e);
                }
                f.write_all(chunk).map_err(|e| ssh_err("upload", e))?;
                done += chunk.len() as u64;
                crate::jobs::report("Uploading to SFTP", done, total);
            }
            f.flush().map_err(|e| ssh_err("upload", e))?;
        }
        let flags = Some(RenameFlags::OVERWRITE | RenameFlags::ATOMIC | RenameFlags::NATIVE);
        if self.sftp.rename(Path::new(&part), Path::new(&path), flags).is_err() {
            let _ = self.sftp.unlink(Path::new(&path));
            self.sftp
                .rename(Path::new(&part), Path::new(&path), None)
                .map_err(|e| ssh_err("finalize upload", e))?;
        }
        Ok(SftpEntry {
            path,
            name: name.to_string(),
            size: total,
            modified_unix: chrono::Utc::now().timestamp().max(0) as u64,
        })
    }

    pub fn get(&self, path: &str) -> Result<Vec<u8>> {
        let mut f = self.sftp.open(Path::new(path)).map_err(|e| ssh_err("download", e))?;
        let mut out = Vec::new();
        f.read_to_end(&mut out).map_err(|e| ssh_err("download", e))?;
        Ok(out)
    }

    pub fn delete(&self, path: &str) -> Result<()> {
        self.sftp.unlink(Path::new(path)).map_err(|e| ssh_err("delete", e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn settings(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    #[test]
    fn fingerprint_uses_openssh_format() {
        // OpenSSH prints unpadded standard base64 after "SHA256:".
        let fp = format_fingerprint(&[0xfb; 32]);
        assert!(fp.starts_with("SHA256:"));
        assert!(!fp.contains('='));
        assert_eq!(fp.len(), "SHA256:".len() + 43);
    }

    #[test]
    fn config_validation_and_auth_selection() {
        assert!(SftpConfig::from_settings("pw", &settings(&[])).is_err(), "host + user required");
        let base = [("host", "files.example.com"), ("username", "me")];
        assert!(SftpConfig::from_settings("", &settings(&base)).is_err(), "secret required");

        let c = SftpConfig::from_settings("pw", &settings(&base)).unwrap();
        assert_eq!((c.port, c.remote_dir.as_str()), (22, "yecrypt"));
        assert_eq!(c.password.as_deref(), Some("pw"));
        assert!(c.private_key.is_none() && c.known_host_key.is_none());

        let mut with_key = base.to_vec();
        with_key.extend([("authMethod", "key"), ("port", "2222"), ("hostKey", "SHA256:abc"), ("remoteDir", "/backups")]);
        let mut s = settings(&with_key);
        s.insert("secret_keyPassphrase".into(), "kp".into());
        let c = SftpConfig::from_settings("-----BEGIN KEY-----", &s).unwrap();
        assert_eq!((c.port, c.remote_dir.as_str()), (2222, "/backups"));
        assert!(c.password.is_none());
        assert_eq!(c.private_key.as_deref(), Some("-----BEGIN KEY-----"));
        assert_eq!(c.key_passphrase.as_deref(), Some("kp"));
        assert_eq!(c.known_host_key.as_deref(), Some("SHA256:abc"));

        let mut bad = settings(&base);
        bad.insert("port".into(), "70000".into());
        assert!(SftpConfig::from_settings("pw", &bad).is_err());
    }

    #[test]
    fn remote_paths_join_cleanly() {
        assert_eq!(join_remote("yecrypt", "a.yec"), "yecrypt/a.yec");
        assert_eq!(join_remote("/data/", "a.yec"), "/data/a.yec");
        assert_eq!(join_remote("", "a.yec"), "a.yec");
    }
}
