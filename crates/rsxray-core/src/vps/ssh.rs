use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use russh::client::{self, AuthResult, Handle};
use russh::keys::{
    HashAlg, PrivateKeyWithHashAlg, PublicKeyOrCertificate, decode_secret_key,
};
use russh::{ChannelMsg, Disconnect};

use super::models::SshAuth;

struct ClientHandler {
    expected_fingerprint: Option<String>,
    observed_fingerprint: Arc<std::sync::Mutex<Option<String>>>,
}

impl client::Handler for ClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> std::result::Result<bool, Self::Error> {
        let fp = match server_public_key {
            PublicKeyOrCertificate::PublicKey { key, .. } => {
                key.fingerprint(HashAlg::Sha256).to_string()
            }
            PublicKeyOrCertificate::Certificate(cert) => {
                cert.public_key().fingerprint(HashAlg::Sha256).to_string()
            }
        };
        if let Ok(mut slot) = self.observed_fingerprint.lock() {
            *slot = Some(fp.clone());
        }
        if let Some(expected) = &self.expected_fingerprint {
            if expected != &fp {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

/// Result of executing a command on a remote VPS via SSH.
#[derive(Debug, Clone)]
pub struct CommandOutput {
    pub exit_code: u32,
    pub stdout: String,
    pub stderr: String,
}

/// Asynchronous SSH session wrapper built on `russh`.
pub struct SshSession {
    handle: Handle<ClientHandler>,
    pub host_key_fingerprint: Option<String>,
}

impl SshSession {
    /// Connects and authenticates to an SSH server with TOFU host-key verification.
    pub async fn connect(
        host: &str,
        port: u16,
        username: &str,
        auth: &SshAuth,
        expected_fingerprint: Option<&str>,
    ) -> Result<Self> {
        let mut config = client::Config::default();
        config.inactivity_timeout = Some(Duration::from_secs(30));
        config.keepalive_interval = Some(Duration::from_secs(10));
        let config = Arc::new(config);

        let observed = Arc::new(std::sync::Mutex::new(None));
        let handler = ClientHandler {
            expected_fingerprint: expected_fingerprint.map(|s| s.to_string()),
            observed_fingerprint: observed.clone(),
        };

        let connect_res = tokio::time::timeout(
            Duration::from_secs(15),
            client::connect(config, (host, port), handler),
        )
        .await
        .map_err(|_| anyhow!("SSH connection timed out ({}:{})", host, port))?;

        let observed_fp = observed.lock().ok().and_then(|g| g.clone());
        let mut handle = match connect_res {
            Ok(h) => h,
            Err(e) => {
                if let (Some(exp), Some(got)) = (expected_fingerprint, &observed_fp) {
                    if exp != got {
                        return Err(anyhow!("HOST_KEY_MISMATCH: expected {exp}, got {got}"));
                    }
                }
                return Err(e).with_context(|| format!("Failed to connect to {}:{}", host, port));
            }
        };

        let auth_result = match auth {
            SshAuth::Password { password } => {
                handle
                    .authenticate_password(username, password)
                    .await
                    .context("SSH password authentication error")?
            }
            SshAuth::PrivateKey { key_pem, passphrase } => {
                let key = decode_secret_key(key_pem, passphrase.as_deref())
                    .context("Failed to parse SSH private key")?;
                let hash_alg = handle
                    .best_supported_rsa_hash()
                    .await
                    .ok()
                    .flatten()
                    .flatten();
                let key_with_hash = PrivateKeyWithHashAlg::new(Arc::new(key), hash_alg);
                handle
                    .authenticate_publickey(username, key_with_hash)
                    .await
                    .context("SSH public key authentication error")?
            }
            SshAuth::PrivateKeyPath { path, passphrase } => {
                let raw = std::fs::read_to_string(path)
                    .with_context(|| format!("Failed to read SSH key file: {}", path))?;
                let normalized = raw.trim_start_matches('\u{feff}').replace("\r\n", "\n");
                let key = decode_secret_key(&normalized, passphrase.as_deref())
                    .with_context(|| format!("Failed to parse SSH key file: {}", path))?;
                let hash_alg = handle
                    .best_supported_rsa_hash()
                    .await
                    .ok()
                    .flatten()
                    .flatten();
                let key_with_hash = PrivateKeyWithHashAlg::new(Arc::new(key), hash_alg);
                handle
                    .authenticate_publickey(username, key_with_hash)
                    .await
                    .context("SSH public key authentication error")?
            }
        };

        if !matches!(auth_result, AuthResult::Success) {
            return Err(anyhow!(
                "SSH authentication failed for {}@{}:{}",
                username,
                host,
                port
            ));
        }

        Ok(Self {
            handle,
            host_key_fingerprint: observed_fp,
        })
    }

    /// Executes a shell command on the remote server and captures stdout, stderr, and exit code.
    pub async fn exec(&self, command: &str) -> Result<CommandOutput> {
        let mut channel = self
            .handle
            .channel_open_session()
            .await
            .context("Failed to open SSH session channel")?;

        channel
            .exec(true, command)
            .await
            .context("Failed to execute remote SSH command")?;

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut exit_code = 0u32;

        while let Some(msg) = channel.wait().await {
            match msg {
                ChannelMsg::Data { data } => stdout.extend_from_slice(&data),
                ChannelMsg::ExtendedData { data, ext } => {
                    if ext == 1 {
                        stderr.extend_from_slice(&data);
                    }
                }
                ChannelMsg::ExitStatus { exit_status } => {
                    exit_code = exit_status;
                }
                _ => {}
            }
        }

        Ok(CommandOutput {
            exit_code,
            stdout: String::from_utf8_lossy(&stdout).to_string(),
            stderr: String::from_utf8_lossy(&stderr).to_string(),
        })
    }

    /// Executes a command and returns an error if exit code is non-zero.
    pub async fn exec_checked(&self, command: &str) -> Result<String> {
        let out = self.exec(command).await?;
        if out.exit_code != 0 {
            let err_msg = if out.stderr.trim().is_empty() {
                out.stdout.trim().to_string()
            } else {
                out.stderr.trim().to_string()
            };
            return Err(anyhow!(
                "Remote command failed (exit {}): {}",
                out.exit_code,
                err_msg
            ));
        }
        Ok(out.stdout)
    }

    /// Writes bytes to a remote file path safely via base64 encoding, optionally using `sudo`.
    pub async fn write_file(&self, remote_path: &str, content: &[u8], use_sudo: bool) -> Result<()> {
        let encoded = STANDARD.encode(content);
        let escaped = remote_path.replace('\'', "'\\''");
        let sudo = if use_sudo { "sudo " } else { "" };
        let cmd = format!(
            "{sudo}mkdir -p \"$(dirname '{escaped}')\" && printf '%s' '{encoded}' | base64 -d | {sudo}tee '{escaped}' >/dev/null"
        );
        self.exec_checked(&cmd).await?;
        Ok(())
    }

    /// Reads a remote UTF-8 file if it exists.
    pub async fn read_file(&self, remote_path: &str) -> Result<String> {
        let cmd = format!("cat '{}'", remote_path.replace('\'', "'\\''"));
        self.exec_checked(&cmd).await
    }

    /// Gracefully closes the SSH connection.
    pub async fn disconnect(self) {
        let _ = self
            .handle
            .disconnect(Disconnect::ByApplication, "", "en")
            .await;
    }
}
