use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use russh::client::{self, AuthResult, Handle};
use russh::keys::{
    HashAlg, PrivateKeyWithHashAlg, PublicKeyOrCertificate, decode_secret_key,
};
use russh::{ChannelMsg, Disconnect};
use tokio::sync::Mutex;

use super::models::SshAuth;

const DEFAULT_CMD_TIMEOUT: Duration = Duration::from_secs(25);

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

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct PoolKey {
    host: String,
    port: u16,
    username: String,
    auth_sig: u64,
    expected_fp: Option<String>,
}

impl PoolKey {
    fn new(
        host: &str,
        port: u16,
        username: &str,
        auth: &SshAuth,
        expected_fingerprint: Option<&str>,
    ) -> Self {
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        match auth {
            SshAuth::Password { password } => {
                0u8.hash(&mut hasher);
                password.hash(&mut hasher);
            }
            SshAuth::PrivateKey { key_pem, passphrase } => {
                1u8.hash(&mut hasher);
                key_pem.hash(&mut hasher);
                passphrase.hash(&mut hasher);
            }
            SshAuth::PrivateKeyPath { path, passphrase } => {
                2u8.hash(&mut hasher);
                path.hash(&mut hasher);
                passphrase.hash(&mut hasher);
            }
        }
        Self {
            host: host.to_string(),
            port,
            username: username.to_string(),
            auth_sig: hasher.finish(),
            expected_fp: expected_fingerprint.map(|s| s.to_string()),
        }
    }
}

static SSH_POOL: OnceLock<Mutex<HashMap<PoolKey, Arc<SshSession>>>> = OnceLock::new();

fn ssh_pool() -> &'static Mutex<HashMap<PoolKey, Arc<SshSession>>> {
    SSH_POOL.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Returns a cached active `SshSession` from the pool, or establishes a new one.
pub async fn get_pooled_session(
    host: &str,
    port: u16,
    username: &str,
    auth: &SshAuth,
    expected_fingerprint: Option<&str>,
) -> Result<Arc<SshSession>> {
    let key = PoolKey::new(host, port, username, auth, expected_fingerprint);
    {
        let mut pool = ssh_pool().lock().await;
        if let Some(existing) = pool.get(&key) {
            if !existing.is_closed() {
                return Ok(existing.clone());
            }
            pool.remove(&key);
        }
    }

    let session = Arc::new(
        SshSession::connect(host, port, username, auth, expected_fingerprint).await?,
    );
    let mut pool = ssh_pool().lock().await;
    pool.insert(key, session.clone());
    Ok(session)
}

/// Evicts any cached SSH session for the given target (e.g., on channel error or config change).
pub async fn invalidate_pooled_session(host: &str, port: u16, username: &str) {
    let mut pool = ssh_pool().lock().await;
    pool.retain(|k, _| !(k.host == host && k.port == port && k.username == username));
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

    pub fn is_closed(&self) -> bool {
        self.handle.is_closed()
    }

    /// Executes a shell command on the remote server with the default 25s timeout.
    pub async fn exec(&self, command: &str) -> Result<CommandOutput> {
        self.exec_with_timeout(command, DEFAULT_CMD_TIMEOUT).await
    }

    /// Executes a shell command on the remote server with a custom timeout.
    pub async fn exec_with_timeout(
        &self,
        command: &str,
        timeout: Duration,
    ) -> Result<CommandOutput> {
        self.exec_with_input(command, timeout, None).await
    }

    pub(super) async fn exec_with_input(
        &self,
        command: &str,
        timeout: Duration,
        input: Option<&[u8]>,
    ) -> Result<CommandOutput> {
        let fut = async {
            let mut channel = self
                .handle
                .channel_open_session()
                .await
                .context("Failed to open SSH session channel")?;

            channel
                .exec(true, command)
                .await
                .context("Failed to execute remote SSH command")?;
            if let Some(bytes) = input {
                channel.data(bytes).await?;
                channel.eof().await?;
            }

            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let mut exit_code = None;

            while let Some(msg) = channel.wait().await {
                match msg {
                    ChannelMsg::Data { data } => stdout.extend_from_slice(&data),
                    ChannelMsg::ExtendedData { data, ext } => {
                        if ext == 1 {
                            stderr.extend_from_slice(&data);
                        }
                    }
                    ChannelMsg::ExitStatus { exit_status } => {
                        exit_code = Some(exit_status);
                    }
                    _ => {}
                }
            }

            if input.is_some() && exit_code.is_none() {
                return Err(anyhow!("SSH disconnected before confirming the write"));
            }
            Ok::<CommandOutput, anyhow::Error>(CommandOutput {
                exit_code: exit_code.unwrap_or_default(),
                stdout: String::from_utf8_lossy(&stdout).to_string(),
                stderr: String::from_utf8_lossy(&stderr).to_string(),
            })
        };

        tokio::time::timeout(timeout, fut)
            .await
            .map_err(|_| anyhow!("SSH command timed out after {}s", timeout.as_secs()))?
    }

    /// Executes a command with default timeout and returns an error if exit code is non-zero.
    pub async fn exec_checked(&self, command: &str) -> Result<String> {
        self.exec_checked_with_timeout(command, DEFAULT_CMD_TIMEOUT)
            .await
    }

    /// Executes a command with custom timeout and returns an error if exit code is non-zero.
    pub async fn exec_checked_with_timeout(
        &self,
        command: &str,
        timeout: Duration,
    ) -> Result<String> {
        let out = self.exec_with_timeout(command, timeout).await?;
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

    /// Writes bytes to a remote file path safely via base64 encoding, optionally using `sudo -n`.
    pub async fn write_file(&self, remote_path: &str, content: &[u8], use_sudo: bool) -> Result<()> {
        let encoded = STANDARD.encode(content);
        let escaped = remote_path.replace('\'', "'\\''");
        let sudo = if use_sudo { "sudo -n " } else { "" };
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
