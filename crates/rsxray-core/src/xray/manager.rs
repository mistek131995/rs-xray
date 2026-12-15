use std::io::{Cursor, Read};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::process::{Child, Command};
use tokio::sync::mpsc::UnboundedSender;

use crate::models::{CoreKind, InstalledCore, RemoteCoreRelease};

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x08000000;

/// Manages downloading, switching, and running `xray-core` versions.
pub struct CoreManager {
    cores_dir: PathBuf,
    runtime_dir: PathBuf,
    child: Option<Child>,
    #[cfg(test)]
    fake_running: bool,
    #[cfg(test)]
    fake_start: Option<Box<dyn FnMut(&serde_json::Value) -> Result<()> + Send>>,
}

impl CoreManager {
    pub fn new(base_data_dir: &Path) -> Self {
        Self {
            cores_dir: base_data_dir.join("cores").join("xray"),
            runtime_dir: base_data_dir.join("runtime"),
            child: None,
            #[cfg(test)]
            fake_running: false,
            #[cfg(test)]
            fake_start: None,
        }
    }

    #[cfg(all(windows, test))]
    pub(crate) fn set_fake_start(
        &mut self,
        f: impl FnMut(&serde_json::Value) -> Result<()> + Send + 'static,
    ) {
        self.fake_start = Some(Box::new(f));
    }

    pub fn cores_dir(&self) -> &Path {
        &self.cores_dir
    }

    /// Lists all locally installed Xray core versions.
    pub fn list_installed_versions(&self) -> Result<Vec<InstalledCore>> {
        if !self.cores_dir.exists() {
            return Ok(Vec::new());
        }

        let bin_name = xray_binary_name();
        let mut versions = Vec::new();
        for entry in std::fs::read_dir(&self.cores_dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.is_dir() && !entry.file_name().to_string_lossy().starts_with('.') {
                let bin_path = path.join(bin_name);
                if complete_install(&path) {
                    if let Some(version) = path.file_name().and_then(|n| n.to_str()) {
                        versions.push(InstalledCore {
                            kind: CoreKind::Xray,
                            version: version.to_string(),
                            binary_path: bin_path.to_string_lossy().into_owned(),
                        });
                    }
                }
            }
        }

        versions.sort_by(|a, b| b.version.cmp(&a.version));
        Ok(versions)
    }

    /// Fetches the latest Xray-core releases from GitHub.
    pub async fn fetch_available_releases() -> Result<Vec<RemoteCoreRelease>> {
        #[derive(Deserialize)]
        struct GhAsset {
            name: String,
            browser_download_url: String,
            size: u64,
        }
        #[derive(Deserialize)]
        struct GhRelease {
            tag_name: String,
            published_at: String,
            assets: Vec<GhAsset>,
        }

        let target_asset = expected_xray_asset_name();
        let client = reqwest::Client::builder()
            .user_agent("RsXray/0.1")
            .timeout(Duration::from_secs(15))
            .build()?;

        let releases: Vec<GhRelease> = client
            .get("https://api.github.com/repos/XTLS/Xray-core/releases?per_page=15")
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;

        let mut result = Vec::new();
        for rel in releases {
            if let Some(asset) = rel.assets.into_iter().find(|a| a.name == target_asset) {
                result.push(RemoteCoreRelease {
                    tag_name: rel.tag_name,
                    published_at: rel.published_at.chars().take(10).collect(),
                    download_url: asset.browser_download_url,
                    asset_name: asset.name,
                    size_bytes: asset.size,
                });
            }
        }
        Ok(result)
    }

    /// Downloads and extracts a specific Xray-core release into `cores/xray/<tag_name>/`.
    pub async fn install_release(&self, release: &RemoteCoreRelease) -> Result<InstalledCore> {
        let target_dir = self.cores_dir.join(&release.tag_name);
        anyhow::ensure!(
            release.tag_name.starts_with('v')
                && release
                    .tag_name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b)),
            "Invalid core version"
        );
        anyhow::ensure!(
            !complete_install(&target_dir),
            "Core version already installed"
        );
        std::fs::create_dir_all(&self.cores_dir)?;
        let staging = tempfile::tempdir_in(&self.cores_dir)?;

        let client = reqwest::Client::builder()
            .user_agent("RsXray/0.1")
            .timeout(Duration::from_secs(120))
            .build()?;

        let bytes = client
            .get(&release.download_url)
            .send()
            .await?
            .error_for_status()?
            .bytes()
            .await?;

        let digest = client
            .get(format!("{}.dgst", release.download_url))
            .send()
            .await?
            .error_for_status()?
            .text()
            .await?;
        verify_digest(&bytes, &digest)?;
        let dir_clone = staging.path().to_owned();
        tokio::task::spawn_blocking(move || extract_xray_zip(&bytes, &dir_clone)).await??;

        let binary = staging.path().join(xray_binary_name());
        for name in [xray_binary_name(), "geoip.dat", "geosite.dat"] {
            anyhow::ensure!(
                staging.path().join(name).metadata()?.len() > 0,
                "Empty core file: {name}"
            );
        }
        let mut cmd = Command::new(binary);
        #[cfg(windows)]
        cmd.creation_flags(CREATE_NO_WINDOW);
        let output = tokio::time::timeout(
            Duration::from_secs(10),
            cmd.arg("version").kill_on_drop(true).output(),
        )
        .await??;
        let version = release
            .tag_name
            .trim_start_matches('v')
            .split('-')
            .next()
            .unwrap();
        anyhow::ensure!(
            output.status.success()
                && String::from_utf8_lossy(&output.stdout)
                    .split_whitespace()
                    .nth(1)
                    == Some(version),
            "Unexpected Xray version"
        );
        publish_install(staging.path(), &target_dir)?;
        let bin_path = target_dir.join(xray_binary_name());

        Ok(InstalledCore {
            kind: CoreKind::Xray,
            version: release.tag_name.clone(),
            binary_path: bin_path.to_string_lossy().into_owned(),
        })
    }

    /// Removes an installed core version directory.
    pub fn delete_version(&self, version: &str) -> Result<()> {
        let dir = self.cores_dir.join(version);
        if dir.exists() {
            std::fs::remove_dir_all(dir)?;
        }
        Ok(())
    }

    /// Start Xray and wait for both local listeners before publishing the session.
    pub async fn start(
        &mut self,
        binary_path: &Path,
        config_json: &serde_json::Value,
        socks_port: u16,
        http_port: u16,
        log_tx: UnboundedSender<String>,
    ) -> Result<()> {
        self.stop().await;

        #[cfg(test)]
        if let Some(fake) = &mut self.fake_start {
            return match fake(config_json) {
                Ok(()) => {
                    self.fake_running = true;
                    Ok(())
                }
                Err(err) => {
                    self.fake_running = false;
                    Err(err)
                }
            };
        }

        if !binary_path.exists() {
            bail!("Xray binary not found at {}", binary_path.display());
        }
        check_proxy_ports(socks_port, http_port)?;

        std::fs::create_dir_all(&self.runtime_dir)?;
        let config_path = self.runtime_dir.join("active_config.json");
        crate::storage::atomic_write(&config_path, &serde_json::to_vec(config_json)?)?;

        let mut cmd = Command::new(binary_path);
        cmd.arg("run")
            .arg("-c")
            .arg(&config_path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        if let Some(parent) = binary_path.parent() {
            cmd.env("XRAY_LOCATION_ASSET", parent);
        }

        #[cfg(windows)]
        cmd.creation_flags(CREATE_NO_WINDOW);

        let mut child = cmd
            .spawn()
            .inspect_err(|_| {
                let _ = std::fs::remove_file(&config_path);
            })
            .context("Failed to spawn xray process")?;

        if let Some(stdout) = child.stdout.take() {
            let tx = log_tx.clone();
            tokio::spawn(async move {
                let mut lines = BufReader::new(stdout).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    let _ = tx.send(line);
                }
            });
        }

        if let Some(stderr) = child.stderr.take() {
            let tx = log_tx;
            tokio::spawn(async move {
                let mut lines = BufReader::new(stderr).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    let _ = tx.send(format!("[ERR] {line}"));
                }
            });
        }

        self.child = Some(child);
        self.wait_ready(socks_port, http_port).await
    }

    async fn wait_ready(&mut self, socks_port: u16, http_port: u16) -> Result<()> {
        let result = tokio::select! {
            biased;
            error = self.wait_for_exit() => Err(error),
            ready = wait_for_listeners(socks_port, http_port, Duration::from_secs(10)) => ready,
        };
        if result.is_err() {
            self.stop().await;
        }
        result
    }

    /// No exit event is expected between sessions or after an intentional stop.
    pub(crate) async fn wait_for_exit(&mut self) -> anyhow::Error {
        let Some(child) = self.child.as_mut() else {
            return std::future::pending().await;
        };
        match child.wait().await {
            Ok(status) => anyhow::anyhow!("Xray exited unexpectedly ({status})"),
            Err(err) => anyhow::Error::from(err).context("Cannot monitor Xray"),
        }
    }

    /// Stops the running Xray process if active.
    pub async fn stop(&mut self) {
        #[cfg(test)]
        {
            self.fake_running = false;
        }
        if let Some(mut child) = self.child.take() {
            let _ = child.kill().await;
            let _ = child.wait().await;
            let _ = std::fs::remove_file(self.runtime_dir.join("active_config.json"));
        }
    }

    pub fn is_running(&mut self) -> bool {
        #[cfg(test)]
        if self.fake_start.is_some() {
            return self.fake_running;
        }
        if let Some(child) = &mut self.child {
            matches!(child.try_wait(), Ok(None))
        } else {
            false
        }
    }
}

fn check_proxy_ports(socks: u16, http: u16) -> Result<()> {
    if socks == 0 || http == 0 || socks == http {
        bail!("SOCKS5 and HTTP require distinct, nonzero ports");
    }
    // Don't mistake a listener that predates this child for Xray.
    for (name, port) in [("SOCKS5", socks), ("HTTP", http)] {
        std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port))
            .with_context(|| format!("{name} port 127.0.0.1:{port} is unavailable"))?;
    }
    Ok(())
}

async fn wait_for_listeners(socks: u16, http: u16, limit: Duration) -> Result<()> {
    async fn probe(port: u16, is_socks: bool) -> std::io::Result<()> {
        let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await?;
        if is_socks {
            stream.write_all(&[5, 1, 0]).await?;
            let mut reply = [0; 2];
            stream.read_exact(&mut reply).await?;
            if reply != [5, 0] {
                return Err(std::io::ErrorKind::InvalidData.into());
            }
        }
        Ok(())
    }
    tokio::time::timeout(limit, async {
        loop {
            let attempt = async { tokio::try_join!(probe(socks, true), probe(http, false)) };
            if matches!(
                tokio::time::timeout(Duration::from_millis(200), attempt).await,
                Ok(Ok(_))
            ) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
    })
    .await
    .with_context(|| format!("Xray startup timed out (SOCKS5 {socks}, HTTP {http})"))
}

impl Drop for CoreManager {
    fn drop(&mut self) {
        if let Some(child) = &mut self.child {
            let _ = child.start_kill();
        }
    }
}

/// Measures TCP handshake latency to a proxy server in milliseconds.
pub async fn measure_tcp_latency(server: &str, port: u16) -> Option<u64> {
    let addr = format!("{server}:{port}");
    let start = Instant::now();
    match tokio::time::timeout(Duration::from_secs(4), TcpStream::connect(&addr)).await {
        Ok(Ok(_)) => Some(start.elapsed().as_millis() as u64),
        _ => None,
    }
}

/// Measures end-to-end HTTP latency through the active local SOCKS5 proxy (`cp.cloudflare.com/generate_204`).
pub async fn measure_proxy_url_latency(socks_port: u16) -> Option<u64> {
    let start = Instant::now();
    let fut = async {
        let mut stream = TcpStream::connect(("127.0.0.1", socks_port)).await.ok()?;
        // SOCKS5 greeting: ver=5, nmethods=1, no-auth=0
        stream.write_all(&[0x05, 0x01, 0x00]).await.ok()?;
        let mut resp = [0u8; 2];
        stream.read_exact(&mut resp).await.ok()?;
        if resp != [0x05, 0x00] {
            return None;
        }
        // CONNECT cp.cloudflare.com:80 (ATYP=0x03 domain)
        let host = b"cp.cloudflare.com";
        let mut req = Vec::with_capacity(7 + host.len());
        req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, host.len() as u8]);
        req.extend_from_slice(host);
        req.extend_from_slice(&80u16.to_be_bytes());
        stream.write_all(&req).await.ok()?;

        let mut head = [0u8; 4];
        stream.read_exact(&mut head).await.ok()?;
        if head[1] != 0x00 {
            return None;
        }
        match head[3] {
            0x01 => {
                let mut rest = [0u8; 6];
                stream.read_exact(&mut rest).await.ok()?;
            }
            0x03 => {
                let mut len = [0u8; 1];
                stream.read_exact(&mut len).await.ok()?;
                let mut rest = vec![0u8; len[0] as usize + 2];
                stream.read_exact(&mut rest).await.ok()?;
            }
            0x04 => {
                let mut rest = [0u8; 18];
                stream.read_exact(&mut rest).await.ok()?;
            }
            _ => return None,
        }

        stream
            .write_all(b"HEAD /generate_204 HTTP/1.1\r\nHost: cp.cloudflare.com\r\nConnection: close\r\n\r\n")
            .await
            .ok()?;
        let mut buf = [0u8; 64];
        let n = stream.read(&mut buf).await.ok()?;
        let text = std::str::from_utf8(&buf[..n]).ok()?;
        if text.contains("204") || text.contains("200") {
            Some(start.elapsed().as_millis() as u64)
        } else {
            None
        }
    };

    tokio::time::timeout(Duration::from_secs(6), fut)
        .await
        .ok()
        .flatten()
}

/// Queries Xray StatsService via `xray api statsquery` and returns `(uplink_bytes, downlink_bytes)` for `proxy`.
pub async fn query_traffic_stats(binary_path: &Path, api_port: u16) -> Option<(u64, u64)> {
    #[derive(Deserialize)]
    struct StatItem {
        name: String,
        #[serde(default)]
        value: Option<serde_json::Value>,
    }
    #[derive(Deserialize)]
    struct StatsResp {
        #[serde(default)]
        stat: Vec<StatItem>,
    }

    let mut cmd = Command::new(binary_path);
    cmd.args([
        "api",
        "statsquery",
        &format!("--server=127.0.0.1:{api_port}"),
        "--pattern=outbound>>>proxy>>>traffic>>>",
    ])
    .stdout(Stdio::piped())
    .stderr(Stdio::null());

    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);

    let out = tokio::time::timeout(Duration::from_secs(2), cmd.output())
        .await
        .ok()?
        .ok()?;
    if !out.status.success() {
        return None;
    }

    let parsed: StatsResp = serde_json::from_slice(&out.stdout).ok()?;
    let mut up = 0u64;
    let mut down = 0u64;
    for item in parsed.stat {
        let val = match item.value {
            Some(serde_json::Value::Number(n)) => n.as_u64().unwrap_or(0),
            Some(serde_json::Value::String(s)) => s.parse::<u64>().unwrap_or(0),
            _ => 0,
        };
        if item.name.ends_with("uplink") {
            up = val;
        } else if item.name.ends_with("downlink") {
            down = val;
        }
    }
    Some((up, down))
}

fn xray_binary_name() -> &'static str {
    if cfg!(windows) { "xray.exe" } else { "xray" }
}

fn expected_xray_asset_name() -> &'static str {
    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    return "Xray-windows-64.zip";
    #[cfg(all(target_os = "windows", target_arch = "aarch64"))]
    return "Xray-windows-arm64-v8a.zip";
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    return "Xray-linux-64.zip";
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    return "Xray-linux-arm64-v8a.zip";
    #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
    return "Xray-macos-64.zip";
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    return "Xray-macos-arm64-v8a.zip";
}

fn complete_install(dir: &Path) -> bool {
    [xray_binary_name(), "geoip.dat", "geosite.dat"]
        .iter()
        .all(|file| {
            dir.join(file)
                .metadata()
                .is_ok_and(|meta| meta.is_file() && meta.len() != 0)
        })
}

// Called only after the new download has passed checksum, contents and version checks.
fn publish_install(staging: &Path, target: &Path) -> Result<()> {
    let parent = target.parent().context("Missing core directory")?;
    let lock = std::fs::File::options()
        .create(true)
        .write(true)
        .truncate(false)
        .open(parent.join(".install.lock"))?;
    lock.try_lock()
        .context("Another core installation is in progress")?;
    let mut backup = None;
    if target.try_exists()? {
        anyhow::ensure!(
            target.symlink_metadata()?.is_dir(),
            "Invalid core directory"
        );
        anyhow::ensure!(!complete_install(target), "Core version already installed");
        // Preserve unexpected user files in the old directory.
        let previous = parent.join(format!(".incomplete-{}", uuid::Uuid::new_v4()));
        std::fs::rename(target, &previous)?;
        backup = Some(previous);
    }
    if let Err(err) = std::fs::rename(staging, target) {
        if let Some(previous) = backup {
            std::fs::rename(&previous, target).with_context(|| {
                format!("Cannot restore old directory from {}", previous.display())
            })?;
        }
        return Err(err.into());
    }
    if let Some(previous) = backup {
        // Only remove an empty leftover. Never recursively delete its contents.
        let _ = std::fs::remove_dir(previous);
    }
    Ok(())
}

fn verify_digest(bytes: &[u8], digest: &str) -> Result<()> {
    use sha2::{Digest, Sha256};
    let expected = digest
        .lines()
        .filter_map(|line| line.split_once('='))
        .find(|(label, _)| {
            matches!(
                label.trim().to_ascii_uppercase().as_str(),
                "SHA256" | "SHA2-256"
            )
        })
        .context("Missing Xray SHA-256 checksum")?
        .1
        .trim();
    let actual: String = Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    anyhow::ensure!(
        actual.eq_ignore_ascii_case(expected),
        "Xray SHA-256 checksum mismatch"
    );
    Ok(())
}

fn extract_xray_zip(zip_bytes: &[u8], dest_dir: &Path) -> Result<()> {
    let cursor = Cursor::new(zip_bytes);
    let mut archive = zip::ZipArchive::new(cursor)?;
    let bin_name = xray_binary_name();

    for i in 0..archive.len() {
        let mut file = archive.by_index(i)?;
        let Some(enclosed) = file.enclosed_name() else {
            continue;
        };
        let Some(name) = enclosed.file_name().and_then(|n| n.to_str()) else {
            continue;
        };

        if name == bin_name || name == "geoip.dat" || name == "geosite.dat" {
            let out_path = dest_dir.join(name);
            let mut buf = Vec::new();
            file.read_to_end(&mut buf)?;
            std::fs::write(&out_path, &buf)?;

            #[cfg(unix)]
            if name == bin_name {
                use std::os::unix::fs::PermissionsExt;
                let mut perms = std::fs::metadata(&out_path)?.permissions();
                perms.set_mode(0o755);
                std::fs::set_permissions(&out_path, perms)?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    impl CoreManager {
        pub(crate) fn with_short_lived_child() -> Self {
            // The Rust test executable lists tests and exits without running any of them.
            let mut cmd = Command::new(std::env::current_exe().unwrap());
            cmd.arg("--list").stdin(Stdio::null()).stdout(Stdio::null());
            #[cfg(windows)]
            cmd.creation_flags(CREATE_NO_WINDOW);
            let mut manager = Self::new(Path::new("."));
            manager.child = Some(cmd.spawn().unwrap());
            manager
        }
    }

    #[test]
    fn incomplete_install_can_be_retried_and_complete_install_is_protected() {
        let root = tempfile::tempdir().unwrap();
        let mgr = CoreManager::new(root.path());
        let target = mgr.cores_dir().join("v1");
        std::fs::create_dir_all(&target).unwrap();
        let staging = mgr.cores_dir().join(".staging");
        assert!(publish_install(&staging, &target).is_err());
        assert!(target.is_dir());
        std::fs::write(target.join(xray_binary_name()), b"partial").unwrap();
        assert!(mgr.list_installed_versions().unwrap().is_empty());
        std::fs::create_dir(&staging).unwrap();
        for file in [xray_binary_name(), "geoip.dat", "geosite.dat"] {
            std::fs::write(staging.join(file), b"ok").unwrap();
        }
        publish_install(&staging, &target).unwrap();
        assert_eq!(mgr.list_installed_versions().unwrap().len(), 1);
        std::fs::create_dir(&staging).unwrap();
        assert!(publish_install(&staging, &target).is_err());
        assert_eq!(
            std::fs::read(target.join(xray_binary_name())).unwrap(),
            b"ok"
        );
    }

    #[test]
    fn checks_openssl_digests() {
        let hash = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        for label in ["SHA256", "SHA2-256"] {
            let file = format!("MD5= ...\n{label}= {hash}\r\nSHA512= ...");
            assert!(verify_digest(b"abc", &file).is_ok());
            assert!(verify_digest(b"abcd", &file).is_err());
        }
        assert!(verify_digest(b"abc", hash).is_err());
    }

    #[test]
    fn occupied_or_duplicate_ports_are_not_readiness() {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        assert!(check_proxy_ports(port, 1).is_err());
        assert!(check_proxy_ports(port, port).is_err());
        assert!(check_proxy_ports(0, port).is_err());
    }

    #[tokio::test]
    async fn requires_both_listeners_and_a_socks_greeting() {
        let socks = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let http = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let ports = (
            socks.local_addr().unwrap().port(),
            http.local_addr().unwrap().port(),
        );
        let server = tokio::spawn(async move {
            let (mut stream, _) = socks.accept().await.unwrap();
            let mut greeting = [0; 3];
            stream.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 1, 0]);
            stream.write_all(&[5, 0]).await.unwrap();
            http.accept().await.unwrap();
        });
        wait_for_listeners(ports.0, ports.1, Duration::from_secs(3))
            .await
            .unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn early_exit_fails_before_the_startup_deadline() {
        let mut manager = CoreManager::with_short_lived_child();
        let socks = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let http = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            manager.wait_ready(
                socks.local_addr().unwrap().port(),
                http.local_addr().unwrap().port(),
            ),
        )
        .await
        .unwrap();
        assert!(result.unwrap_err().to_string().contains("Xray exited"));
        assert!(manager.child.is_none());
    }

    #[tokio::test]
    async fn socks_without_http_is_not_ready() {
        let socks = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = socks.local_addr().unwrap().port();
        let http = tokio::net::TcpSocket::new_v4().unwrap();
        // Reserve a port but deliberately never start listening there.
        http.bind((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
        let server = tokio::spawn(async move {
            while let Ok((mut stream, _)) = socks.accept().await {
                let mut greeting = [0; 3];
                if stream.read_exact(&mut greeting).await.is_ok() {
                    let _ = stream.write_all(&[5, 0]).await;
                }
            }
        });
        let result = wait_for_listeners(
            port,
            http.local_addr().unwrap().port(),
            Duration::from_millis(250),
        )
        .await;
        server.abort();
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn silent_socks_listener_times_out() {
        let socks = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let http = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let result = wait_for_listeners(
            socks.local_addr().unwrap().port(),
            http.local_addr().unwrap().port(),
            Duration::from_millis(80),
        )
        .await;
        assert!(result.is_err());
    }
}
