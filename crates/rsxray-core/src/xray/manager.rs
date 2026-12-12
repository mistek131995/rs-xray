use std::io::{Cursor, Read};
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
}

impl CoreManager {
    pub fn new(base_data_dir: &Path) -> Self {
        Self {
            cores_dir: base_data_dir.join("cores").join("xray"),
            runtime_dir: base_data_dir.join("runtime"),
            child: None,
        }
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
            if path.is_dir() {
                let bin_path = path.join(bin_name);
                if bin_path.exists() {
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
        std::fs::create_dir_all(&target_dir)?;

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

        let dir_clone = target_dir.clone();
        tokio::task::spawn_blocking(move || extract_xray_zip(&bytes, &dir_clone)).await??;

        let bin_path = target_dir.join(xray_binary_name());
        if !bin_path.exists() {
            bail!(
                "Extracted archive did not contain {}",
                xray_binary_name()
            );
        }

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

    /// Starts the specified Xray binary with the given JSON configuration.
    pub async fn start(
        &mut self,
        binary_path: &Path,
        config_json: &serde_json::Value,
        log_tx: UnboundedSender<String>,
    ) -> Result<()> {
        self.stop().await;

        if !binary_path.exists() {
            bail!("Xray binary not found at {}", binary_path.display());
        }

        std::fs::create_dir_all(&self.runtime_dir)?;
        let config_path = self.runtime_dir.join("active_config.json");
        std::fs::write(&config_path, serde_json::to_string_pretty(config_json)?)?;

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

        let mut child = cmd.spawn().context("Failed to spawn xray process")?;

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
        Ok(())
    }

    /// Stops the running Xray process if active.
    pub async fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill().await;
            let _ = child.wait().await;
        }
    }

    pub fn is_running(&mut self) -> bool {
        if let Some(child) = &mut self.child {
            matches!(child.try_wait(), Ok(None))
        } else {
            false
        }
    }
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
