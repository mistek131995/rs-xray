use std::io::{Cursor, Read};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::mpsc::UnboundedSender;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x08000000;

const TUN_IFACE_NAME: &str = "RsXrayTun";
const TUN_IP: &str = "172.19.0.1";
const TUN_MASK: &str = "255.255.255.252";
const TUN_GW: &str = "172.19.0.2";
const WINTUN_ZIP_URL: &str = "https://www.wintun.net/builds/wintun-0.14.1.zip";

/// Manages `tun2socks` + `wintun.dll` and system routing for TUN mode.
pub struct TunManager {
    tun_dir: PathBuf,
    child: Option<Child>,
    bypass_ips: Vec<String>,
    orig_gw: Option<String>,
}

impl TunManager {
    pub fn new(base_data_dir: &Path) -> Self {
        Self {
            tun_dir: base_data_dir.join("cores").join("tun"),
            child: None,
            bypass_ips: Vec::new(),
            orig_gw: None,
        }
    }

    pub fn is_running(&mut self) -> bool {
        if let Some(child) = &mut self.child {
            matches!(child.try_wait(), Ok(None))
        } else {
            false
        }
    }

    pub fn tun2socks_path(&self) -> PathBuf {
        self.tun_dir.join(if cfg!(windows) {
            "tun2socks.exe"
        } else {
            "tun2socks"
        })
    }

    pub fn wintun_path(&self) -> PathBuf {
        self.tun_dir.join("wintun.dll")
    }

    pub fn is_installed(&self) -> bool {
        if cfg!(windows) {
            self.tun2socks_path().exists() && self.wintun_path().exists()
        } else {
            self.tun2socks_path().exists()
        }
    }

    /// Checks whether the current process has Administrator / root privileges.
    pub fn is_elevated() -> bool {
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            std::process::Command::new("net")
                .arg("session")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .creation_flags(CREATE_NO_WINDOW)
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        }
        #[cfg(not(windows))]
        {
            false
        }
    }

    /// Relaunches the current executable with Administrator privileges (UAC prompt on Windows).
    #[cfg(windows)]
    pub fn restart_as_admin() -> Result<()> {
        use std::os::windows::process::CommandExt;
        let exe = std::env::current_exe().context("Cannot determine current exe path")?;
        let exe_escaped = exe.to_string_lossy().replace('\'', "''");
        std::process::Command::new("powershell")
            .args([
                "-NoProfile",
                "-Command",
                &format!("Start-Process -FilePath '{exe_escaped}' -Verb RunAs"),
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .context("Failed to request elevation")?;
        Ok(())
    }

    #[cfg(not(windows))]
    pub fn restart_as_admin() -> Result<()> {
        bail!("Elevation helper is only implemented on Windows")
    }

    /// Downloads `tun2socks` and `wintun.dll` into `cores/tun/` if not already present.
    /// If `fallback_http_proxy_port` is provided and direct download fails/times out, retries via local HTTP proxy.
    pub async fn ensure_installed(
        &self,
        fallback_http_proxy_port: Option<u16>,
        log_tx: &UnboundedSender<String>,
    ) -> Result<()> {
        if self.is_installed() {
            return Ok(());
        }

        std::fs::create_dir_all(&self.tun_dir)?;
        let direct_client = reqwest::Client::builder()
            .user_agent("RsXray/0.1")
            .connect_timeout(Duration::from_secs(8))
            .timeout(Duration::from_secs(30))
            .build()?;

        let proxy_client = fallback_http_proxy_port.and_then(|port| {
            let proxy = reqwest::Proxy::all(format!("http://127.0.0.1:{port}")).ok()?;
            reqwest::Client::builder()
                .user_agent("RsXray/0.1")
                .proxy(proxy)
                .connect_timeout(Duration::from_secs(10))
                .timeout(Duration::from_secs(45))
                .build()
                .ok()
        });

        if !self.tun2socks_path().exists() {
            let _ = log_tx.send("[TUN] Downloading tun2socks from GitHub...".to_string());

            #[derive(Deserialize)]
            struct GhAsset {
                name: String,
                browser_download_url: String,
            }
            #[derive(Deserialize)]
            struct GhRelease {
                assets: Vec<GhAsset>,
            }

            let target_asset = expected_tun2socks_asset();
            let api_url = "https://api.github.com/repos/xjasonlyu/tun2socks/releases/latest";
            let rel: GhRelease = match direct_client.get(api_url).send().await {
                Ok(r) => r.error_for_status()?.json().await?,
                Err(e) => {
                    if let Some(pc) = &proxy_client {
                        let _ = log_tx.send(format!("[TUN] Direct GitHub failed ({e}), retrying via Xray proxy..."));
                        pc.get(api_url).send().await?.error_for_status()?.json().await?
                    } else {
                        return Err(e.into());
                    }
                }
            };

            let asset = rel
                .assets
                .into_iter()
                .find(|a| a.name == target_asset)
                .with_context(|| format!("Asset {target_asset} not found in tun2socks release"))?;

            let zip_bytes = download_bytes_with_fallback(
                &direct_client,
                proxy_client.as_ref(),
                &asset.browser_download_url,
                log_tx,
            )
            .await?;

            let out_bin = self.tun2socks_path();
            tokio::task::spawn_blocking(move || extract_tun2socks_zip(&zip_bytes, &out_bin))
                .await??;
        }

        #[cfg(windows)]
        if !self.wintun_path().exists() {
            let _ = log_tx.send("[TUN] Downloading wintun.dll...".to_string());
            let zip_bytes = download_bytes_with_fallback(
                &direct_client,
                proxy_client.as_ref(),
                WINTUN_ZIP_URL,
                log_tx,
            )
            .await?;

            let out_dll = self.wintun_path();
            tokio::task::spawn_blocking(move || extract_wintun_zip(&zip_bytes, &out_dll))
                .await??;
        }

        let _ = log_tx.send("[TUN] Components ready.".to_string());
        Ok(())
    }

    /// Starts TUN mode: adds bypass route for pre-resolved server IPs, launches tun2socks, configures interface & default routes.
    pub async fn start(
        &mut self,
        server_ips: Vec<String>,
        socks_port: u16,
        log_tx: UnboundedSender<String>,
    ) -> Result<()> {
        #[cfg(not(windows))]
        {
            let _ = (server_ips, socks_port, log_tx);
            bail!("TUN mode is currently implemented for Windows only");
        }

        #[cfg(windows)]
        {
            self.stop().await;

            if !Self::is_elevated() {
                bail!("Administrator privileges are required for TUN mode");
            }

            if server_ips.is_empty() {
                bail!("No IPv4 addresses resolved for VPN server");
            }

            let orig_gw = get_default_ipv4_route()
                .await
                .context("Could not determine default IPv4 gateway")?;
            self.orig_gw = Some(orig_gw.clone());

            let _ = log_tx.send(format!(
                "[TUN] Default gateway: {orig_gw}, server_ips={server_ips:?}"
            ));

            // Add host bypass routes so Xray's upstream connection doesn't loop into TUN
            self.update_bypass_routes(&server_ips).await;

            // Spawn tun2socks
            let mut cmd = Command::new(self.tun2socks_path());
            cmd.args([
                "--device",
                &format!("tun://{TUN_IFACE_NAME}"),
                "--proxy",
                &format!("socks5://127.0.0.1:{socks_port}"),
                "--loglevel",
                "warn",
            ])
            .current_dir(&self.tun_dir)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .creation_flags(CREATE_NO_WINDOW);

            let mut child = cmd.spawn().context("Failed to spawn tun2socks")?;

            if let Some(stdout) = child.stdout.take() {
                let tx = log_tx.clone();
                tokio::spawn(async move {
                    let mut lines = BufReader::new(stdout).lines();
                    while let Ok(Some(line)) = lines.next_line().await {
                        let _ = tx.send(format!("[TUN] {line}"));
                    }
                });
            }
            if let Some(stderr) = child.stderr.take() {
                let tx = log_tx.clone();
                tokio::spawn(async move {
                    let mut lines = BufReader::new(stderr).lines();
                    while let Ok(Some(line)) = lines.next_line().await {
                        let _ = tx.send(format!("[TUN] {line}"));
                    }
                });
            }

            self.child = Some(child);

            // Wait for the Wintun interface to come up and configure IP, DNS, and split default routes
            if let Err(e) = configure_windows_tun_interface().await {
                self.stop().await;
                return Err(e);
            }

            let _ = log_tx.send(format!("[TUN] Adapter {TUN_IFACE_NAME} active."));
            Ok(())
        }
    }

    /// Updates host bypass routes without restarting the TUN adapter (used for fast server switching).
    pub async fn update_bypass_routes(&mut self, server_ips: &[String]) {
        #[cfg(not(windows))]
        {
            let _ = server_ips;
        }
        #[cfg(windows)]
        {
            for ip in self.bypass_ips.drain(..) {
                let _ = run_cmd("route", &["delete", &ip]).await;
            }
            let Some(gw) = &self.orig_gw else {
                return;
            };
            for ip in server_ips {
                let _ = run_cmd("route", &["add", ip, "mask", "255.255.255.255", gw]).await;
                self.bypass_ips.push(ip.clone());
            }
        }
    }

    /// Stops tun2socks and removes server bypass routes.
    pub async fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill().await;
            let _ = child.wait().await;
        }
        #[cfg(windows)]
        {
            for ip in self.bypass_ips.drain(..) {
                let _ = run_cmd("route", &["delete", &ip]).await;
            }
        }
    }
}

impl Drop for TunManager {
    fn drop(&mut self) {
        if let Some(child) = &mut self.child {
            let _ = child.start_kill();
        }
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            for ip in self.bypass_ips.drain(..) {
                let _ = std::process::Command::new("route")
                    .args(["delete", &ip])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .creation_flags(CREATE_NO_WINDOW)
                    .status();
            }
        }
    }
}

async fn download_bytes_with_fallback(
    direct_client: &reqwest::Client,
    proxy_client: Option<&reqwest::Client>,
    url: &str,
    log_tx: &UnboundedSender<String>,
) -> Result<Vec<u8>> {
    match direct_client.get(url).send().await {
        Ok(resp) => match resp.error_for_status() {
            Ok(ok_resp) => match ok_resp.bytes().await {
                Ok(b) => return Ok(b.to_vec()),
                Err(e) => {
                    if proxy_client.is_some() {
                        let _ = log_tx.send(format!(
                            "[TUN] Direct read failed ({e}), retrying via Xray proxy..."
                        ));
                    } else {
                        return Err(e.into());
                    }
                }
            },
            Err(e) => {
                if proxy_client.is_some() {
                    let _ = log_tx.send(format!(
                        "[TUN] Direct HTTP error ({e}), retrying via Xray proxy..."
                    ));
                } else {
                    return Err(e.into());
                }
            }
        },
        Err(e) => {
            if proxy_client.is_some() {
                let _ = log_tx.send(format!(
                    "[TUN] Direct connect failed ({e}), retrying via Xray proxy..."
                ));
            } else {
                return Err(e.into());
            }
        }
    }

    if let Some(pc) = proxy_client {
        let bytes = pc.get(url).send().await?.error_for_status()?.bytes().await?;
        return Ok(bytes.to_vec());
    }

    bail!("Download failed for {url}")
}

pub async fn resolve_ipv4(host: &str) -> Vec<String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => vec![v4.to_string()],
            IpAddr::V6(_) => Vec::new(),
        };
    }
    let mut ips = Vec::new();
    if let Ok(addrs) = tokio::net::lookup_host((host, 443)).await {
        for addr in addrs {
            if let IpAddr::V4(v4) = addr.ip() {
                let s = v4.to_string();
                if !ips.contains(&s) {
                    ips.push(s);
                }
            }
        }
    }
    ips
}

#[cfg(windows)]
async fn get_default_ipv4_route() -> Result<String> {
    let output = Command::new("route")
        .args(["print", "0.0.0.0"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .await?;

    let text = String::from_utf8_lossy(&output.stdout);
    let mut best: Option<(u32, String)> = None;

    for line in text.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        // Active IPv4 routes always have 5 columns: Network, Netmask, Gateway, Interface, Metric
        // (Persistent routes only have 4 columns, and section headers vary by OS locale.)
        if cols.len() >= 5 && cols[0] == "0.0.0.0" && cols[1] == "0.0.0.0" {
            let gw = cols[2];
            if gw == "On-link" || gw == TUN_GW || gw.parse::<std::net::Ipv4Addr>().is_err() {
                continue;
            }
            let metric = cols[4].parse::<u32>().unwrap_or(u32::MAX);
            if best.as_ref().is_none_or(|(m, _)| metric < *m) {
                best = Some((metric, gw.to_string()));
            }
        }
    }

    best.map(|(_, gw)| gw)
        .context("No active default IPv4 gateway found")
}

#[cfg(windows)]
async fn configure_windows_tun_interface() -> Result<()> {
    // Poll every 50ms (up to 4s) for RsXrayTun adapter to be registered
    let mut ready = false;
    for _ in 0..80 {
        if run_cmd(
            "netsh",
            &[
                "interface",
                "ipv4",
                "set",
                "address",
                &format!("name={TUN_IFACE_NAME}"),
                "source=static",
                &format!("address={TUN_IP}"),
                &format!("mask={TUN_MASK}"),
                "gateway=none",
            ],
        )
        .await
        .is_ok()
        {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    if !ready {
        bail!("Timed out waiting for {TUN_IFACE_NAME} adapter");
    }

    let dns_fut = async {
        run_cmd(
            "netsh",
            &[
                "interface",
                "ipv4",
                "set",
                "dnsservers",
                &format!("name={TUN_IFACE_NAME}"),
                "static",
                "1.1.1.1",
                "primary",
            ],
        )
        .await?;
        let _ = run_cmd(
            "netsh",
            &[
                "interface",
                "ipv4",
                "add",
                "dnsservers",
                &format!("name={TUN_IFACE_NAME}"),
                "8.8.8.8",
                "index=2",
            ],
        )
        .await;
        Ok(())
    };

    let route1_fut = async {
        run_cmd(
            "netsh",
            &[
                "interface",
                "ipv4",
                "add",
                "route",
                "prefix=0.0.0.0/1",
                &format!("interface={TUN_IFACE_NAME}"),
                &format!("nexthop={TUN_GW}"),
                "metric=1",
                "store=active",
            ],
        )
        .await
    };

    let route2_fut = async {
        run_cmd(
            "netsh",
            &[
                "interface",
                "ipv4",
                "add",
                "route",
                "prefix=128.0.0.0/1",
                &format!("interface={TUN_IFACE_NAME}"),
                &format!("nexthop={TUN_GW}"),
                "metric=1",
                "store=active",
            ],
        )
        .await
    };

    tokio::try_join!(dns_fut, route1_fut, route2_fut)?;
    Ok(())
}

#[cfg(windows)]
async fn run_cmd(program: &str, args: &[&str]) -> Result<()> {
    let output = Command::new(program)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .await?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        bail!("{program} failed: {stdout} {stderr}");
    }
    Ok(())
}

fn expected_tun2socks_asset() -> &'static str {
    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    return "tun2socks-windows-amd64.zip";
    #[cfg(all(target_os = "windows", target_arch = "aarch64"))]
    return "tun2socks-windows-arm64.zip";
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    return "tun2socks-linux-amd64.zip";
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    return "tun2socks-linux-arm64.zip";
    #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
    return "tun2socks-darwin-amd64.zip";
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    return "tun2socks-darwin-arm64.zip";
}

fn extract_tun2socks_zip(zip_bytes: &[u8], out_bin: &Path) -> Result<()> {
    let mut archive = zip::ZipArchive::new(Cursor::new(zip_bytes))?;
    for i in 0..archive.len() {
        let mut file = archive.by_index(i)?;
        let Some(enclosed) = file.enclosed_name() else {
            continue;
        };
        let Some(name) = enclosed.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.starts_with("tun2socks") && (name.ends_with(".exe") || !name.contains('.')) {
            let mut buf = Vec::new();
            file.read_to_end(&mut buf)?;
            std::fs::write(out_bin, &buf)?;
            return Ok(());
        }
    }
    bail!("tun2socks binary not found in archive")
}

#[cfg(windows)]
fn extract_wintun_zip(zip_bytes: &[u8], out_dll: &Path) -> Result<()> {
    #[cfg(target_arch = "x86_64")]
    let target_suffix = "bin/amd64/wintun.dll";
    #[cfg(target_arch = "aarch64")]
    let target_suffix = "bin/arm64/wintun.dll";

    let mut archive = zip::ZipArchive::new(Cursor::new(zip_bytes))?;
    for i in 0..archive.len() {
        let mut file = archive.by_index(i)?;
        let Some(enclosed) = file.enclosed_name() else {
            continue;
        };
        let path_str = enclosed.to_string_lossy().replace('\\', "/");
        if path_str.ends_with(target_suffix) {
            let mut buf = Vec::new();
            file.read_to_end(&mut buf)?;
            std::fs::write(out_dll, &buf)?;
            return Ok(());
        }
    }
    bail!("wintun.dll ({target_suffix}) not found in archive")
}
