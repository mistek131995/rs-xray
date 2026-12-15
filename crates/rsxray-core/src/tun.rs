#[cfg(windows)]
mod cleanup;

use std::io::{Cursor, Read};
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
#[cfg(windows)]
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde::Deserialize;
#[cfg(windows)]
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Child;
#[cfg(windows)]
use tokio::process::Command;
use tokio::sync::mpsc::UnboundedSender;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x08000000;

#[cfg(windows)]
const TUN_IFACE_NAME: &str = "RsXrayTun";
#[cfg(windows)]
const TUN_IP: &str = "172.19.0.1";
#[cfg(windows)]
const TUN_MASK: &str = "255.255.255.252";
#[cfg(windows)]
const TUN_GW: &str = "172.19.0.2";
#[cfg(windows)]
const WINTUN_ZIP_URL: &str = "https://www.wintun.net/builds/wintun-0.14.1.zip";

/// Manages `tun2socks` + `wintun.dll` and system routing for TUN mode.
pub struct TunManager {
    tun_dir: PathBuf,
    child: Option<Child>,
    #[cfg(windows)]
    bypass_ips: Vec<String>,
    #[cfg(windows)]
    orig_gw: Option<String>,
    #[cfg(windows)]
    prev_disable_smhnr: Option<Option<u32>>,
    #[cfg(test)]
    fake_mode: bool,
    #[cfg(test)]
    fake_running: bool,
    #[cfg(test)]
    pub(crate) exit_on_prune: bool,
    #[cfg(test)]
    fake_update_calls: usize,
    #[cfg(windows)]
    routes: cleanup::Routes,
}

impl TunManager {
    pub fn new(base_data_dir: &Path) -> Self {
        Self {
            tun_dir: base_data_dir.join("cores").join("tun"),
            child: None,
            #[cfg(windows)]
            bypass_ips: Vec::new(),
            #[cfg(windows)]
            orig_gw: None,
            #[cfg(windows)]
            prev_disable_smhnr: None,
            #[cfg(test)]
            fake_mode: false,
            #[cfg(test)]
            fake_running: false,
            #[cfg(test)]
            exit_on_prune: false,
            #[cfg(test)]
            fake_update_calls: 0,
            #[cfg(windows)]
            routes: cleanup::Routes::System,
        }
    }

    #[cfg(all(windows, test))]
    pub(crate) fn enable_fake_mode(&mut self) {
        self.fake_mode = true;
    }

    #[cfg(all(windows, test))]
    pub(crate) fn simulate_missing_routes(&mut self) {
        self.orig_gw = Some("192.0.2.254".into());
        self.routes = cleanup::Routes::Fake(cleanup::FakeRoutes {
            table: Some(String::new()),
            fail_delete: true,
            ..Default::default()
        });
    }

    pub fn is_running(&mut self) -> bool {
        #[cfg(test)]
        if self.fake_mode {
            return self.fake_running;
        }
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
        #[cfg(test)]
        if self.fake_mode {
            let _ = (server_ips, socks_port, log_tx);
            self.fake_running = true;
            self.fake_update_calls = 0;
            return Ok(());
        }
        #[cfg(not(windows))]
        {
            let _ = (server_ips, socks_port, log_tx);
            bail!("TUN mode is currently implemented for Windows only");
        }

        #[cfg(windows)]
        {
            self.stop().await?;

            if !Self::is_elevated() {
                bail!("Administrator privileges are required for TUN mode");
            }

            if server_ips.is_empty() {
                bail!("No IPv4 addresses resolved for VPN server");
            }

            self.routes.recover(&log_tx).await?;
            let orig_gw = get_default_ipv4_route()
                .await
                .context("Could not determine default IPv4 gateway")?;
            self.orig_gw = Some(orig_gw.clone());

            let _ = log_tx.send(format!(
                "[TUN] Default gateway: {orig_gw}, server_ips={server_ips:?}"
            ));

            // Add host bypass routes so Xray's upstream connection doesn't loop into TUN
            self.update_bypass_routes(&server_ips).await?;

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
            .stdin(Stdio::null())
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
                let _ = self.stop().await;
                return Err(e);
            }

            // Disable Smart Multi-Homed Name Resolution so Windows does not leak DNS
            // queries to physical adapters in parallel with RsXrayTun.
            self.prev_disable_smhnr = enable_dns_leak_protection();
            let _ = run_cmd("ipconfig", &["/flushdns"]).await;

            let _ = log_tx.send(format!("[TUN] Adapter {TUN_IFACE_NAME} active."));
            Ok(())
        }
    }

    /// Updates host bypass routes without restarting the TUN adapter (used for fast server switching).
    pub async fn update_bypass_routes(&mut self, server_ips: &[String]) -> Result<()> {
        #[cfg(test)]
        if self.fake_mode {
            let _ = server_ips;
            self.fake_update_calls += 1;
            if self.exit_on_prune && self.fake_update_calls >= 2 {
                self.fake_running = false;
            }
            return Ok(());
        }
        #[cfg(not(windows))]
        {
            let _ = server_ips;
        }
        #[cfg(windows)]
        {
            if server_ips.is_empty() || server_ips.iter().any(|ip| ip.parse::<Ipv4Addr>().is_err()) {
                bail!("Expected at least one valid IPv4 server address");
            }
            let gw = self.orig_gw.as_deref().context("Missing TUN gateway")?;
            // Install new routes first. Keep successful changes tracked even on error.
            for ip in server_ips {
                if !self.bypass_ips.contains(ip) {
                    self.routes.add(ip, gw).await?;
                    self.bypass_ips.push(ip.clone());
                }
            }
            for index in (0..self.bypass_ips.len()).rev() {
                let ip = &self.bypass_ips[index];
                if !server_ips.contains(ip) {
                    self.routes.remove(ip, gw).await?;
                    self.bypass_ips.swap_remove(index);
                }
            }
        }
        Ok(())
    }

    /// Stops tun2socks and removes server bypass routes.
    /// Any routes that fail to delete remain tracked in `bypass_ips` so a subsequent `stop()` can retry.
    pub async fn stop(&mut self) -> Result<()> {
        #[cfg(test)]
        if self.fake_mode {
            self.fake_running = false;
            return Ok(());
        }
        if let Some(mut child) = self.child.take() {
            let _ = child.kill().await;
            let _ = child.wait().await;
        }
        #[cfg(windows)]
        {
            if let Some(prev) = self.prev_disable_smhnr.take() {
                restore_dns_leak_protection(prev);
                let _ = run_cmd("ipconfig", &["/flushdns"]).await;
            }
            if !self.bypass_ips.is_empty() {
                let gw = self.orig_gw.as_deref().context("Missing TUN gateway")?;
                remove_bypass_routes(&mut self.bypass_ips, gw, &mut self.routes).await?;
            }
        }
        Ok(())
    }
}

#[cfg(windows)]
async fn remove_bypass_routes(
    bypass_ips: &mut Vec<String>,
    gateway: &str,
    routes: &mut cleanup::Routes,
) -> Result<()> {
    let mut first_err: Option<anyhow::Error> = None;
    for index in (0..bypass_ips.len()).rev() {
        let ip = &bypass_ips[index];
        match routes.remove(ip, gateway).await {
            Ok(()) => {
                bypass_ips.swap_remove(index);
            }
            Err(err) => {
                if first_err.is_none() {
                    first_err = Some(err.context(format!("Failed to delete bypass route for {ip}")));
                }
            }
        }
    }
    match first_err {
        Some(err) => Err(err),
        None => Ok(()),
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
            #[cfg(test)]
            if matches!(self.routes, cleanup::Routes::Fake(_)) {
                return;
            }
            for ip in self.bypass_ips.drain(..) {
                let Some(gw) = self.orig_gw.as_deref() else { break };
                let _ = std::process::Command::new("route")
                    .args(["delete", &ip, "mask", "255.255.255.255", gw])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .creation_flags(CREATE_NO_WINDOW)
                    .status();
            }
            if let Some(prev) = self.prev_disable_smhnr.take() {
                restore_dns_leak_protection(prev);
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

fn is_bogus_resolved_ipv4(ip: Ipv4Addr, original_host: &str) -> bool {
    let oct = ip.octets();
    // RFC 2544 benchmarking block commonly used as FakeIP by Clash/sing-box/OpenWrt proxies.
    let is_fake_ip = oct[0] == 198 && (oct[1] == 18 || oct[1] == 19);
    // 0.0.0.0/8 sinkhole addresses (AdGuard / Pi-hole / DNS blockers).
    let is_unspecified_net = oct[0] == 0;
    let is_explicit_localhost = original_host.eq_ignore_ascii_case("localhost")
        || original_host
            .parse::<Ipv4Addr>()
            .is_ok_and(|addr| addr.is_loopback());
    let is_sinkhole_loopback = ip.is_loopback() && !is_explicit_localhost;

    is_fake_ip || is_unspecified_net || is_sinkhole_loopback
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
                if !is_bogus_resolved_ipv4(v4, host) {
                    let s = v4.to_string();
                    if !ips.contains(&s) {
                        ips.push(s);
                    }
                }
            }
        }
    }

    if !ips.is_empty() {
        return ips;
    }

    // System DNS returned only FakeIP/sinkhole or failed; fall back to DoH and direct UDP DNS.
    let doh_ips = resolve_via_doh_fallback(host).await;
    if !doh_ips.is_empty() {
        return doh_ips;
    }

    resolve_via_udp_dns(host).await
}

fn parse_doh_json(body: &str, host: &str) -> Vec<String> {
    let mut ips = Vec::new();
    let Ok(json) = serde_json::from_str::<serde_json::Value>(body) else {
        return ips;
    };
    let Some(answers) = json.get("Answer").and_then(|v| v.as_array()) else {
        return ips;
    };
    for ans in answers {
        let rtype = ans.get("type").and_then(|v| v.as_u64()).unwrap_or(0);
        if rtype != 1 {
            continue;
        }
        if let Some(data) = ans.get("data").and_then(|v| v.as_str()) {
            if let Ok(ip) = data.trim().parse::<Ipv4Addr>() {
                if !is_bogus_resolved_ipv4(ip, host) {
                    let s = ip.to_string();
                    if !ips.contains(&s) {
                        ips.push(s);
                    }
                }
            }
        }
    }
    ips
}

async fn resolve_via_doh_fallback(host: &str) -> Vec<String> {
    let Ok(client) = reqwest::Client::builder()
        .timeout(Duration::from_secs(3))
        .no_proxy()
        .build()
    else {
        return Vec::new();
    };

    let encoded_host: String = url::form_urlencoded::byte_serialize(host.as_bytes()).collect();
    let endpoints = [
        format!("https://1.1.1.1/dns-query?name={encoded_host}&type=A"),
        format!("https://dns.google/resolve?name={encoded_host}&type=A"),
        format!("https://dns.alidns.com/resolve?name={encoded_host}&type=A"),
    ];

    for url in endpoints {
        let resp = client
            .get(&url)
            .header("Accept", "application/dns-json")
            .send()
            .await;
        if let Ok(r) = resp {
            if r.status().is_success() {
                if let Ok(text) = r.text().await {
                    let ips = parse_doh_json(&text, host);
                    if !ips.is_empty() {
                        return ips;
                    }
                }
            }
        }
    }
    Vec::new()
}

fn build_dns_a_query(host: &str, tx_id: u16) -> Option<Vec<u8>> {
    let trimmed = host.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return None;
    }
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    pkt.extend_from_slice(&[0x01, 0x00]); // standard query, recursion desired
    pkt.extend_from_slice(&[0x00, 0x01]); // QDCOUNT = 1
    pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]); // AN/NS/AR = 0

    for label in trimmed.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            return None;
        }
        pkt.push(bytes.len() as u8);
        pkt.extend_from_slice(bytes);
    }
    pkt.push(0x00);
    pkt.extend_from_slice(&[0x00, 0x01]); // QTYPE = A
    pkt.extend_from_slice(&[0x00, 0x01]); // QCLASS = IN
    Some(pkt)
}

fn skip_dns_name(buf: &[u8], mut pos: usize) -> Option<usize> {
    let mut steps = 0;
    while pos < buf.len() && steps < 64 {
        let len = buf[pos];
        if len == 0 {
            return Some(pos + 1);
        }
        if (len & 0xC0) == 0xC0 {
            return (pos + 2 <= buf.len()).then_some(pos + 2);
        }
        pos = pos.checked_add(1 + len as usize)?;
        steps += 1;
    }
    None
}

fn parse_dns_a_response(buf: &[u8], expected_tx_id: u16, host: &str) -> Vec<String> {
    let mut ips = Vec::new();
    if buf.len() < 12 {
        return ips;
    }
    let tx_id = u16::from_be_bytes([buf[0], buf[1]]);
    if tx_id != expected_tx_id {
        return ips;
    }
    let qd_count = u16::from_be_bytes([buf[4], buf[5]]);
    let an_count = u16::from_be_bytes([buf[6], buf[7]]);

    let mut pos = 12;
    for _ in 0..qd_count {
        let Some(next) = skip_dns_name(buf, pos) else {
            return ips;
        };
        pos = next + 4;
        if pos > buf.len() {
            return ips;
        }
    }

    for _ in 0..an_count {
        let Some(next) = skip_dns_name(buf, pos) else {
            break;
        };
        pos = next;
        if pos + 10 > buf.len() {
            break;
        }
        let rtype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let rdlength = u16::from_be_bytes([buf[pos + 8], buf[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlength > buf.len() {
            break;
        }
        if rtype == 1 && rdlength == 4 {
            let ip = Ipv4Addr::new(buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]);
            if !is_bogus_resolved_ipv4(ip, host) {
                let s = ip.to_string();
                if !ips.contains(&s) {
                    ips.push(s);
                }
            }
        }
        pos += rdlength;
    }
    ips
}

async fn resolve_via_udp_dns(host: &str) -> Vec<String> {
    let tx_id: u16 = 0x5258;
    let Some(query) = build_dns_a_query(host, tx_id) else {
        return Vec::new();
    };
    let Ok(socket) = tokio::net::UdpSocket::bind("0.0.0.0:0").await else {
        return Vec::new();
    };
    let servers = ["77.88.8.8:53", "1.1.1.1:53", "8.8.8.8:53"];
    let mut buf = [0u8; 512];
    for srv in servers {
        if socket.send_to(&query, srv).await.is_err() {
            continue;
        }
        if let Ok(Ok((len, _))) =
            tokio::time::timeout(Duration::from_secs(2), socket.recv_from(&mut buf)).await
        {
            let ips = parse_dns_a_response(&buf[..len], tx_id, host);
            if !ips.is_empty() {
                return ips;
            }
        }
    }
    Vec::new()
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

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DefaultNetworkInfo {
    pub interface_name: Option<String>,
    pub dns_server: Option<String>,
}

#[cfg(any(windows, test))]
fn parse_default_network_info(stdout: &str) -> DefaultNetworkInfo {
    let line = stdout.trim();
    if line.is_empty() {
        return DefaultNetworkInfo::default();
    }
    let (iface_raw, dns_raw) = match line.split_once('\t') {
        Some((i, d)) => (i.trim(), d.trim()),
        None => (line, ""),
    };
    let interface_name = (!iface_raw.is_empty()).then(|| iface_raw.to_string());
    let dns_server = dns_raw
        .parse::<Ipv4Addr>()
        .ok()
        .filter(|ip| !ip.is_unspecified())
        .map(|ip| ip.to_string());
    DefaultNetworkInfo {
        interface_name,
        dns_server,
    }
}

/// Detects the Windows interface alias (e.g. `"Ethernet"` or `"Беспроводная сеть"`)
/// and primary IPv4 DNS server (falling back to the default gateway) for the active
/// default IPv4 route, excluding `RsXrayTun`.
#[cfg(windows)]
pub async fn detect_default_network_info() -> DefaultNetworkInfo {
    let output = Command::new("powershell")
        .args([
            "-NoProfile",
            "-Command",
            "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; \
             $r = Get-NetRoute -DestinationPrefix '0.0.0.0/0' | \
             Where-Object { $_.InterfaceAlias -ne 'RsXrayTun' -and $_.NextHop -ne '0.0.0.0' } | \
             Sort-Object RouteMetric | \
             Select-Object -First 1; \
             if ($r) { \
               $dns = (Get-DnsClientServerAddress -InterfaceIndex $r.ifIndex -AddressFamily IPv4).ServerAddresses | Select-Object -First 1; \
               if (-not $dns) { $dns = $r.NextHop }; \
               Write-Output \"$($r.InterfaceAlias)`t$dns\" \
             }",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .await;
    let Ok(output) = output else {
        return DefaultNetworkInfo::default();
    };
    if !output.status.success() {
        return DefaultNetworkInfo::default();
    }
    parse_default_network_info(&String::from_utf8_lossy(&output.stdout))
}

#[cfg(not(windows))]
pub async fn detect_default_network_info() -> DefaultNetworkInfo {
    DefaultNetworkInfo::default()
}

pub async fn detect_default_interface_name() -> Option<String> {
    detect_default_network_info().await.interface_name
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

    let iface_metric_fut = async {
        run_cmd(
            "netsh",
            &[
                "interface",
                "ipv4",
                "set",
                "interface",
                &format!("name={TUN_IFACE_NAME}"),
                "metric=1",
            ],
        )
        .await
    };

    tokio::try_join!(dns_fut, iface_metric_fut, route1_fut, route2_fut)?;
    Ok(())
}

#[cfg(windows)]
const DNS_CLIENT_POLICY_PATH: &str = r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient";
#[cfg(windows)]
const SMHNR_VALUE_NAME: &str = "DisableSmartNameResolution";

/// Disables Windows Smart Multi-Homed Name Resolution (SMHNR) so DNS queries are sent
/// only through the lowest-metric interface (`RsXrayTun`). Returns `Some(previous_value)`
/// if the registry update succeeded.
#[cfg(windows)]
fn enable_dns_leak_protection() -> Option<Option<u32>> {
    use winreg::RegKey;
    use winreg::enums::*;

    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let (key, _) = hklm.create_subkey(DNS_CLIENT_POLICY_PATH).ok()?;
    let prev: Option<u32> = key.get_value(SMHNR_VALUE_NAME).ok();
    key.set_value(SMHNR_VALUE_NAME, &1u32).ok()?;
    Some(prev)
}

/// Restores `DisableSmartNameResolution` to its previous state when TUN stops.
#[cfg(windows)]
fn restore_dns_leak_protection(prev: Option<u32>) {
    use winreg::RegKey;
    use winreg::enums::*;

    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let Ok(key) = hklm.open_subkey_with_flags(DNS_CLIENT_POLICY_PATH, KEY_SET_VALUE) else {
        return;
    };
    match prev {
        Some(val) => {
            let _ = key.set_value(SMHNR_VALUE_NAME, &val);
        }
        None => {
            let _ = key.delete_value(SMHNR_VALUE_NAME);
        }
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_fakeip_and_sinkhole_ipv4() {
        assert!(is_bogus_resolved_ipv4(Ipv4Addr::new(198, 18, 34, 131), "undravel.com"));
        assert!(is_bogus_resolved_ipv4(Ipv4Addr::new(198, 19, 0, 1), "example.com"));
        assert!(is_bogus_resolved_ipv4(Ipv4Addr::new(0, 0, 0, 0), "example.com"));
        assert!(is_bogus_resolved_ipv4(Ipv4Addr::new(127, 0, 0, 1), "example.com"));
        assert!(!is_bogus_resolved_ipv4(Ipv4Addr::new(127, 0, 0, 1), "localhost"));
        assert!(!is_bogus_resolved_ipv4(Ipv4Addr::new(132, 243, 167, 181), "undravel.com"));
        assert!(!is_bogus_resolved_ipv4(Ipv4Addr::new(192, 168, 1, 10), "nas.local"));
    }

    #[test]
    fn parses_doh_json_and_filters_fakeip() {
        let json = r#"{
            "Status": 0,
            "Answer": [
                {"name": "undravel.com.", "type": 1, "data": "198.18.34.131"},
                {"name": "undravel.com.", "type": 1, "data": "132.243.167.181"}
            ]
        }"#;
        assert_eq!(parse_doh_json(json, "undravel.com"), vec!["132.243.167.181"]);
    }

    #[test]
    fn parses_udp_dns_a_response() {
        let tx_id = 0x5258u16;
        let mut pkt = build_dns_a_query("a.co", tx_id).unwrap();
        pkt[6] = 0x00;
        pkt[7] = 0x01; // ANCOUNT = 1
        pkt.extend_from_slice(&[0xC0, 0x0C]); // pointer to QNAME
        pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // A, IN
        pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x3C]); // TTL 60
        pkt.extend_from_slice(&[0x00, 0x04]); // RDLENGTH 4
        pkt.extend_from_slice(&[132, 243, 167, 181]);
        assert_eq!(parse_dns_a_response(&pkt, tx_id, "a.co"), vec!["132.243.167.181"]);
    }

    #[test]
    fn parses_default_network_info_interface_and_dns() {
        assert_eq!(
            parse_default_network_info("Ethernet\t192.168.1.1\r\n"),
            DefaultNetworkInfo {
                interface_name: Some("Ethernet".into()),
                dns_server: Some("192.168.1.1".into()),
            }
        );
        assert_eq!(
            parse_default_network_info("Wi-Fi\t0.0.0.0\n"),
            DefaultNetworkInfo {
                interface_name: Some("Wi-Fi".into()),
                dns_server: None,
            }
        );
        assert_eq!(parse_default_network_info("   "), DefaultNetworkInfo::default());
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn failed_route_delete_keeps_remaining_ips_and_allows_retry() {
        let mut tun = switching_tun(Some("192.0.2.1 255.255.255.255 192.0.2.254 192.0.2.42 5"));
        tun.bypass_ips.reverse();
        let err = tun.stop().await.unwrap_err();
        assert!(err.to_string().contains("192.0.2.1"));
        assert_eq!(tun.bypass_ips, ["192.0.2.1"]);
        fake_routes(&mut tun).fail_delete = false;
        tun.stop().await.unwrap();
        assert!(tun.bypass_ips.is_empty());
    }
    #[cfg(windows)]
    #[tokio::test]
    async fn persistent_delete_failure_survives_switch_and_stop() {
        let mut tun = switching_tun(Some("192.0.2.1 255.255.255.255 192.0.2.254 192.0.2.42 5"));
        let old = "192.0.2.1";
        tun.update_bypass_routes(&["192.0.2.2".into()])
            .await
            .unwrap_err();
        assert_eq!(tun.bypass_ips, [old, "192.0.2.2"]);
        assert_eq!(fake_routes(&mut tun).pending[old], "192.0.2.254");
        assert!(tun.stop().await.unwrap_err().to_string().contains(old));
        assert_eq!(tun.bypass_ips, [old]);
        fake_routes(&mut tun).fail_delete = false;
        tun.stop().await.unwrap();
        assert!(tun.bypass_ips.is_empty());
        assert!(fake_routes(&mut tun).pending.is_empty());
        tun.stop().await.unwrap();
    }

    #[cfg(windows)]
    fn switching_tun(table: Option<&str>) -> TunManager {
        let mut tun = TunManager::new(Path::new("."));
        tun.orig_gw = Some("192.0.2.254".into());
        tun.bypass_ips = vec!["192.0.2.1".into(), "192.0.2.2".into()];
        tun.routes = cleanup::Routes::Fake(cleanup::FakeRoutes {
            table: table.map(String::from),
            fail_delete: true,
            ..Default::default()
        });
        tun
    }

    #[cfg(windows)]
    fn fake_routes(tun: &mut TunManager) -> &mut cleanup::FakeRoutes {
        let cleanup::Routes::Fake(fake) = &mut tun.routes else {
            unreachable!()
        };
        fake
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn switch_accepts_missing_route_and_clears_pending_cleanup() {
        let mut tun = switching_tun(Some("192.0.2.1 255.255.255.255 192.0.2.253 192.0.2.42 5"));
        fake_routes(&mut tun)
            .pending
            .insert("192.0.2.1".into(), "192.0.2.254".into());
        tun.update_bypass_routes(&["192.0.2.2".into()])
            .await
            .unwrap();
        assert_eq!(tun.bypass_ips, ["192.0.2.2"]);
        let fake = fake_routes(&mut tun);
        assert_eq!(fake.deleted, ["192.0.2.1"]);
        assert_eq!(fake.reads, 1);
        assert!(fake.pending.is_empty());
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn switch_journals_unverifiable_delete() {
        let mut tun = switching_tun(None);
        tun.update_bypass_routes(&["192.0.2.2".into()])
            .await
            .unwrap_err();
        assert_eq!(tun.bypass_ips, ["192.0.2.1", "192.0.2.2"]);
        assert_eq!(fake_routes(&mut tun).pending["192.0.2.1"], "192.0.2.254");
    }
}
