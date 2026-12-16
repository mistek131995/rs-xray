use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, anyhow};
use serde_json::Value;
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::models::{Protocol, Transport};

use super::models::{
    DeployOptions, InboundSpec, RealityServerSettings, SecurityKind, ServerClient, ServerInbound,
    ServiceAction, TlsServerSettings, TransportKind, VpsServer, VpsStatus,
};
use super::server_config::{client_xray_email, generate_server_xray_config};
use super::ssh::{SshSession, get_pooled_session, invalidate_pooled_session};

const REMOTE_XRAY_CONFIG: &str = "/usr/local/etc/xray/config.json";
const REMOTE_TEMP_CONFIG: &str = "/tmp/rsxray-config-test.json";
const REMOTE_META_FILE: &str = "/usr/local/etc/xray/rsxray-meta.json";
const LONG_CMD_TIMEOUT: Duration = Duration::from_secs(180);

async fn pooled_session(server: &VpsServer) -> Result<Arc<SshSession>> {
    get_pooled_session(
        &server.host,
        server.port,
        &server.username,
        &server.ssh_auth()?,
        server.host_key_fingerprint.as_deref(),
    )
    .await
}

type TrafficStats = HashMap<String, (Option<u64>, Option<u64>)>;

fn apply_stats_to_inbounds(
    inbounds: &mut [ServerInbound],
    instance: &str,
    stats: &TrafficStats,
) -> bool {
    let mut changed = false;
    let mut names = HashMap::new();
    for client in inbounds.iter().flat_map(|ib| &ib.clients) {
        *names.entry(client.name.clone()).or_insert(0usize) += 1;
    }
    for client in inbounds.iter_mut().flat_map(|ib| &mut ib.clients) {
        let Some(&(up, down)) = stats
            .get(&client_xray_email(client))
            .or_else(|| stats.get(&client.name).filter(|_| names[&client.name] == 1))
        else {
            continue;
        };
        let (previous_up, previous_down) = match &client.traffic_sample {
            Some((id, u, d)) if id == instance => (*u, *d),
            _ => (0, 0),
        };
        let up = up.unwrap_or(previous_up);
        let down = down.unwrap_or(previous_down);
        let sample = (instance.to_owned(), up, down);
        if client.traffic_sample.as_ref() == Some(&sample) {
            continue;
        }
        client.up_bytes = client
            .up_bytes
            .saturating_add(up.checked_sub(previous_up).unwrap_or(up));
        client.down_bytes = client
            .down_bytes
            .saturating_add(down.checked_sub(previous_down).unwrap_or(down));
        client.traffic_sample = Some(sample);
        changed = true;
    }
    changed
}

fn merge_saved_stats(inbounds: &mut [ServerInbound], saved: &[ServerInbound]) {
    let by_id: HashMap<_, _> = saved
        .iter()
        .flat_map(|ib| &ib.clients)
        .map(|client| (client.id, client))
        .collect();
    for client in inbounds.iter_mut().flat_map(|ib| &mut ib.clients) {
        if let Some(old) = by_id.get(&client.id) {
            client.up_bytes = old.up_bytes;
            client.down_bytes = old.down_bytes;
            client.traffic_sample.clone_from(&old.traffic_sample);
        }
    }
}

pub async fn fetch_vps_status_and_stats(
    server: &VpsServer,
) -> Result<(VpsStatus, Option<Vec<ServerInbound>>, Option<String>)> {
    let ssh = pooled_session(server).await?;
    let sudo = server.username != "root";
    let (status, metadata) = tokio::join!(
        query_status_on_session(&ssh),
        query_meta_on_session(&ssh, sudo),
    );
    let status = match status {
        Ok(s) => s,
        Err(e) => {
            invalidate_pooled_session(&server.host, server.port, &server.username).await;
            return Err(e);
        }
    };
    let (revision, mut meta) = metadata?;
    if status.xray_running && let Some(items) = &mut meta {
        persist_traffic(&ssh, sudo, &revision, items, StatsMode::Regular).await?;
    }
    Ok((status, meta, ssh.host_key_fingerprint.clone()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrafficOutcome {
    Complete,
    ApiUnavailable,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StatsMode {
    Regular,
    BeforeStop,
}

async fn persist_traffic(
    ssh: &SshSession,
    use_sudo: bool,
    revision: &str,
    items: &mut [ServerInbound],
    mode: StatsMode,
) -> Result<TrafficOutcome> {
    if items.iter().all(|ib| ib.clients.is_empty()) {
        return Ok(TrafficOutcome::Complete);
    }
    let Some((instance, stats)) = query_stats_on_session(ssh, mode).await? else {
        return Ok(TrafficOutcome::ApiUnavailable);
    };
    if apply_stats_to_inbounds(items, &instance, &stats) {
        save_meta(ssh, use_sudo, revision, items, false).await?;
    }
    Ok(TrafficOutcome::Complete)
}

async fn save_before_stop(ssh: &SshSession, use_sudo: bool) -> Result<TrafficOutcome> {
    let (revision, meta) = query_meta_on_session(ssh, use_sudo).await?;
    if let Some(mut items) = meta {
        return persist_traffic(ssh, use_sudo, &revision, &mut items, StatsMode::BeforeStop).await;
    }
    Ok(TrafficOutcome::Complete)
}

async fn query_meta_on_session(
    ssh: &SshSession,
    use_sudo: bool,
) -> Result<(String, Option<Vec<ServerInbound>>)> {
    let sudo = if use_sudo { "sudo -n " } else { "" };
    let raw = ssh.exec_checked(&format!(
        "if test -f {REMOTE_META_FILE}; then {sudo}sh -c 'cksum < {REMOTE_META_FILE} && cat {REMOTE_META_FILE}'; else echo missing; fi"
    )).await?;
    if raw.trim() == "missing" {
        return Ok(("missing".into(), None));
    }
    let (revision, data) = raw
        .split_once('\n')
        .ok_or_else(|| anyhow!("Missing VPS metadata"))?;
    anyhow::ensure!(
        !revision.is_empty() && revision.bytes().all(|b| b.is_ascii_digit() || b == b' '),
        "Invalid metadata checksum"
    );
    Ok((revision.to_owned(), Some(serde_json::from_str(data)?)))
}

// Only commit against the version we read. A concurrent panel can safely retry:
// Xray counters are never reset, and the sample and totals are replaced together.
async fn save_meta(
    ssh: &SshSession,
    use_sudo: bool,
    revision: &str,
    items: &[ServerInbound],
    config: bool,
) -> Result<()> {
    let data = serde_json::to_vec_pretty(items)?;
    let sudo = if use_sudo { "sudo -n " } else { "" };
    let install = if config {
        format!("mv {REMOTE_TEMP_CONFIG} {REMOTE_XRAY_CONFIG}")
    } else {
        String::new()
    };
    let script = format!(
        r#"{sudo}sh -ec '
umask 077
file={REMOTE_META_FILE}
tmp=$(mktemp "$file.XXXXXXXX")
trap "rm -f \"$tmp\"" EXIT
cat > "$tmp"
test "$(wc -c < "$tmp")" -eq {size}
mkdir "$file.lock" || {{ echo "VPS metadata busy, retry" >&2; exit 1; }}
trap "rm -f \"$tmp\"; rmdir \"$file.lock\"" EXIT
current=missing
if test -f "$file"; then current=$(cksum < "$file"); fi
test "$current" = "{revision}" || {{ echo "VPS metadata changed, refresh and retry" >&2; exit 1; }}
{install}
mv -f "$tmp" "$file"
'"#,
        size = data.len()
    );
    let out = ssh
        .exec_with_input(&script, LONG_CMD_TIMEOUT, Some(&data))
        .await?;
    anyhow::ensure!(
        out.exit_code == 0,
        "Failed to save VPS metadata: {}",
        out.stderr.trim()
    );
    Ok(())
}

/// Fetches OS, hardware, and Xray service status from a VPS over SSH.
pub async fn fetch_vps_status(server: &VpsServer) -> Result<VpsStatus> {
    let ssh = pooled_session(server).await?;
    match query_status_on_session(&ssh).await {
        Ok(status) => Ok(status),
        Err(e) => {
            invalidate_pooled_session(&server.host, server.port, &server.username).await;
            Err(e)
        }
    }
}

async fn query_status_on_session(ssh: &SshSession) -> Result<VpsStatus> {
    let probe_script = r#"
echo "OS=$(grep -E '^PRETTY_NAME=' /etc/os-release 2>/dev/null | cut -d= -f2- | tr -d '"')"
echo "XRAY_INSTALLED=$(command -v xray >/dev/null 2>&1 && echo 1 || echo 0)"
echo "XRAY_ACTIVE=$(systemctl is-active xray 2>/dev/null || echo inactive)"
echo "XRAY_VER=$(xray version 2>/dev/null | head -n1 | awk '{print $2}')"
echo "UPTIME=$(uptime -p 2>/dev/null | sed 's/^up //')"
S1=$(grep '^cpu ' /proc/stat 2>/dev/null)
sleep 0.2
S2=$(grep '^cpu ' /proc/stat 2>/dev/null)
CPU=$(awk -v a="$S1" -v b="$S2" 'BEGIN{split(a,x," "); split(b,y," "); u1=x[2]+x[3]+x[4]; t1=u1+x[5]+x[6]+x[7]+x[8]; u2=y[2]+y[3]+y[4]; t2=u2+y[5]+y[6]+y[7]+y[8]; if(t2>t1) printf "%.1f", (u2-u1)*100/(t2-t1)}' 2>/dev/null)
if [ -z "$CPU" ]; then CPU=$(awk '{printf "%.1f", $1*100}' /proc/loadavg 2>/dev/null); fi
echo "CPU=$CPU"
RAM=$(awk '/MemTotal:/{t=$2} /MemAvailable:/{a=$2} END{if(t>0) printf "%d/%d", (t-a)/1024, t/1024}' /proc/meminfo 2>/dev/null)
if [ -z "$RAM" ]; then RAM=$(free -m 2>/dev/null | awk '/Mem:/ {print $3 "/" $2}'); fi
echo "RAM=$RAM"
echo "DISK=$(df -BG / 2>/dev/null | awk 'NR==2 {gsub("G","",$3); gsub("G","",$2); print $3 "/" $2}')"
"#;

    let out = ssh.exec(probe_script).await?;

    let mut status = VpsStatus {
        online: true,
        ..Default::default()
    };

    for line in out.stdout.lines() {
        if let Some((k, v)) = line.split_once('=') {
            let val = v.trim();
            if val.is_empty() {
                continue;
            }
            match k {
                "OS" => status.os_name = Some(val.to_string()),
                "XRAY_INSTALLED" => status.xray_installed = val == "1",
                "XRAY_ACTIVE" => status.xray_running = val == "active",
                "XRAY_VER" => {
                    status.xray_installed = true;
                    status.xray_version = Some(val.to_string());
                }
                "UPTIME" => status.uptime = Some(val.to_string()),
                "CPU" => status.cpu_percent = val.parse::<f32>().ok(),
                "RAM" => {
                    if let Some((used, total)) = val.split_once('/') {
                        status.ram_used_mb = used.parse().ok();
                        status.ram_total_mb = total.parse().ok();
                    }
                }
                "DISK" => {
                    if let Some((used, total)) = val.split_once('/') {
                        status.disk_used_gb = used.parse().ok();
                        status.disk_total_gb = total.parse().ok();
                    }
                }
                _ => {}
            }
        }
    }

    Ok(status)
}

async fn query_stats_on_session(
    ssh: &SshSession,
    mode: StatsMode,
) -> Result<Option<(String, TrafficStats)>> {
    // Limit only the VPS-local command. Transport failures must never be treated as API failures.
    let prefix = match mode {
        StatsMode::Regular => "set --",
        // Reserve the fifth second for a query process that ignores SIGTERM.
        StatsMode::BeforeStop => "export LC_ALL=C; set -- timeout --verbose -k 1s 4s",
    };
    let script = r#"
instance() { systemctl show xray -p InvocationID -p MainPID | tr '\n' ' '; }
before=$(instance)
case "$before" in
  *MainPID=0*) echo stopped; exit 0;;
  *MainPID=*) ;;
  *) echo "Cannot read Xray service state" >&2; exit 1;;
esac
stats=$("$@" xray api statsquery --server=127.0.0.1:10085 -pattern 'user>>>')
rc=$?
test "$before" = "$(instance)" || { echo "Xray restarted during traffic query" >&2; exit 1; }
if [ "$rc" -ne 0 ]; then
    printf '%s\n' "$stats" >&2
    case "$rc" in
        124) exit 74;;
        125|126|127) exit 1;;
        *) exit 75;;
    esac
fi
printf '%s\n%s\n' "$before" "$stats"
"#;
    let out = ssh.exec(&format!("{prefix}\n{script}")).await?;
    interpret_stats(mode, out.exit_code, &out.stdout, &out.stderr)
}

fn interpret_stats(
    mode: StatsMode,
    code: u32,
    stdout: &str,
    stderr: &str,
) -> Result<Option<(String, TrafficStats)>> {
    if mode == StatsMode::BeforeStop {
        let error = stderr.to_ascii_lowercase();
        let unavailable = [
            "connection refused", "connection reset by peer", "context deadline exceeded",
            "deadlineexceeded", "i/o timeout", "code = unavailable", "connection timed out",
        ].iter().any(|message| error.contains(message));
        // GNU timeout may return 137 instead of 124 after killing the query.
        let timed_out = error.contains("timeout: sending signal");
        if code == 74 || (code == 75 && (unavailable || timed_out)) {
            return Ok(None);
        }
    }
    anyhow::ensure!(code == 0, "Xray stats query failed: {}", stderr.trim());
    parse_service_stats(stdout).map(Some)
}

fn parse_service_stats(raw: &str) -> Result<(String, TrafficStats)> {
    if raw.trim() == "stopped" {
        return Ok((String::new(), HashMap::new()));
    }
    let (instance, data) = raw
        .split_once('\n')
        .ok_or_else(|| anyhow!("Incomplete Xray statistics"))?;
    Ok((instance.to_owned(), parse_statsquery_json(data)?))
}

fn parse_statsquery_json(raw: &str) -> Result<TrafficStats> {
    let mut map: TrafficStats = HashMap::new();
    let json = serde_json::from_str::<Value>(raw)?;
    if let Some(stats) = json.get("stat").and_then(|s| s.as_array()) {
        for item in stats {
            let name = item
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            let value = item
                .get("value")
                .and_then(|v| {
                    v.as_u64()
                        .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
                })
                .unwrap_or(0);
            let parts: Vec<&str> = name.split(">>>").collect();
            if parts.len() == 4 && parts[0] == "user" && parts[2] == "traffic" {
                let entry = map.entry(parts[1].to_string()).or_default();
                match parts[3] {
                    "uplink" => entry.0 = Some(value),
                    "downlink" => entry.1 = Some(value),
                    _ => {}
                }
            }
        }
    }
    Ok(map)
}

fn default_client_flow(
    protocol: &Protocol,
    transport: TransportKind,
    security: SecurityKind,
) -> Option<String> {
    if *protocol == Protocol::Vless
        && transport == TransportKind::Tcp
        && security == SecurityKind::Reality
    {
        Some("xtls-rprx-vision".to_string())
    } else {
        None
    }
}

/// Builds a `ServerInbound` from an `InboundSpec`, generating REALITY keys on the remote VPS if needed.
async fn build_inbound_from_spec(ssh: &SshSession, spec: &InboundSpec) -> Result<ServerInbound> {
    let credential = match spec.protocol {
        Protocol::Vless | Protocol::Vmess => Uuid::new_v4().to_string(),
        Protocol::Trojan | Protocol::Shadowsocks => {
            Uuid::new_v4().simple().to_string()[..16].to_string()
        }
    };

    let flow = default_client_flow(&spec.protocol, spec.transport, spec.security);

    let first_client = ServerClient {
        id: Uuid::new_v4(),
        name: if spec.first_client_name.trim().is_empty() {
            "Main".to_string()
        } else {
            spec.first_client_name.trim().to_string()
        },
        credential,
        flow,
        enabled: true,
        limit_gb: None,
        expire_at: None,
        up_bytes: 0,
        down_bytes: 0,
        traffic_sample: None,
    };

    let domain_or_sni = if spec.sni_or_domain.trim().is_empty() {
        "www.microsoft.com".to_string()
    } else {
        spec.sni_or_domain.trim().to_string()
    };
    let path_clean = if spec.ws_or_grpc_path.trim().is_empty() {
        "/ws".to_string()
    } else {
        spec.ws_or_grpc_path.trim().to_string()
    };

    let transport = match spec.transport {
        TransportKind::Tcp => Transport::Tcp { header_type: None },
        TransportKind::Ws => Transport::Ws {
            path: Some(path_clean),
            host: Some(domain_or_sni.clone()),
        },
        TransportKind::Grpc => Transport::Grpc {
            service_name: Some(path_clean.trim_start_matches('/').to_string()),
            mode: None,
        },
        TransportKind::Xhttp => Transport::Xhttp {
            path: Some(path_clean),
            host: Some(domain_or_sni.clone()),
            mode: Some("auto".to_string()),
        },
        TransportKind::HttpUpgrade => Transport::HttpUpgrade {
            path: Some(path_clean),
            host: Some(domain_or_sni.clone()),
        },
    };

    let (reality, tls) = match spec.security {
        SecurityKind::Reality => {
            let key_out = ssh.exec_checked("xray x25519").await?;
            let (private_key, public_key) = parse_x25519_output(&key_out)?;
            let short_id = Uuid::new_v4().simple().to_string()[..8].to_string();
            let dest = if domain_or_sni.contains(':') {
                domain_or_sni.clone()
            } else {
                format!("{}:443", domain_or_sni)
            };
            let sni_only = domain_or_sni
                .split(':')
                .next()
                .unwrap_or("www.microsoft.com")
                .to_string();
            (
                Some(RealityServerSettings {
                    dest,
                    server_names: vec![sni_only],
                    private_key,
                    public_key,
                    short_ids: vec![short_id],
                    fingerprint: "chrome".to_string(),
                }),
                None,
            )
        }
        SecurityKind::Tls => (
            None,
            Some(TlsServerSettings {
                server_name: domain_or_sni,
                cert_file: spec.tls_cert_file.trim().to_string(),
                key_file: spec.tls_key_file.trim().to_string(),
                alpn: vec!["h2".to_string(), "http/1.1".to_string()],
            }),
        ),
        SecurityKind::None => (None, None),
    };

    let tag_proto = match spec.protocol {
        Protocol::Vless => "vless",
        Protocol::Vmess => "vmess",
        Protocol::Trojan => "trojan",
        Protocol::Shadowsocks => "ss",
    };

    let ib_id = Uuid::new_v4();
    let id_suffix = &ib_id.simple().to_string()[..4];

    Ok(ServerInbound {
        id: ib_id,
        tag: format!("{tag_proto}-{}-{id_suffix}", spec.port),
        protocol: spec.protocol.clone(),
        port: spec.port,
        listen: "0.0.0.0".to_string(),
        transport,
        reality,
        tls,
        clients: vec![first_client],
        enabled: true,
    })
}

/// Validates generated config in `/tmp` before atomically moving it to `/usr/local/etc/xray/config.json`.
/// Also flushes in-memory Xray traffic counters into `inbounds` before restarting so stats aren't lost.
async fn atomic_write_and_restart(
    ssh: &SshSession,
    inbounds: &mut [ServerInbound],
    use_sudo: bool,
) -> Result<()> {
    let (revision, meta) = query_meta_on_session(ssh, use_sudo).await?;
    if let Some(mut saved) = meta {
        let (instance, stats) = query_stats_on_session(ssh, StatsMode::Regular)
            .await?
            .ok_or_else(|| anyhow!("Xray API unavailable"))?;
        apply_stats_to_inbounds(&mut saved, &instance, &stats);
        merge_saved_stats(inbounds, &saved);
    }
    let sudo = if use_sudo { "sudo -n " } else { "" };
    let config_json = generate_server_xray_config(inbounds);
    let config_str = serde_json::to_string_pretty(&config_json)?;

    ssh.write_file(REMOTE_TEMP_CONFIG, config_str.as_bytes(), false)
        .await?;
    ssh.exec_checked(&format!(
        "{sudo}xray run -test -config {REMOTE_TEMP_CONFIG}"
    ))
    .await?;
    save_meta(ssh, use_sudo, &revision, inbounds, true).await?;
    ssh.exec_checked(&format!(
        "{sudo}systemctl enable xray && {sudo}systemctl restart xray"
    ))
    .await?;
    Ok(())
}

/// Installs Xray-core on a Linux VPS, configures the selected inbound, and starts `xray.service`.
pub async fn deploy_xray_server(
    server: &VpsServer,
    opts: &DeployOptions,
    log_tx: mpsc::UnboundedSender<String>,
) -> Result<(ServerInbound, VpsStatus, Option<String>)> {
    let emit = |msg: &str| {
        let _ = log_tx.send(msg.to_string());
    };

    emit(&format!(
        "[1/6] Подключение к {}:{} по SSH...",
        server.host, server.port
    ));
    let ssh = SshSession::connect(
        &server.host,
        server.port,
        &server.username,
        &server.ssh_auth()?,
        server.host_key_fingerprint.as_deref(),
    )
    .await?;
    let fp = ssh.host_key_fingerprint.clone();
    let use_sudo = server.username != "root";
    let sudo = if use_sudo { "sudo -n " } else { "" };

    emit("[2/6] Проверка ОС и зависимостей (curl, unzip)...");
    let os_check = ssh
        .exec("grep -E '^PRETTY_NAME=' /etc/os-release 2>/dev/null | cut -d= -f2- | tr -d '\"'; uname -m")
        .await?;
    emit(&format!(
        "  Система: {}",
        os_check.stdout.replace('\n', " | ").trim()
    ));

    ssh.exec_with_timeout(
        &format!(
            "command -v curl >/dev/null 2>&1 && command -v unzip >/dev/null 2>&1 || ({sudo}apt-get update -y && {sudo}apt-get install -y curl unzip || {sudo}dnf install -y curl unzip || {sudo}yum install -y curl unzip)"
        ),
        LONG_CMD_TIMEOUT,
    )
    .await?;

    let version_arg = opts
        .xray_version
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(|v| {
            let clean: String = v
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-' || *c == '_')
                .collect();
            if clean.starts_with('v') {
                clean
            } else {
                format!("v{clean}")
            }
        });

    emit(&format!(
        "[3/6] Установка Xray-core ({}) и systemd-сервиса...",
        version_arg.as_deref().unwrap_or("latest")
    ));

    let download_url = if let Some(ver) = &version_arg {
        format!(
            "https://github.com/XTLS/Xray-core/releases/download/{ver}/Xray-linux-$XRAY_ARCH.zip"
        )
    } else {
        "https://github.com/XTLS/Xray-core/releases/latest/download/Xray-linux-$XRAY_ARCH.zip"
            .to_string()
    };

    let install_script = format!(
        r#"set -e
ARCH=$(uname -m)
case "$ARCH" in
  x86_64|amd64) XRAY_ARCH="64" ;;
  aarch64|arm64) XRAY_ARCH="arm64-v8a" ;;
  armv7l) XRAY_ARCH="arm32-v7a" ;;
  *) echo "Unsupported arch: $ARCH" >&2; exit 1 ;;
esac
curl -fsSL -o /tmp/rsxray-core.zip "{download_url}"
rm -rf /tmp/rsxray-dist
unzip -oq /tmp/rsxray-core.zip -d /tmp/rsxray-dist
{sudo}install -d /usr/local/bin /usr/local/share/xray /usr/local/etc/xray /var/log/xray
{sudo}install -m 755 /tmp/rsxray-dist/xray /usr/local/bin/xray
if [ -f /tmp/rsxray-dist/geoip.dat ]; then {sudo}cp -f /tmp/rsxray-dist/geoip.dat /usr/local/share/xray/; fi
if [ -f /tmp/rsxray-dist/geosite.dat ]; then {sudo}cp -f /tmp/rsxray-dist/geosite.dat /usr/local/share/xray/; fi
rm -rf /tmp/rsxray-core.zip /tmp/rsxray-dist
cat <<'EOF' | {sudo}tee /etc/systemd/system/xray.service >/dev/null
[Unit]
Description=Xray Service
Documentation=https://github.com/xtls
After=network.target nss-lookup.target

[Service]
User=root
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ExecStart=/usr/local/bin/xray run -config /usr/local/etc/xray/config.json
Restart=on-failure
RestartPreventExitStatus=23
LimitNPROC=10000
LimitNOFILE=1000000

[Install]
WantedBy=multi-user.target
EOF
{sudo}systemctl daemon-reload"#
    );

    let install_out = ssh.exec_with_timeout(&install_script, LONG_CMD_TIMEOUT).await?;
    if install_out.exit_code != 0 {
        ssh.disconnect().await;
        let combined = format!(
            "{}\n{}",
            install_out.stderr.trim(),
            install_out.stdout.trim()
        );
        let tail: Vec<&str> = combined
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .rev()
            .take(8)
            .collect();
        let summary: Vec<&str> = tail.into_iter().rev().collect();
        return Err(anyhow!(
            "Ошибка установки Xray (exit {}): {}",
            install_out.exit_code,
            summary.join(" | ")
        ));
    }

    emit("[4/6] Подготовка параметров Inbound и ключей...");
    let inbound = build_inbound_from_spec(&ssh, &opts.inbound).await?;

    if opts.enable_bbr {
        emit("  Включение TCP BBR...");
        let _ = ssh
            .exec(&format!(
                "grep -q 'tcp_congestion_control=bbr' /etc/sysctl.conf || (echo 'net.core.default_qdisc=fq' | {sudo}tee -a /etc/sysctl.conf >/dev/null && echo 'net.ipv4.tcp_congestion_control=bbr' | {sudo}tee -a /etc/sysctl.conf >/dev/null && {sudo}sysctl -p >/dev/null 2>&1)"
            ))
            .await;
    }

    if opts.configure_firewall {
        emit(&format!(
            "  Открытие порта {} в фаерволе (если активен)...",
            opts.inbound.port
        ));
        let _ = ssh
            .exec(&format!(
                "command -v ufw >/dev/null 2>&1 && {sudo}ufw status | grep -q 'Status: active' && {sudo}ufw allow {}/tcp || true",
                opts.inbound.port
            ))
            .await;
    }

    emit("[5/6] Проверка config.json и запуск xray.service...");
    let mut all_inbounds = server.inbounds.clone();
    all_inbounds.push(inbound.clone());
    atomic_write_and_restart(&ssh, &mut all_inbounds, use_sudo).await?;

    emit("[6/6] Сбор статуса сервера...");
    let status = query_status_on_session(&ssh).await.unwrap_or(VpsStatus {
        online: true,
        xray_installed: true,
        xray_running: true,
        ..Default::default()
    });
    ssh.disconnect().await;

    emit("✓ Xray-сервер успешно установлен и запущен!");
    Ok((inbound, status, fp))
}

/// Creates a new inbound on an already-provisioned VPS, validates config, and restarts Xray.
pub async fn add_inbound_on_server(
    server: &VpsServer,
    spec: &InboundSpec,
    open_firewall: bool,
) -> Result<ServerInbound> {
    if server.inbounds.iter().any(|i| i.port == spec.port) {
        return Err(anyhow!("Port {} is already used by another inbound", spec.port));
    }

    let ssh = pooled_session(server).await?;
    let use_sudo = server.username != "root";
    let sudo = if use_sudo { "sudo -n " } else { "" };

    let inbound = build_inbound_from_spec(&ssh, spec).await?;

    if open_firewall {
        let _ = ssh
            .exec(&format!(
                "command -v ufw >/dev/null 2>&1 && {sudo}ufw status | grep -q 'Status: active' && {sudo}ufw allow {}/tcp || true",
                spec.port
            ))
            .await;
    }

    let mut all_inbounds = server.inbounds.clone();
    all_inbounds.push(inbound.clone());
    if let Err(e) = atomic_write_and_restart(&ssh, &mut all_inbounds, use_sudo).await {
        invalidate_pooled_session(&server.host, server.port, &server.username).await;
        return Err(e);
    }

    Ok(inbound)
}

/// Updates an existing inbound on a VPS while preserving all existing clients.
pub async fn update_inbound_on_server(
    server: &VpsServer,
    ib_id: Uuid,
    spec: &InboundSpec,
    open_firewall: bool,
) -> Result<Vec<ServerInbound>> {
    if server
        .inbounds
        .iter()
        .any(|i| i.id != ib_id && i.port == spec.port)
    {
        return Err(anyhow!("Port {} is already used by another inbound", spec.port));
    }

    let ssh = pooled_session(server).await?;
    let use_sudo = server.username != "root";
    let sudo = if use_sudo { "sudo -n " } else { "" };

    let mut updated_inbounds = server.inbounds.clone();
    let existing = updated_inbounds
        .iter_mut()
        .find(|i| i.id == ib_id)
        .ok_or_else(|| anyhow!("Inbound not found"))?;

    let domain_or_sni = if spec.sni_or_domain.trim().is_empty() {
        "www.microsoft.com".to_string()
    } else {
        spec.sni_or_domain.trim().to_string()
    };
    let path_clean = if spec.ws_or_grpc_path.trim().is_empty() {
        "/ws".to_string()
    } else {
        spec.ws_or_grpc_path.trim().to_string()
    };

    existing.protocol = spec.protocol.clone();
    existing.port = spec.port;
    existing.transport = match spec.transport {
        TransportKind::Tcp => Transport::Tcp { header_type: None },
        TransportKind::Ws => Transport::Ws {
            path: Some(path_clean),
            host: Some(domain_or_sni.clone()),
        },
        TransportKind::Grpc => Transport::Grpc {
            service_name: Some(path_clean.trim_start_matches('/').to_string()),
            mode: None,
        },
        TransportKind::Xhttp => Transport::Xhttp {
            path: Some(path_clean),
            host: Some(domain_or_sni.clone()),
            mode: Some("auto".to_string()),
        },
        TransportKind::HttpUpgrade => Transport::HttpUpgrade {
            path: Some(path_clean),
            host: Some(domain_or_sni.clone()),
        },
    };

    match spec.security {
        SecurityKind::Reality => {
            let dest = if domain_or_sni.contains(':') {
                domain_or_sni.clone()
            } else {
                format!("{}:443", domain_or_sni)
            };
            let sni_only = domain_or_sni
                .split(':')
                .next()
                .unwrap_or("www.microsoft.com")
                .to_string();

            if let Some(r) = &mut existing.reality {
                r.dest = dest;
                r.server_names = vec![sni_only];
            } else {
                let key_out = ssh.exec_checked("xray x25519").await?;
                let (private_key, public_key) = parse_x25519_output(&key_out)?;
                let short_id = Uuid::new_v4().simple().to_string()[..8].to_string();
                existing.reality = Some(RealityServerSettings {
                    dest,
                    server_names: vec![sni_only],
                    private_key,
                    public_key,
                    short_ids: vec![short_id],
                    fingerprint: "chrome".to_string(),
                });
            }
            existing.tls = None;
        }
        SecurityKind::Tls => {
            existing.reality = None;
            existing.tls = Some(TlsServerSettings {
                server_name: domain_or_sni,
                cert_file: spec.tls_cert_file.trim().to_string(),
                key_file: spec.tls_key_file.trim().to_string(),
                alpn: vec!["h2".to_string(), "http/1.1".to_string()],
            });
        }
        SecurityKind::None => {
            existing.reality = None;
            existing.tls = None;
        }
    }

    let updated_flow = default_client_flow(&spec.protocol, spec.transport, spec.security);
    for client in &mut existing.clients {
        client.flow = updated_flow.clone();
    }

    if open_firewall {
        let _ = ssh
            .exec(&format!(
                "command -v ufw >/dev/null 2>&1 && {sudo}ufw status | grep -q 'Status: active' && {sudo}ufw allow {}/tcp || true",
                spec.port
            ))
            .await;
    }

    if let Err(e) = atomic_write_and_restart(&ssh, &mut updated_inbounds, use_sudo).await {
        invalidate_pooled_session(&server.host, server.port, &server.username).await;
        return Err(e);
    }
    Ok(updated_inbounds)
}

/// Regenerates the x25519 keypair and shortId for a REALITY inbound and restarts Xray.
pub async fn regenerate_reality_keys(
    server: &VpsServer,
    ib_id: Uuid,
) -> Result<Vec<ServerInbound>> {
    let ssh = pooled_session(server).await?;
    let use_sudo = server.username != "root";

    let key_out = ssh.exec_checked("xray x25519").await?;
    let (private_key, public_key) = parse_x25519_output(&key_out)?;
    let short_id = Uuid::new_v4().simple().to_string()[..8].to_string();

    let mut updated_inbounds = server.inbounds.clone();
    let ib = updated_inbounds
        .iter_mut()
        .find(|i| i.id == ib_id)
        .ok_or_else(|| anyhow!("Inbound not found"))?;
    let reality = ib
        .reality
        .as_mut()
        .ok_or_else(|| anyhow!("Inbound does not use REALITY"))?;
    reality.private_key = private_key;
    reality.public_key = public_key;
    reality.short_ids = vec![short_id];

    if let Err(e) = atomic_write_and_restart(&ssh, &mut updated_inbounds, use_sudo).await {
        invalidate_pooled_session(&server.host, server.port, &server.username).await;
        return Err(e);
    }
    Ok(updated_inbounds)
}

/// Upgrades or reinstalls the `xray` binary on a VPS to the specified version (or `latest`).
pub async fn upgrade_xray_on_server(
    server: &VpsServer,
    target_version: Option<&str>,
) -> Result<(VpsStatus, TrafficOutcome)> {
    let ssh = pooled_session(server).await?;
    let use_sudo = server.username != "root";
    let sudo = if use_sudo { "sudo -n " } else { "" };

    let version_arg = target_version
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(|v| {
            let clean: String = v
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-' || *c == '_')
                .collect();
            if clean.starts_with('v') {
                clean
            } else {
                format!("v{clean}")
            }
        });

    let download_url = if let Some(ver) = &version_arg {
        format!(
            "https://github.com/XTLS/Xray-core/releases/download/{ver}/Xray-linux-$XRAY_ARCH.zip"
        )
    } else {
        "https://github.com/XTLS/Xray-core/releases/latest/download/Xray-linux-$XRAY_ARCH.zip"
            .to_string()
    };

    let stage = format!("/tmp/rsxray-upgrade-{}", Uuid::new_v4());
    let script = format!(
        r#"set -e
ARCH=$(uname -m)
case "$ARCH" in
  x86_64|amd64) XRAY_ARCH="64" ;;
  aarch64|arm64) XRAY_ARCH="arm64-v8a" ;;
  armv7l) XRAY_ARCH="arm32-v7a" ;;
  *) echo "Unsupported arch: $ARCH" >&2; exit 1 ;;
esac
mkdir -m 700 {stage}
curl -fsSL -o {stage}/core.zip "{download_url}"
unzip -oq {stage}/core.zip -d {stage}/dist"#
    );
    // Keep counting traffic during the download, then sample with the old binary.
    let prepare = async {
        ssh.exec_checked_with_timeout(&script, LONG_CMD_TIMEOUT)
            .await?;
        save_before_stop(&ssh, use_sudo).await
    }
    .await;
    let traffic = match prepare {
        Ok(outcome) => outcome,
        Err(err) => {
            let _ = ssh.exec(&format!("rm -rf {stage}")).await;
            return Err(err);
        }
    };

    let script = format!(
        r#"set -e
trap 'rm -rf {stage}' EXIT
{sudo}install -m 755 {stage}/dist/xray /usr/local/bin/xray
if [ -f {stage}/dist/geoip.dat ]; then {sudo}cp -f {stage}/dist/geoip.dat /usr/local/share/xray/; fi
if [ -f {stage}/dist/geosite.dat ]; then {sudo}cp -f {stage}/dist/geosite.dat /usr/local/share/xray/; fi
{sudo}systemctl restart xray"#
    );

    let out = ssh.exec_with_timeout(&script, LONG_CMD_TIMEOUT).await?;
    if out.exit_code != 0 {
        return Err(anyhow!("Upgrade failed (exit {}): {}", out.exit_code, out.stderr.trim()));
    }

    Ok((query_status_on_session(&ssh).await?, traffic))
}

/// Stops, disables, and removes Xray-core, its systemd service, and configs from the remote VPS.
pub async fn uninstall_xray_on_server(server: &VpsServer) -> Result<VpsStatus> {
    let ssh = pooled_session(server).await?;

    let sudo = if server.username == "root" { "" } else { "sudo -n " };
    let script = format!(
        r#"{sudo}systemctl stop xray 2>/dev/null || true
{sudo}systemctl disable xray 2>/dev/null || true
{sudo}rm -f /etc/systemd/system/xray.service
{sudo}systemctl daemon-reload 2>/dev/null || true
{sudo}rm -rf /usr/local/bin/xray /usr/local/etc/xray /usr/local/share/xray /tmp/rsxray-config-test.json /tmp/rsxray-core.zip /tmp/rsxray-dist"#
    );

    let out = ssh.exec(&script).await?;
    if out.exit_code != 0 {
        return Err(anyhow!(
            "Uninstall failed (exit {}): {}",
            out.exit_code,
            out.stderr.trim()
        ));
    }

    query_status_on_session(&ssh).await
}

/// Syncs the local `VpsServer.inbounds` to the remote VPS, validates, and restarts Xray.
pub async fn sync_server_config(server: &VpsServer) -> Result<Vec<ServerInbound>> {
    let ssh = pooled_session(server).await?;
    let use_sudo = server.username != "root";
    let mut inbounds = server.inbounds.clone();
    if let Err(e) = atomic_write_and_restart(&ssh, &mut inbounds, use_sudo).await {
        invalidate_pooled_session(&server.host, server.port, &server.username).await;
        return Err(e);
    }
    Ok(inbounds)
}

/// Starts, stops, or restarts `xray.service` on the remote VPS.
pub async fn control_xray_service(server: &VpsServer, action: ServiceAction) -> Result<TrafficOutcome> {
    let ssh = pooled_session(server).await?;
    let traffic = match action {
        ServiceAction::Start => TrafficOutcome::Complete,
        ServiceAction::Stop | ServiceAction::Restart => {
            save_before_stop(&ssh, server.username != "root").await?
        }
    };
    let sudo = if server.username == "root" { "" } else { "sudo -n " };
    let verb = match action {
        ServiceAction::Start => "start",
        ServiceAction::Stop => "stop",
        ServiceAction::Restart => "restart",
    };
    if let Err(e) = ssh.exec_checked(&format!("{sudo}systemctl {verb} xray")).await {
        invalidate_pooled_session(&server.host, server.port, &server.username).await;
        return Err(e);
    }
    Ok(traffic)
}

/// Fetches recent `xray.service` journald logs from the remote VPS.
pub async fn fetch_xray_logs(server: &VpsServer, lines: usize) -> Result<String> {
    let ssh = pooled_session(server).await?;
    let out = match ssh
        .exec(&format!("journalctl -u xray -n {} --no-pager", lines))
        .await
    {
        Ok(o) => o,
        Err(e) => {
            invalidate_pooled_session(&server.host, server.port, &server.username).await;
            return Err(e);
        }
    };
    Ok(if out.stdout.trim().is_empty() {
        out.stderr
    } else {
        out.stdout
    })
}

fn parse_x25519_output(output: &str) -> Result<(String, String)> {
    let mut priv_key = None;
    let mut pub_key = None;

    for line in output.lines() {
        let trimmed = line.trim();
        if let Some((_, val)) = trimmed.split_once(':') {
            let v = val.trim().to_string();
            let lower = trimmed.to_lowercase();
            if lower.starts_with("private") {
                priv_key = Some(v);
            } else if lower.starts_with("public") || lower.starts_with("password") {
                pub_key = Some(v);
            }
        }
    }

    match (priv_key, pub_key) {
        (Some(p), Some(pub_k)) if !p.is_empty() && !pub_k.is_empty() => Ok((p, pub_k)),
        _ => Err(anyhow!("Failed to parse x25519 keys from output: {}", output)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn legacy_inbounds() -> Vec<ServerInbound> {
        serde_json::from_value(serde_json::json!([{
            "id": Uuid::new_v4(), "tag": "test", "port": 443, "protocol": Protocol::Vless,
            "clients": [{"id": Uuid::new_v4(), "name": "alice", "credential": "test", "up_bytes": 100}]
        }])).unwrap()
    }

    #[test]
    fn only_final_read_can_skip_an_unreachable_api() {
        for (code, message) in [
            (74, ""),
            (75, "timeout: sending signal KILL to command 'xray'"),
            (75, "dial tcp 127.0.0.1:10085: connect: connection refused"),
            (75, "rpc error: code = Unavailable"),
            (75, "context deadline exceeded"),
        ] {
            assert!(interpret_stats(StatsMode::BeforeStop, code, "", message).unwrap().is_none());
            assert!(interpret_stats(StatsMode::Regular, code, "", message).is_err());
        }
    }

    #[test]
    fn final_read_does_not_ignore_other_failures() {
        for (code, message) in [
            (1, "Xray restarted during traffic query"),
            (1, "timeout: command not found"),
            (75, "invalid argument"),
            (255, "connection refused"),
        ] {
            assert!(interpret_stats(StatsMode::BeforeStop, code, "", message).is_err());
        }
        assert!(interpret_stats(StatsMode::BeforeStop, 0, "MainPID=12\n{", "").is_err());
        assert!(interpret_stats(StatsMode::BeforeStop, 0, "stopped\n", "").unwrap().is_some());
    }

    #[test]
    fn stopped_service_is_distinct_from_a_failed_final_read() {
        assert!(parse_service_stats("stopped\n").unwrap().1.is_empty());
        assert!(parse_service_stats("").is_err());
        assert!(parse_service_stats("MainPID=12\n{").is_err());
    }

    #[test]
    fn final_sample_survives_stop_and_next_start() {
        let mut saved = legacy_inbounds();
        for (pid, bytes) in [(12, 20), (12, 25), (13, 3)] {
            let raw = format!(
                "MainPID={pid}\n{}",
                serde_json::json!({"stat": [{
                    "name": "user>>>alice>>>traffic>>>uplink", "value": bytes
                }]})
            );
            let (instance, stats) = parse_service_stats(&raw).unwrap();
            apply_stats_to_inbounds(&mut saved, &instance, &stats);
            saved = serde_json::from_slice(&serde_json::to_vec(&saved).unwrap()).unwrap();
        }
        assert_eq!(saved[0].clients[0].up_bytes, 128);
    }

    #[test]
    fn refresh_persists_totals_and_retries_are_idempotent() {
        let mut saved = legacy_inbounds();
        let key = client_xray_email(&saved[0].clients[0]);
        let first = HashMap::from([(key.clone(), (Some(20), Some(4)))]);
        assert!(apply_stats_to_inbounds(&mut saved, "first", &first));
        let mut next: Vec<ServerInbound> =
            serde_json::from_slice(&serde_json::to_vec(&saved).unwrap()).unwrap();
        assert!(!apply_stats_to_inbounds(&mut next, "first", &first));
        apply_stats_to_inbounds(
            &mut next,
            "first",
            &HashMap::from([(key, (Some(25), Some(10)))]),
        );
        assert_eq!(next[0].clients[0].up_bytes, 125);
        assert_eq!(next[0].clients[0].down_bytes, 10);
        let partial = HashMap::from([("alice".into(), (Some(26), None))]);
        apply_stats_to_inbounds(&mut next, "first", &partial);
        let full = HashMap::from([("alice".into(), (Some(26), Some(11)))]);
        apply_stats_to_inbounds(&mut next, "first", &full);
        assert_eq!(next[0].clients[0].down_bytes, 11);
    }

    #[test]
    fn new_process_counts_from_zero_and_stale_edits_keep_totals() {
        let mut saved = legacy_inbounds();
        let mut edits = saved.clone();
        edits[0].clients[0].name = "renamed".into();
        for (instance, up) in [("first", 20), ("second", 30), ("second", 5)] {
            apply_stats_to_inbounds(
                &mut saved,
                instance,
                &HashMap::from([("alice".into(), (Some(up), None))]),
            );
        }
        merge_saved_stats(&mut edits, &saved);
        assert_eq!(edits[0].clients[0].name, "renamed");
        assert_eq!(edits[0].clients[0].up_bytes, 155);
        assert_eq!(
            edits[0].clients[0].traffic_sample,
            saved[0].clients[0].traffic_sample
        );
    }

    #[test]
    fn parses_xray_statsquery_json() {
        let raw = r#"{
            "stat": [
                { "name": "user>>>alice>>>traffic>>>uplink", "value": "12345" },
                { "name": "user>>>alice>>>traffic>>>downlink", "value": 67890 },
                { "name": "inbound>>>api>>>traffic>>>uplink", "value": 999 }
            ]
        }"#;
        let parsed = parse_statsquery_json(raw).unwrap();
        assert_eq!(parsed.get("alice"), Some(&(Some(12345), Some(67890))));
        assert_eq!(parsed.len(), 1);
    }

    #[test]
    fn parses_x25519_legacy_and_new_formats() {
        let legacy = "Private key: priv_123\nPublic key: pub_456\n";
        assert_eq!(
            parse_x25519_output(legacy).unwrap(),
            ("priv_123".to_string(), "pub_456".to_string())
        );

        let modern = "PrivateKey: priv_abc\nPassword: pub_xyz\nHash32: ignored\n";
        assert_eq!(
            parse_x25519_output(modern).unwrap(),
            ("priv_abc".to_string(), "pub_xyz".to_string())
        );
    }
}
