use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::models::{Protocol, Transport};

/// SSH authentication method for connecting to a VPS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SshAuth {
    Password {
        password: String,
    },
    PrivateKey {
        key_pem: String,
        #[serde(default)]
        passphrase: Option<String>,
    },
    PrivateKeyPath {
        path: String,
        #[serde(default)]
        passphrase: Option<String>,
    },
}

impl Default for SshAuth {
    fn default() -> Self {
        Self::Password {
            password: String::new(),
        }
    }
}

/// Server-side REALITY configuration for an inbound.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealityServerSettings {
    pub dest: String,
    pub server_names: Vec<String>,
    pub private_key: String,
    pub public_key: String,
    pub short_ids: Vec<String>,
    #[serde(default = "default_fingerprint")]
    pub fingerprint: String,
}

/// Server-side TLS configuration for an inbound.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsServerSettings {
    pub server_name: String,
    pub cert_file: String,
    pub key_file: String,
    #[serde(default)]
    pub alpn: Vec<String>,
}

/// Transport kind selector for UI and inbound creation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TransportKind {
    #[default]
    Tcp,
    Ws,
    Grpc,
    Xhttp,
    HttpUpgrade,
}

impl std::fmt::Display for TransportKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TransportKind::Tcp => write!(f, "TCP"),
            TransportKind::Ws => write!(f, "WebSocket"),
            TransportKind::Grpc => write!(f, "gRPC"),
            TransportKind::Xhttp => write!(f, "XHTTP"),
            TransportKind::HttpUpgrade => write!(f, "HttpUpgrade"),
        }
    }
}

/// Security kind selector for UI and inbound creation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SecurityKind {
    #[default]
    Reality,
    Tls,
    None,
}

impl std::fmt::Display for SecurityKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SecurityKind::Reality => write!(f, "REALITY"),
            SecurityKind::Tls => write!(f, "TLS"),
            SecurityKind::None => write!(f, "None"),
        }
    }
}

fn default_fingerprint() -> String {
    "chrome".to_string()
}

/// A client/user profile configured on a VPS Xray inbound.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerClient {
    pub id: Uuid,
    pub name: String,
    /// UUID for VLESS/VMess, password for Trojan/Shadowsocks.
    pub credential: String,
    #[serde(default)]
    pub flow: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub limit_gb: Option<u64>,
    #[serde(default)]
    pub expire_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub up_bytes: u64,
    #[serde(default)]
    pub down_bytes: u64,
    /// Last Xray service invocation and absolute uplink/downlink counters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traffic_sample: Option<(String, u64, u64)>,
}

fn default_true() -> bool {
    true
}

/// A server-side Xray inbound configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerInbound {
    pub id: Uuid,
    pub tag: String,
    pub protocol: Protocol,
    pub port: u16,
    #[serde(default = "default_listen")]
    pub listen: String,
    #[serde(default)]
    pub transport: Transport,
    #[serde(default)]
    pub reality: Option<RealityServerSettings>,
    #[serde(default)]
    pub tls: Option<TlsServerSettings>,
    #[serde(default)]
    pub clients: Vec<ServerClient>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_listen() -> String {
    "0.0.0.0".to_string()
}

/// Live telemetry and status fetched from a VPS over SSH.
#[derive(Debug, Clone, Default)]
pub struct VpsStatus {
    pub online: bool,
    pub xray_installed: bool,
    pub xray_running: bool,
    pub xray_version: Option<String>,
    pub os_name: Option<String>,
    pub uptime: Option<String>,
    pub cpu_percent: Option<f32>,
    pub ram_used_mb: Option<u64>,
    pub ram_total_mb: Option<u64>,
    pub disk_used_gb: Option<f32>,
    pub disk_total_gb: Option<f32>,
}

/// Managed VPS server profile stored in `AppData`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VpsServer {
    pub id: Uuid,
    pub name: String,
    pub host: String,
    #[serde(default = "default_ssh_port")]
    pub port: u16,
    #[serde(default = "default_ssh_user")]
    pub username: String,
    pub auth: SshAuth,
    #[serde(default)]
    pub inbounds: Vec<ServerInbound>,
    #[serde(default)]
    pub xray_installed: bool,
    #[serde(default)]
    pub xray_version: Option<String>,
    #[serde(default)]
    pub os_info: Option<String>,
    #[serde(default)]
    pub host_key_fingerprint: Option<String>,
    #[serde(skip)]
    pub last_status: Option<VpsStatus>,
}

fn default_ssh_port() -> u16 {
    22
}

fn default_ssh_user() -> String {
    "root".to_string()
}

/// Specification for creating a new inbound on a VPS.
#[derive(Debug, Clone)]
pub struct InboundSpec {
    pub protocol: Protocol,
    pub port: u16,
    pub transport: TransportKind,
    pub security: SecurityKind,
    pub sni_or_domain: String,
    pub ws_or_grpc_path: String,
    pub tls_cert_file: String,
    pub tls_key_file: String,
    pub first_client_name: String,
}

impl Default for InboundSpec {
    fn default() -> Self {
        Self {
            protocol: Protocol::Vless,
            port: 443,
            transport: TransportKind::Tcp,
            security: SecurityKind::Reality,
            sni_or_domain: "www.microsoft.com".to_string(),
            ws_or_grpc_path: "/ws".to_string(),
            tls_cert_file: "/etc/ssl/xray/fullchain.pem".to_string(),
            tls_key_file: "/etc/ssl/xray/privkey.key".to_string(),
            first_client_name: "Main".to_string(),
        }
    }
}

/// Options for 1-click Xray deployment onto a VPS.
#[derive(Debug, Clone)]
pub struct DeployOptions {
    pub inbound: InboundSpec,
    pub xray_version: Option<String>,
    pub enable_bbr: bool,
    pub configure_firewall: bool,
    pub add_to_local_client: bool,
}

impl Default for DeployOptions {
    fn default() -> Self {
        Self {
            inbound: InboundSpec::default(),
            xray_version: None,
            enable_bbr: true,
            configure_firewall: true,
            add_to_local_client: true,
        }
    }
}

/// Systemd service control actions for Xray on a VPS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceAction {
    Start,
    Stop,
    Restart,
}
