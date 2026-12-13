use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Supported proxy protocols in the universal client model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Vless,
    Vmess,
    Trojan,
    Shadowsocks,
}

impl std::fmt::Display for Protocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Protocol::Vless => write!(f, "VLESS"),
            Protocol::Vmess => write!(f, "VMess"),
            Protocol::Trojan => write!(f, "Trojan"),
            Protocol::Shadowsocks => write!(f, "Shadowsocks"),
        }
    }
}

/// Transport layer settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Transport {
    Tcp {
        header_type: Option<String>,
    },
    Ws {
        path: Option<String>,
        host: Option<String>,
    },
    Grpc {
        service_name: Option<String>,
        mode: Option<String>,
    },
    Xhttp {
        path: Option<String>,
        host: Option<String>,
        mode: Option<String>,
    },
    HttpUpgrade {
        path: Option<String>,
        host: Option<String>,
    },
}

impl Default for Transport {
    fn default() -> Self {
        Transport::Tcp { header_type: None }
    }
}

/// TLS / REALITY security settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "security", rename_all = "lowercase")]
pub enum Security {
    None,
    Tls {
        sni: Option<String>,
        alpn: Vec<String>,
        fingerprint: Option<String>,
        allow_insecure: bool,
    },
    Reality {
        sni: Option<String>,
        fingerprint: Option<String>,
        public_key: String,
        short_id: Option<String>,
        spider_x: Option<String>,
    },
}

impl Default for Security {
    fn default() -> Self {
        Security::None
    }
}

/// Universal proxy node representation, independent of any specific core (Xray, sing-box, etc.).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyNode {
    pub id: Uuid,
    pub name: String,
    pub protocol: Protocol,
    pub server: String,
    pub port: u16,
    /// UUID for VLESS/VMess, password for Trojan/Shadowsocks.
    pub credential: String,
    /// Encryption/method (e.g., "none" for VLESS, "auto" for VMess, "2022-blake3-aes-128-gcm" for SS).
    pub method: Option<String>,
    /// Flow control (e.g., "xtls-rprx-vision").
    pub flow: Option<String>,
    pub transport: Transport,
    pub security: Security,
    /// Optional subscription ID this node belongs to.
    pub subscription_id: Option<Uuid>,
    /// Last measured TCP/HTTP latency in milliseconds.
    pub latency_ms: Option<u64>,
    /// Original raw URI if imported from a link.
    pub raw_uri: Option<String>,
}

/// Subscription metadata including traffic/expiration parsed from `Subscription-Userinfo`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Subscription {
    pub id: Uuid,
    pub name: String,
    pub url: String,
    pub updated_at: Option<DateTime<Utc>>,
    pub upload_bytes: Option<u64>,
    pub download_bytes: Option<u64>,
    pub total_bytes: Option<u64>,
    pub expire_timestamp: Option<i64>,
}

/// Available core engines (extensible for sing-box, mihomo, xray-rust, etc.).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CoreKind {
    Xray,
}

impl std::fmt::Display for CoreKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CoreKind::Xray => write!(f, "Xray-core"),
        }
    }
}

/// Installed core binary version on disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledCore {
    pub kind: CoreKind,
    pub version: String,
    pub binary_path: String,
}

/// GitHub release info for downloading a core version.
#[derive(Debug, Clone)]
pub struct RemoteCoreRelease {
    pub tag_name: String,
    pub published_at: String,
    pub download_url: String,
    pub asset_name: String,
    pub size_bytes: u64,
}

/// Routing mode for generated configs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum RoutingMode {
    #[default]
    GlobalProxy,
    BypassLanAndRu,
    AllowDomains,
}

impl std::fmt::Display for RoutingMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RoutingMode::GlobalProxy => write!(f, "Global Proxy"),
            RoutingMode::BypassLanAndRu => write!(f, "Bypass LAN & RU"),
            RoutingMode::AllowDomains => write!(f, "Allow-Domains (Split)"),
        }
    }
}

/// UI language selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum Language {
    #[default]
    Russian,
    English,
}

impl std::fmt::Display for Language {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Language::Russian => write!(f, "Русский"),
            Language::English => write!(f, "English"),
        }
    }
}

/// How system traffic is routed into the proxy core.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ConnectionMode {
    #[cfg_attr(windows, default)]
    SystemProxy,
    Tun,
    #[cfg_attr(not(windows), default)]
    LocalOnly,
}

/// Persistent application settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppSettings {
    #[serde(default)]
    pub auto_check_app_updates: bool,
    #[serde(default)]
    pub language: Language,
    pub active_core_version: Option<String>,
    pub active_node_id: Option<Uuid>,
    pub socks_port: u16,
    pub http_port: u16,
    #[serde(default = "default_api_port")]
    pub api_port: u16,
    pub routing_mode: RoutingMode,
    #[serde(default)]
    pub connection_mode: ConnectionMode,
    #[serde(default)]
    pub enable_system_proxy: bool,
    #[serde(default)]
    pub enable_tun: bool,
    #[serde(default = "default_ping_interval")]
    pub ping_interval_secs: u64,
    #[serde(default = "crate::routing_lists::default_allow_domains_lists")]
    pub allow_domains_lists: Vec<String>,
    #[serde(default)]
    pub custom_allow_domains: Vec<String>,
}

fn default_api_port() -> u16 {
    10085
}

fn default_ping_interval() -> u64 {
    30
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            language: Language::Russian,
            auto_check_app_updates: false,
            active_core_version: None,
            active_node_id: None,
            socks_port: 10808,
            http_port: 10809,
            api_port: 10085,
            routing_mode: RoutingMode::GlobalProxy,
            connection_mode: ConnectionMode::default(),
            enable_system_proxy: cfg!(windows),
            enable_tun: false,
            ping_interval_secs: 30,
            allow_domains_lists: crate::routing_lists::default_allow_domains_lists(),
            custom_allow_domains: Vec::new(),
        }
    }
}
