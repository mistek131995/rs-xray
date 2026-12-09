use anyhow::{Context, Result, bail};
use serde::Deserialize;
use uuid::Uuid;

use crate::models::{Protocol, ProxyNode, Security, Transport};

#[derive(Debug, Deserialize)]
struct VmessJson {
    #[serde(default)]
    ps: String,
    add: String,
    #[serde(deserialize_with = "de_u16_or_string")]
    port: u16,
    id: String,
    #[serde(default)]
    scy: Option<String>,
    #[serde(default)]
    net: Option<String>,
    #[serde(default, rename = "type")]
    header_type: Option<String>,
    #[serde(default)]
    host: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    tls: Option<String>,
    #[serde(default)]
    sni: Option<String>,
    #[serde(default)]
    alpn: Option<String>,
    #[serde(default)]
    fp: Option<String>,
}

fn de_u16_or_string<'de, D>(deserializer: D) -> std::result::Result<u16, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum PortVal {
        Num(u16),
        Str(String),
    }

    match PortVal::deserialize(deserializer)? {
        PortVal::Num(n) => Ok(n),
        PortVal::Str(s) => s.parse::<u16>().map_err(serde::de::Error::custom),
    }
}

/// Parses a `vmess://` base64-encoded JSON URI into a `ProxyNode`.
pub fn parse_vmess(uri: &str) -> Result<ProxyNode> {
    let payload = uri
        .strip_prefix("vmess://")
        .context("Expected vmess:// scheme")?;
    let json_str = super::try_decode_base64_str(payload).context("Invalid base64 in vmess:// URI")?;
    let v: VmessJson = serde_json::from_str(&json_str).context("Invalid VMess JSON")?;

    if v.add.is_empty() || v.id.is_empty() {
        bail!("VMess config missing server address or UUID");
    }

    let net = v.net.as_deref().unwrap_or("tcp");
    let transport = match net {
        "ws" => Transport::Ws {
            path: v.path.clone(),
            host: v.host.clone(),
        },
        "grpc" => Transport::Grpc {
            service_name: v.path.clone(),
            mode: v.header_type.clone(),
        },
        "httpupgrade" => Transport::HttpUpgrade {
            path: v.path.clone(),
            host: v.host.clone(),
        },
        _ => Transport::Tcp {
            header_type: v.header_type.clone(),
        },
    };

    let security = if v.tls.as_deref() == Some("tls") {
        let alpn = v
            .alpn
            .map(|a| {
                a.split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        Security::Tls {
            sni: v.sni.or(v.host),
            alpn,
            fingerprint: v.fp,
            allow_insecure: false,
        }
    } else {
        Security::None
    };

    let name = if v.ps.trim().is_empty() {
        format!("{}:{}", v.add, v.port)
    } else {
        v.ps
    };

    Ok(ProxyNode {
        id: Uuid::new_v4(),
        name,
        protocol: Protocol::Vmess,
        server: v.add,
        port: v.port,
        credential: v.id,
        method: v.scy.or_else(|| Some("auto".to_string())),
        flow: None,
        transport,
        security,
        subscription_id: None,
        latency_ms: None,
        raw_uri: Some(uri.to_string()),
    })
}
