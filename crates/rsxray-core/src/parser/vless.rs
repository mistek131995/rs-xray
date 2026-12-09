use std::collections::HashMap;

use anyhow::{Context, Result, bail};
use url::Url;
use uuid::Uuid;

use crate::models::{Protocol, ProxyNode, Security, Transport};

/// Parses a `vless://` URI into a universal `ProxyNode`.
pub fn parse_vless(uri: &str) -> Result<ProxyNode> {
    let parsed = Url::parse(uri).context("Invalid VLESS URL")?;
    if parsed.scheme() != "vless" {
        bail!("Expected vless:// scheme");
    }

    let credential = parsed.username().to_string();
    if credential.is_empty() {
        bail!("VLESS URI missing UUID");
    }

    let server = parsed
        .host_str()
        .context("VLESS URI missing host")?
        .trim_matches(|c| c == '[' || c == ']')
        .to_string();
    let port = parsed.port().context("VLESS URI missing port")?;

    let params: HashMap<String, String> = parsed
        .query_pairs()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.into_owned()))
        .collect();

    let name = parsed
        .fragment()
        .map(|f| super::percent_decode(f))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{server}:{port}"));

    let method = params.get("encryption").cloned().or_else(|| Some("none".to_string()));
    let flow = params.get("flow").filter(|s| !s.is_empty()).cloned();

    let net_type = params.get("type").map(|s| s.as_str()).unwrap_or("tcp");
    let transport = match net_type {
        "ws" => Transport::Ws {
            path: params.get("path").cloned(),
            host: params.get("host").cloned(),
        },
        "grpc" => Transport::Grpc {
            service_name: params.get("servicename").cloned(),
            mode: params.get("mode").cloned(),
        },
        "xhttp" | "splithttp" => Transport::Xhttp {
            path: params.get("path").cloned(),
            host: params.get("host").cloned(),
            mode: params.get("mode").cloned(),
        },
        "httpupgrade" => Transport::HttpUpgrade {
            path: params.get("path").cloned(),
            host: params.get("host").cloned(),
        },
        _ => Transport::Tcp {
            header_type: params.get("headertype").cloned(),
        },
    };

    let sec_type = params.get("security").map(|s| s.as_str()).unwrap_or("none");
    let security = match sec_type {
        "tls" => {
            let alpn = params
                .get("alpn")
                .map(|a| {
                    a.split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_default();
            let allow_insecure = params
                .get("allowinsecure")
                .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                .unwrap_or(false);
            Security::Tls {
                sni: params.get("sni").cloned(),
                alpn,
                fingerprint: params.get("fp").cloned(),
                allow_insecure,
            }
        }
        "reality" => Security::Reality {
            sni: params.get("sni").cloned(),
            fingerprint: params.get("fp").cloned(),
            public_key: params
                .get("pbk")
                .cloned()
                .context("REALITY config missing public key (pbk)")?,
            short_id: params.get("sid").filter(|s| !s.is_empty()).cloned(),
            spider_x: params.get("spx").filter(|s| !s.is_empty()).cloned(),
        },
        _ => Security::None,
    };

    Ok(ProxyNode {
        id: Uuid::new_v4(),
        name,
        protocol: Protocol::Vless,
        server,
        port,
        credential,
        method,
        flow,
        transport,
        security,
        subscription_id: None,
        latency_ms: None,
        raw_uri: Some(uri.to_string()),
    })
}
