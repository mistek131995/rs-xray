use std::collections::HashMap;

use anyhow::{Context, Result, bail};
use url::Url;
use uuid::Uuid;

use crate::models::{Protocol, ProxyNode, Security, Transport};

/// Parses a `trojan://` URI into a `ProxyNode`.
pub fn parse_trojan(uri: &str) -> Result<ProxyNode> {
    let parsed = Url::parse(uri).context("Invalid Trojan URL")?;
    if parsed.scheme() != "trojan" {
        bail!("Expected trojan:// scheme");
    }

    let password = parsed.username().to_string();
    if password.is_empty() {
        bail!("Trojan URI missing password");
    }

    let server = parsed
        .host_str()
        .context("Trojan URI missing host")?
        .trim_matches(|c| c == '[' || c == ']')
        .to_string();
    let port = parsed.port().unwrap_or(443);

    let params: HashMap<String, String> = parsed
        .query_pairs()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.into_owned()))
        .collect();

    let name = parsed
        .fragment()
        .map(|f| super::percent_decode(f))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{server}:{port}"));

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
        _ => Transport::Tcp {
            header_type: params.get("headertype").cloned(),
        },
    };

    let security = match params.get("security").map(|s| s.as_str()).unwrap_or("tls") {
        "none" => Security::None,
        "reality" => Security::Reality {
            sni: params.get("sni").cloned(),
            fingerprint: params.get("fp").cloned(),
            public_key: params.get("pbk").cloned().unwrap_or_default(),
            short_id: params.get("sid").cloned(),
            spider_x: params.get("spx").cloned(),
        },
        _ => {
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
                sni: params.get("sni").cloned().or_else(|| Some(server.clone())),
                alpn,
                fingerprint: params.get("fp").cloned(),
                allow_insecure,
            }
        }
    };

    Ok(ProxyNode {
        id: Uuid::new_v4(),
        name,
        protocol: Protocol::Trojan,
        server,
        port,
        credential: password,
        method: None,
        flow: None,
        transport,
        security,
        subscription_id: None,
        latency_ms: None,
        raw_uri: Some(uri.to_string()),
    })
}
