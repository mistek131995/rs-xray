pub mod shadowsocks;
pub mod trojan;
pub mod vless;
pub mod vmess;

use anyhow::{Result, bail};
use base64::{Engine as _, engine::general_purpose};
use chrono::Utc;
use uuid::Uuid;

use crate::models::{ProxyNode, Subscription};

/// Result of importing a subscription URL.
#[derive(Debug, Clone)]
pub struct ImportedSubscription {
    pub subscription: Subscription,
    pub nodes: Vec<ProxyNode>,
}

/// Parses raw text (single URI, newline-separated URIs, or base64-encoded subscription payload).
pub fn parse_nodes_from_text(input: &str, subscription_id: Option<Uuid>) -> Result<Vec<ProxyNode>> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        bail!("Input is empty");
    }

    // If it doesn't contain known URI schemes directly, try base64 decoding first.
    let decoded_storage;
    let text = if !contains_known_scheme(trimmed) {
        if let Some(decoded) = try_decode_base64_str(trimmed) {
            decoded_storage = decoded;
            decoded_storage.as_str()
        } else {
            trimmed
        }
    } else {
        trimmed
    };

    let mut nodes = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if let Ok(mut node) = parse_single_uri(line) {
            node.subscription_id = subscription_id;
            nodes.push(node);
        }
    }

    if nodes.is_empty() {
        bail!("No valid proxy URIs found in input");
    }

    Ok(nodes)
}

/// Parses a single proxy URI (`vless://`, `vmess://`, `trojan://`, `ss://`).
pub fn parse_single_uri(uri: &str) -> Result<ProxyNode> {
    let uri = uri.trim();
    if uri.starts_with("vless://") {
        vless::parse_vless(uri)
    } else if uri.starts_with("vmess://") {
        vmess::parse_vmess(uri)
    } else if uri.starts_with("trojan://") {
        trojan::parse_trojan(uri)
    } else if uri.starts_with("ss://") {
        shadowsocks::parse_ss(uri)
    } else {
        bail!("Unsupported URI scheme: {}", uri.chars().take(16).collect::<String>())
    }
}

/// Fetches and parses a remote subscription URL, including `Subscription-Userinfo` headers.
pub async fn fetch_subscription(url: &str, name_override: Option<String>) -> Result<ImportedSubscription> {
    let client = reqwest::Client::builder()
        .user_agent("v2rayN/7.0 RsXray/0.1")
        .timeout(std::time::Duration::from_secs(15))
        .build()?;

    let resp = client.get(url.trim()).send().await?.error_for_status()?;

    let userinfo = resp
        .headers()
        .get("subscription-userinfo")
        .and_then(|v| v.to_str().ok())
        .map(parse_userinfo_header)
        .unwrap_or_default();

    let header_title = resp
        .headers()
        .get("profile-title")
        .and_then(|v| v.to_str().ok())
        .map(|s| {
            if let Some(b64) = s.strip_prefix("base64:") {
                try_decode_base64_str(b64).unwrap_or_else(|| s.to_string())
            } else {
                s.to_string()
            }
        });

    let body = resp.text().await?;
    let sub_id = Uuid::new_v4();
    let nodes = parse_nodes_from_text(&body, Some(sub_id))?;

    let name = name_override
        .or(header_title)
        .unwrap_or_else(|| {
            url::Url::parse(url)
                .ok()
                .and_then(|u| u.host_str().map(|h| h.to_string()))
                .unwrap_or_else(|| "Subscription".to_string())
        });

    let subscription = Subscription {
        id: sub_id,
        name,
        url: url.trim().to_string(),
        updated_at: Some(Utc::now()),
        upload_bytes: userinfo.upload,
        download_bytes: userinfo.download,
        total_bytes: userinfo.total,
        expire_timestamp: userinfo.expire,
    };

    Ok(ImportedSubscription {
        subscription,
        nodes,
    })
}

#[derive(Default)]
struct UserinfoHeader {
    upload: Option<u64>,
    download: Option<u64>,
    total: Option<u64>,
    expire: Option<i64>,
}

fn parse_userinfo_header(header: &str) -> UserinfoHeader {
    let mut info = UserinfoHeader::default();
    for part in header.split(';') {
        let mut kv = part.trim().splitn(2, '=');
        let key = kv.next().unwrap_or("").trim().to_ascii_lowercase();
        let val = kv.next().unwrap_or("").trim();
        match key.as_str() {
            "upload" => info.upload = val.parse().ok(),
            "download" => info.download = val.parse().ok(),
            "total" => info.total = val.parse().ok(),
            "expire" => info.expire = val.parse().ok(),
            _ => {}
        }
    }
    info
}

fn contains_known_scheme(s: &str) -> bool {
    s.contains("vless://")
        || s.contains("vmess://")
        || s.contains("trojan://")
        || s.contains("ss://")
}

pub(crate) fn try_decode_base64_str(input: &str) -> Option<String> {
    let clean: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    let bytes = general_purpose::STANDARD
        .decode(&clean)
        .or_else(|_| general_purpose::STANDARD_NO_PAD.decode(&clean))
        .or_else(|_| general_purpose::URL_SAFE.decode(&clean))
        .or_else(|_| general_purpose::URL_SAFE_NO_PAD.decode(&clean))
        .ok()?;
    String::from_utf8(bytes).ok()
}

pub(crate) fn percent_decode(s: &str) -> String {
    url::form_urlencoded::parse(s.as_bytes())
        .map(|(k, v)| {
            if v.is_empty() {
                k.into_owned()
            } else {
                format!("{k}={v}")
            }
        })
        .collect::<Vec<_>>()
        .join("&")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{Protocol, Security, Transport};

    #[test]
    fn test_parse_vless_reality() {
        let uri = "vless://11111111-2222-3333-4444-555555555555@example.com:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.google.com&fp=chrome&pbk=AbCdEfGhIjKlMnOpQrStUvWxYz0123456789&sid=12ab34cd&type=tcp#MyServer";
        let node = parse_single_uri(uri).expect("should parse vless reality");
        assert_eq!(node.protocol, Protocol::Vless);
        assert_eq!(node.server, "example.com");
        assert_eq!(node.port, 443);
        assert_eq!(node.name, "MyServer");
        assert_eq!(node.flow.as_deref(), Some("xtls-rprx-vision"));
        assert!(matches!(node.transport, Transport::Tcp { .. }));
        match node.security {
            Security::Reality {
                sni,
                fingerprint,
                public_key,
                short_id,
                ..
            } => {
                assert_eq!(sni.as_deref(), Some("www.google.com"));
                assert_eq!(fingerprint.as_deref(), Some("chrome"));
                assert_eq!(public_key, "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789");
                assert_eq!(short_id.as_deref(), Some("12ab34cd"));
            }
            _ => panic!("expected reality security"),
        }
    }

    #[test]
    fn test_parse_base64_subscription() {
        let raw = "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?security=none&type=tcp#Node1\ntrojan://secret@5.6.7.8:443?sni=test.com#Node2";
        let b64 = general_purpose::STANDARD.encode(raw);
        let nodes = parse_nodes_from_text(&b64, None).expect("should parse base64 sub");
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].name, "Node1");
        assert_eq!(nodes[1].protocol, Protocol::Trojan);
    }
}
