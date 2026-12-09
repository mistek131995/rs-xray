use anyhow::{Context, Result, bail};
use url::Url;
use uuid::Uuid;

use crate::models::{Protocol, ProxyNode, Security, Transport};

/// Parses a `ss://` (SIP002 or legacy base64) URI into a `ProxyNode`.
pub fn parse_ss(uri: &str) -> Result<ProxyNode> {
    let raw = uri
        .strip_prefix("ss://")
        .context("Expected ss:// scheme")?;

    let (main_part, fragment) = match raw.split_once('#') {
        Some((m, f)) => (m, Some(super::percent_decode(f))),
        None => (raw, None),
    };

    // Strip query string if plugin params exist
    let main_no_query = main_part.split('?').next().unwrap_or(main_part);

    let (method, password, server, port) = if let Some((userinfo_b64, hostport)) = main_no_query.split_once('@') {
        let userinfo = super::try_decode_base64_str(userinfo_b64)
            .unwrap_or_else(|| super::percent_decode(userinfo_b64));
        let (method, password) = userinfo
            .split_once(':')
            .context("Invalid Shadowsocks userinfo")?;
        let parsed = Url::parse(&format!("http://{hostport}")).context("Invalid Shadowsocks host:port")?;
        let server = parsed
            .host_str()
            .context("Missing SS server")?
            .trim_matches(|c| c == '[' || c == ']')
            .to_string();
        let port = parsed.port().context("Missing SS port")?;
        (method.to_string(), password.to_string(), server, port)
    } else {
        // Legacy format: ss://base64(method:password@host:port)
        let decoded = super::try_decode_base64_str(main_no_query)
            .context("Invalid legacy base64 in ss:// URI")?;
        let (userinfo, hostport) = decoded
            .rsplit_once('@')
            .context("Invalid legacy Shadowsocks format")?;
        let (method, password) = userinfo
            .split_once(':')
            .context("Invalid legacy Shadowsocks userinfo")?;
        let parsed = Url::parse(&format!("http://{hostport}")).context("Invalid legacy SS host:port")?;
        let server = parsed
            .host_str()
            .context("Missing SS server")?
            .trim_matches(|c| c == '[' || c == ']')
            .to_string();
        let port = parsed.port().context("Missing SS port")?;
        (method.to_string(), password.to_string(), server, port)
    };

    if server.is_empty() {
        bail!("Shadowsocks server is empty");
    }

    let name = fragment
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{server}:{port}"));

    Ok(ProxyNode {
        id: Uuid::new_v4(),
        name,
        protocol: Protocol::Shadowsocks,
        server,
        port,
        credential: password,
        method: Some(method),
        flow: None,
        transport: Transport::default(),
        security: Security::None,
        subscription_id: None,
        latency_ms: None,
        raw_uri: Some(uri.to_string()),
    })
}
