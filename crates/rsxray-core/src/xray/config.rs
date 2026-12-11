use serde_json::{Value, json};

use crate::models::{AppSettings, Protocol, ProxyNode, RoutingMode, Security, Transport};
use crate::routing_lists::AllowDomainsRules;

/// Generates an Xray-core JSON configuration for the given node and settings.
pub fn generate_xray_config(node: &ProxyNode, settings: &AppSettings) -> Value {
    generate_xray_config_with_lists(node, settings, None)
}

/// Generates an Xray-core JSON configuration with optional `allow-domains` rules.
pub fn generate_xray_config_with_lists(
    node: &ProxyNode,
    settings: &AppSettings,
    allow_domains: Option<&AllowDomainsRules>,
) -> Value {
    let outbound = build_proxy_outbound(node);
    let routing = build_routing(settings.routing_mode, allow_domains);

    json!({
        "log": {
            "loglevel": "warning",
            "access": "none"
        },
        "stats": {},
        "api": {
            "tag": "api",
            "services": ["StatsService"]
        },
        "policy": {
            "system": {
                "statsOutboundUplink": true,
                "statsOutboundDownlink": true
            }
        },
        "inbounds": [
            {
                "tag": "api",
                "port": settings.api_port,
                "listen": "127.0.0.1",
                "protocol": "dokodemo-door",
                "settings": {
                    "address": "127.0.0.1"
                }
            },
            {
                "tag": "socks-in",
                "port": settings.socks_port,
                "listen": "127.0.0.1",
                "protocol": "socks",
                "sniffing": {
                    "enabled": true,
                    "destOverride": ["http", "tls", "quic"],
                    "routeOnly": false
                },
                "settings": {
                    "auth": "noauth",
                    "udp": true
                }
            },
            {
                "tag": "http-in",
                "port": settings.http_port,
                "listen": "127.0.0.1",
                "protocol": "http",
                "sniffing": {
                    "enabled": true,
                    "destOverride": ["http", "tls", "quic"],
                    "routeOnly": false
                }
            }
        ],
        "outbounds": [
            outbound,
            {
                "tag": "direct",
                "protocol": "freedom"
            },
            {
                "tag": "block",
                "protocol": "blackhole"
            }
        ],
        "routing": routing
    })
}

fn build_proxy_outbound(node: &ProxyNode) -> Value {
    let stream_settings = build_stream_settings(node);

    match node.protocol {
        Protocol::Vless => {
            let mut user = json!({
                "id": node.credential,
                "encryption": node.method.as_deref().unwrap_or("none"),
            });
            if let Some(flow) = &node.flow {
                if !flow.is_empty() {
                    user["flow"] = json!(flow);
                }
            }
            json!({
                "tag": "proxy",
                "protocol": "vless",
                "settings": {
                    "vnext": [{
                        "address": node.server,
                        "port": node.port,
                        "users": [user]
                    }]
                },
                "streamSettings": stream_settings
            })
        }
        Protocol::Vmess => {
            json!({
                "tag": "proxy",
                "protocol": "vmess",
                "settings": {
                    "vnext": [{
                        "address": node.server,
                        "port": node.port,
                        "users": [{
                            "id": node.credential,
                            "security": node.method.as_deref().unwrap_or("auto")
                        }]
                    }]
                },
                "streamSettings": stream_settings
            })
        }
        Protocol::Trojan => {
            json!({
                "tag": "proxy",
                "protocol": "trojan",
                "settings": {
                    "servers": [{
                        "address": node.server,
                        "port": node.port,
                        "password": node.credential
                    }]
                },
                "streamSettings": stream_settings
            })
        }
        Protocol::Shadowsocks => {
            json!({
                "tag": "proxy",
                "protocol": "shadowsocks",
                "settings": {
                    "servers": [{
                        "address": node.server,
                        "port": node.port,
                        "method": node.method.as_deref().unwrap_or("aes-256-gcm"),
                        "password": node.credential
                    }]
                },
                "streamSettings": stream_settings
            })
        }
    }
}

fn build_stream_settings(node: &ProxyNode) -> Value {
    let mut stream = serde_json::Map::new();

    match &node.transport {
        Transport::Tcp { header_type } => {
            stream.insert("network".into(), json!("tcp"));
            if let Some(ht) = header_type {
                if ht != "none" && !ht.is_empty() {
                    stream.insert(
                        "tcpSettings".into(),
                        json!({ "header": { "type": ht } }),
                    );
                }
            }
        }
        Transport::Ws { path, host } => {
            stream.insert("network".into(), json!("ws"));
            let mut ws = serde_json::Map::new();
            if let Some(p) = path {
                ws.insert("path".into(), json!(p));
            }
            if let Some(h) = host {
                ws.insert("headers".into(), json!({ "Host": h }));
            }
            stream.insert("wsSettings".into(), Value::Object(ws));
        }
        Transport::Grpc { service_name, mode } => {
            stream.insert("network".into(), json!("grpc"));
            let mut grpc = serde_json::Map::new();
            if let Some(sn) = service_name {
                grpc.insert("serviceName".into(), json!(sn));
            }
            if let Some(m) = mode {
                grpc.insert("multiMode".into(), json!(m == "multi"));
            }
            stream.insert("grpcSettings".into(), Value::Object(grpc));
        }
        Transport::Xhttp { path, host, mode } => {
            stream.insert("network".into(), json!("xhttp"));
            let mut xhttp = serde_json::Map::new();
            if let Some(p) = path {
                xhttp.insert("path".into(), json!(p));
            }
            if let Some(h) = host {
                xhttp.insert("host".into(), json!(h));
            }
            if let Some(m) = mode {
                xhttp.insert("mode".into(), json!(m));
            }
            stream.insert("xhttpSettings".into(), Value::Object(xhttp));
        }
        Transport::HttpUpgrade { path, host } => {
            stream.insert("network".into(), json!("httpupgrade"));
            let mut hu = serde_json::Map::new();
            if let Some(p) = path {
                hu.insert("path".into(), json!(p));
            }
            if let Some(h) = host {
                hu.insert("host".into(), json!(h));
            }
            stream.insert("httpupgradeSettings".into(), Value::Object(hu));
        }
    }

    match &node.security {
        Security::None => {
            stream.insert("security".into(), json!("none"));
        }
        Security::Tls {
            sni,
            alpn,
            fingerprint,
            allow_insecure,
        } => {
            stream.insert("security".into(), json!("tls"));
            let mut tls = serde_json::Map::new();
            if let Some(s) = sni {
                tls.insert("serverName".into(), json!(s));
            }
            if !alpn.is_empty() {
                tls.insert("alpn".into(), json!(alpn));
            }
            if let Some(fp) = fingerprint {
                tls.insert("fingerprint".into(), json!(fp));
            }
            if *allow_insecure {
                tls.insert("allowInsecure".into(), json!(true));
            }
            stream.insert("tlsSettings".into(), Value::Object(tls));
        }
        Security::Reality {
            sni,
            fingerprint,
            public_key,
            short_id,
            spider_x,
        } => {
            stream.insert("security".into(), json!("reality"));
            let mut reality = serde_json::Map::new();
            if let Some(s) = sni {
                reality.insert("serverName".into(), json!(s));
            }
            reality.insert(
                "fingerprint".into(),
                json!(fingerprint.as_deref().unwrap_or("chrome")),
            );
            reality.insert("publicKey".into(), json!(public_key));
            if let Some(sid) = short_id {
                reality.insert("shortId".into(), json!(sid));
            }
            if let Some(spx) = spider_x {
                reality.insert("spiderX".into(), json!(spx));
            }
            stream.insert("realitySettings".into(), Value::Object(reality));
        }
    }

    Value::Object(stream)
}

fn build_routing(mode: RoutingMode, allow_domains: Option<&AllowDomainsRules>) -> Value {
    let mut rules = vec![
        json!({
            "type": "field",
            "inboundTag": ["api"],
            "outboundTag": "api"
        }),
        json!({
            "type": "field",
            "ip": ["geoip:private"],
            "outboundTag": "direct"
        }),
    ];

    match mode {
        RoutingMode::GlobalProxy => {}
        RoutingMode::BypassLanAndRu => {
            rules.push(json!({
                "type": "field",
                "domain": ["geosite:category-ru", "regexp:\\.ru$"],
                "outboundTag": "direct"
            }));
            rules.push(json!({
                "type": "field",
                "ip": ["geoip:ru"],
                "outboundTag": "direct"
            }));
        }
        RoutingMode::AllowDomains => {
            if let Some(lists) = allow_domains {
                if !lists.domains.is_empty() {
                    rules.push(json!({
                        "type": "field",
                        "domain": lists.domains,
                        "outboundTag": "proxy"
                    }));
                }
                if !lists.ips.is_empty() {
                    rules.push(json!({
                        "type": "field",
                        "ip": lists.ips,
                        "outboundTag": "proxy"
                    }));
                }
            }
            rules.push(json!({
                "type": "field",
                "network": "tcp,udp",
                "outboundTag": "direct"
            }));
        }
    }

    let domain_strategy = if mode == RoutingMode::AllowDomains {
        "IPIfNonMatch"
    } else {
        "AsIs"
    };

    json!({
        "domainStrategy": domain_strategy,
        "rules": rules
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::parse_single_uri;

    #[test]
    fn test_generate_vless_reality_config() {
        let uri = "vless://11111111-2222-3333-4444-555555555555@example.com:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.google.com&fp=chrome&pbk=PUBKEY&sid=12ab&type=tcp#Test";
        let node = parse_single_uri(uri).unwrap();
        let settings = AppSettings::default();
        let cfg = generate_xray_config(&node, &settings);

        assert_eq!(cfg["inbounds"][0]["port"], 10085);
        assert_eq!(cfg["inbounds"][1]["port"], 10808);
        assert_eq!(cfg["outbounds"][0]["protocol"], "vless");
        assert_eq!(
            cfg["outbounds"][0]["streamSettings"]["security"],
            "reality"
        );
        assert_eq!(
            cfg["outbounds"][0]["streamSettings"]["realitySettings"]["publicKey"],
            "PUBKEY"
        );
    }
}
