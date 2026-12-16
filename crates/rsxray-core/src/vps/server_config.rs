use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use url::Url;
use uuid::Uuid;

use crate::models::{Protocol, ProxyNode, Security, Transport};

use super::models::{ServerClient, ServerInbound};

/// Generates a full server-side Xray `config.json` with Stats/Handler API enabled on loopback.
pub fn generate_server_xray_config(inbounds: &[ServerInbound]) -> Value {
    let mut xray_inbounds = vec![json!({
        "tag": "api",
        "listen": "127.0.0.1",
        "port": 10085,
        "protocol": "dokodemo-door",
        "settings": {
            "address": "127.0.0.1"
        }
    })];

    for ib in inbounds {
        if !ib.enabled {
            continue;
        }
        xray_inbounds.push(build_inbound_json(ib));
    }

    json!({
        "log": {
            "loglevel": "warning"
        },
        "api": {
            "tag": "api",
            "services": [
                "StatsService",
                "HandlerService"
            ]
        },
        "stats": {},
        "policy": {
            "levels": {
                "0": {
                    "statsUserUplink": true,
                    "statsUserDownlink": true
                }
            },
            "system": {
                "statsInboundUplink": true,
                "statsInboundDownlink": true,
                "statsOutboundUplink": true,
                "statsOutboundDownlink": true
            }
        },
        "inbounds": xray_inbounds,
        "outbounds": [
            {
                "tag": "direct",
                "protocol": "freedom"
            },
            {
                "tag": "blocked",
                "protocol": "blackhole"
            }
        ],
        "routing": {
            "domainStrategy": "AsIs",
            "rules": [
                {
                    "type": "field",
                    "inboundTag": ["api"],
                    "outboundTag": "api"
                },
                {
                    "type": "field",
                    "ip": ["geoip:private"],
                    "outboundTag": "blocked"
                }
            ]
        }
    })
}

/// Returns a globally unique Xray `email` identifier for a client across all inbounds.
pub fn client_xray_email(client: &ServerClient) -> String {
    let id_str = client.id.to_string();
    format!("{}#{}", client.name, &id_str[..8])
}

fn is_client_active(c: &ServerClient) -> bool {
    if !c.enabled {
        return false;
    }
    if let Some(exp) = c.expire_at {
        if chrono::Utc::now() >= exp {
            return false;
        }
    }
    if let Some(limit_gb) = c.limit_gb {
        if limit_gb > 0 && (c.up_bytes + c.down_bytes) >= limit_gb * 1024 * 1024 * 1024 {
            return false;
        }
    }
    true
}

/// Returns `client.flow` only when the inbound actually supports XTLS flow (VLESS over TCP with TLS/REALITY).
fn effective_vless_flow<'a>(inbound: &ServerInbound, client: &'a ServerClient) -> Option<&'a str> {
    if inbound.protocol != Protocol::Vless
        || !matches!(inbound.transport, Transport::Tcp { .. })
        || (inbound.reality.is_none() && inbound.tls.is_none())
    {
        return None;
    }
    client.flow.as_deref().filter(|f| !f.is_empty())
}

fn build_inbound_json(ib: &ServerInbound) -> Value {
    let active_clients: Vec<&ServerClient> = ib
        .clients
        .iter()
        .filter(|c| is_client_active(c))
        .collect();

    let settings = match ib.protocol {
        Protocol::Vless => {
            let clients: Vec<Value> = active_clients
                .iter()
                .map(|c| {
                    let mut obj = json!({
                        "id": c.credential,
                        "email": client_xray_email(c),
                        "level": 0
                    });
                    if let Some(flow) = effective_vless_flow(ib, c) {
                        obj["flow"] = json!(flow);
                    }
                    obj
                })
                .collect();
            json!({
                "clients": clients,
                "decryption": "none"
            })
        }
        Protocol::Vmess => {
            let clients: Vec<Value> = active_clients
                .iter()
                .map(|c| {
                    json!({
                        "id": c.credential,
                        "email": client_xray_email(c),
                        "alterId": 0,
                        "level": 0
                    })
                })
                .collect();
            json!({
                "clients": clients
            })
        }
        Protocol::Trojan => {
            let clients: Vec<Value> = active_clients
                .iter()
                .map(|c| {
                    json!({
                        "password": c.credential,
                        "email": client_xray_email(c),
                        "level": 0
                    })
                })
                .collect();
            json!({
                "clients": clients
            })
        }
        Protocol::Shadowsocks => {
            let clients: Vec<Value> = active_clients
                .iter()
                .map(|c| {
                    json!({
                        "password": c.credential,
                        "email": client_xray_email(c),
                        "level": 0
                    })
                })
                .collect();
            json!({
                "method": "aes-256-gcm",
                "clients": clients
            })
        }
    };

    let mut stream_settings = match &ib.transport {
        Transport::Tcp { .. } => json!({ "network": "tcp" }),
        Transport::Ws { path, host } => {
            let mut ws = serde_json::Map::new();
            if let Some(p) = path {
                ws.insert("path".to_string(), json!(p));
            }
            if let Some(h) = host {
                ws.insert("headers".to_string(), json!({ "Host": h }));
            }
            json!({
                "network": "ws",
                "wsSettings": Value::Object(ws)
            })
        }
        Transport::Grpc { service_name, .. } => {
            json!({
                "network": "grpc",
                "grpcSettings": {
                    "serviceName": service_name.clone().unwrap_or_default()
                }
            })
        }
        Transport::Xhttp { path, host, mode } => {
            let mut xh = serde_json::Map::new();
            if let Some(p) = path {
                xh.insert("path".to_string(), json!(p));
            }
            if let Some(h) = host {
                xh.insert("host".to_string(), json!(h));
            }
            if let Some(m) = mode {
                xh.insert("mode".to_string(), json!(m));
            }
            json!({
                "network": "xhttp",
                "xhttpSettings": Value::Object(xh)
            })
        }
        Transport::HttpUpgrade { path, host } => {
            let mut hu = serde_json::Map::new();
            if let Some(p) = path {
                hu.insert("path".to_string(), json!(p));
            }
            if let Some(h) = host {
                hu.insert("host".to_string(), json!(h));
            }
            json!({
                "network": "httpupgrade",
                "httpupgradeSettings": Value::Object(hu)
            })
        }
    };

    if let Some(reality) = &ib.reality {
        stream_settings["security"] = json!("reality");
        stream_settings["realitySettings"] = json!({
            "show": false,
            "dest": reality.dest,
            "xver": 0,
            "serverNames": reality.server_names,
            "privateKey": reality.private_key,
            "shortIds": reality.short_ids
        });
    } else if let Some(tls) = &ib.tls {
        stream_settings["security"] = json!("tls");
        stream_settings["tlsSettings"] = json!({
            "serverName": tls.server_name,
            "alpn": if tls.alpn.is_empty() { vec!["h2", "http/1.1"] } else { tls.alpn.iter().map(|s| s.as_str()).collect() },
            "certificates": [
                {
                    "certificateFile": tls.cert_file,
                    "keyFile": tls.key_file
                }
            ]
        });
    } else {
        stream_settings["security"] = json!("none");
    }

    let proto_str = match ib.protocol {
        Protocol::Vless => "vless",
        Protocol::Vmess => "vmess",
        Protocol::Trojan => "trojan",
        Protocol::Shadowsocks => "shadowsocks",
    };

    json!({
        "tag": ib.tag,
        "listen": ib.listen,
        "port": ib.port,
        "protocol": proto_str,
        "settings": settings,
        "streamSettings": stream_settings,
        "sniffing": {
            "enabled": true,
            "destOverride": ["http", "tls", "quic"]
        }
    })
}

/// Builds a shareable client connection URI (`vless://`, `trojan://`, etc.) for a VPS client.
pub fn build_client_uri(
    server_host: &str,
    server_name: &str,
    inbound: &ServerInbound,
    client: &ServerClient,
) -> String {
    let profile_label = format!("{} - {}", server_name, client.name);

    match inbound.protocol {
        Protocol::Vless | Protocol::Trojan => {
            let scheme = match inbound.protocol {
                Protocol::Vless => "vless",
                Protocol::Trojan => "trojan",
                _ => unreachable!(),
            };
            let mut url = Url::parse(&format!(
                "{scheme}://{}@{}:{}",
                client.credential, server_host, inbound.port
            ))
            .unwrap_or_else(|_| Url::parse(&format!("{scheme}://invalid")).unwrap());
            {
                let mut q = url.query_pairs_mut();
                if inbound.protocol == Protocol::Vless {
                    q.append_pair("encryption", "none");
                    if let Some(flow) = effective_vless_flow(inbound, client) {
                        q.append_pair("flow", flow);
                    }
                }
                append_transport_and_security(&mut q, inbound);
            }
            url.set_fragment(Some(&profile_label));
            url.to_string()
        }
        Protocol::Shadowsocks => {
            let userinfo = STANDARD.encode(format!("aes-256-gcm:{}", client.credential));
            format!(
                "ss://{}@{}:{}#{}",
                userinfo,
                server_host,
                inbound.port,
                url::form_urlencoded::byte_serialize(profile_label.as_bytes()).collect::<String>()
            )
        }
        Protocol::Vmess => {
            let (net, path, host) = match &inbound.transport {
                Transport::Tcp { .. } => ("tcp", "", ""),
                Transport::Ws { path, host } => (
                    "ws",
                    path.as_deref().unwrap_or("/"),
                    host.as_deref().unwrap_or(""),
                ),
                Transport::Grpc { service_name, .. } => {
                    ("grpc", service_name.as_deref().unwrap_or(""), "")
                }
                Transport::Xhttp { path, host, .. } => (
                    "xhttp",
                    path.as_deref().unwrap_or("/"),
                    host.as_deref().unwrap_or(""),
                ),
                Transport::HttpUpgrade { path, host } => (
                    "httpupgrade",
                    path.as_deref().unwrap_or("/"),
                    host.as_deref().unwrap_or(""),
                ),
            };
            let (tls_str, sni) = if let Some(tls) = &inbound.tls {
                ("tls", tls.server_name.as_str())
            } else {
                ("", "")
            };
            let vmess_json = json!({
                "v": "2",
                "ps": profile_label,
                "add": server_host,
                "port": inbound.port.to_string(),
                "id": client.credential,
                "aid": "0",
                "scy": "auto",
                "net": net,
                "type": "none",
                "host": host,
                "path": path,
                "tls": tls_str,
                "sni": sni
            });
            let encoded = STANDARD.encode(vmess_json.to_string().as_bytes());
            format!("vmess://{encoded}")
        }
    }
}

fn append_transport_and_security(
    q: &mut url::form_urlencoded::Serializer<'_, url::UrlQuery<'_>>,
    inbound: &ServerInbound,
) {
    match &inbound.transport {
        Transport::Tcp { .. } => {
            q.append_pair("type", "tcp");
        }
        Transport::Ws { path, host } => {
            q.append_pair("type", "ws");
            if let Some(p) = path {
                q.append_pair("path", p);
            }
            if let Some(h) = host {
                q.append_pair("host", h);
            }
        }
        Transport::Grpc { service_name, .. } => {
            q.append_pair("type", "grpc");
            if let Some(sn) = service_name {
                q.append_pair("serviceName", sn);
            }
        }
        Transport::Xhttp { path, host, mode } => {
            q.append_pair("type", "xhttp");
            if let Some(p) = path {
                q.append_pair("path", p);
            }
            if let Some(h) = host {
                q.append_pair("host", h);
            }
            if let Some(m) = mode {
                q.append_pair("mode", m);
            }
        }
        Transport::HttpUpgrade { path, host } => {
            q.append_pair("type", "httpupgrade");
            if let Some(p) = path {
                q.append_pair("path", p);
            }
            if let Some(h) = host {
                q.append_pair("host", h);
            }
        }
    }

    if let Some(reality) = &inbound.reality {
        q.append_pair("security", "reality");
        if let Some(sni) = reality.server_names.first() {
            q.append_pair("sni", sni);
        }
        q.append_pair("fp", &reality.fingerprint);
        q.append_pair("pbk", &reality.public_key);
        if let Some(sid) = reality.short_ids.first() {
            if !sid.is_empty() {
                q.append_pair("sid", sid);
            }
        }
    } else if let Some(tls) = &inbound.tls {
        q.append_pair("security", "tls");
        if !tls.server_name.is_empty() {
            q.append_pair("sni", &tls.server_name);
        }
        q.append_pair("fp", "chrome");
    } else {
        q.append_pair("security", "none");
    }
}

/// Converts a VPS inbound client directly into a local `ProxyNode` for `RsXray`.
pub fn to_proxy_node(
    server_host: &str,
    server_name: &str,
    inbound: &ServerInbound,
    client: &ServerClient,
) -> ProxyNode {
    let security = if let Some(reality) = &inbound.reality {
        Security::Reality {
            sni: reality.server_names.first().cloned(),
            fingerprint: Some(reality.fingerprint.clone()),
            public_key: reality.public_key.clone(),
            short_id: reality.short_ids.first().cloned(),
            spider_x: None,
        }
    } else if let Some(tls) = &inbound.tls {
        Security::Tls {
            sni: Some(tls.server_name.clone()),
            alpn: tls.alpn.clone(),
            fingerprint: Some("chrome".to_string()),
            allow_insecure: false,
        }
    } else {
        Security::None
    };

    let raw_uri = build_client_uri(server_host, server_name, inbound, client);

    ProxyNode {
        id: Uuid::new_v4(),
        name: format!("{} - {}", server_name, client.name),
        protocol: inbound.protocol.clone(),
        server: server_host.to_string(),
        port: inbound.port,
        credential: client.credential.clone(),
        method: match inbound.protocol {
            Protocol::Vless => Some("none".to_string()),
            Protocol::Vmess => Some("auto".to_string()),
            Protocol::Shadowsocks => Some("aes-256-gcm".to_string()),
            Protocol::Trojan => None,
        },
        flow: effective_vless_flow(inbound, client).map(str::to_string),
        transport: inbound.transport.clone(),
        security,
        subscription_id: None,
        latency_ms: None,
        raw_uri: Some(raw_uri),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vps::models::RealityServerSettings;

    #[test]
    fn generates_server_config_and_vless_reality_uri() {
        let client = ServerClient {
            id: Uuid::new_v4(),
            name: "Alice".to_string(),
            credential: "11111111-1111-1111-1111-111111111111".to_string(),
            flow: Some("xtls-rprx-vision".to_string()),
            enabled: true,
            limit_gb: None,
            expire_at: None,
            up_bytes: 0,
            down_bytes: 0,
            traffic_sample: None,
        };
        let inbound = ServerInbound {
            id: Uuid::new_v4(),
            tag: "vless-reality-443".to_string(),
            protocol: Protocol::Vless,
            port: 443,
            listen: "0.0.0.0".to_string(),
            transport: Transport::Tcp { header_type: None },
            reality: Some(RealityServerSettings {
                dest: "www.microsoft.com:443".to_string(),
                server_names: vec!["www.microsoft.com".to_string()],
                private_key: "priv_key_test".to_string(),
                public_key: "pub_key_test".to_string(),
                short_ids: vec!["a1b2c3d4".to_string()],
                fingerprint: "chrome".to_string(),
            }),
            tls: None,
            clients: vec![client.clone()],
            enabled: true,
        };

        let cfg = generate_server_xray_config(&[inbound.clone()]);
        assert_eq!(cfg["inbounds"].as_array().unwrap().len(), 2);
        assert_eq!(cfg["inbounds"][1]["port"], 443);
        assert_eq!(
            cfg["inbounds"][1]["streamSettings"]["realitySettings"]["publicKey"],
            Value::Null
        );
        assert_eq!(
            cfg["inbounds"][1]["streamSettings"]["realitySettings"]["privateKey"],
            "priv_key_test"
        );

        let uri = build_client_uri("1.2.3.4", "Finland", &inbound, &client);
        assert!(uri.starts_with("vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443?"));
        assert!(uri.contains("security=reality"));
        assert!(uri.contains("pbk=pub_key_test"));
        assert!(uri.contains("sid=a1b2c3d4"));
        assert!(uri.contains("flow=xtls-rprx-vision"));
    }

    #[test]
    fn omits_flow_for_xhttp_even_if_client_has_stale_flow() {
        let client = ServerClient {
            id: Uuid::new_v4(),
            name: "Main".to_string(),
            credential: "11111111-1111-1111-1111-111111111111".to_string(),
            flow: Some("xtls-rprx-vision".to_string()),
            enabled: true,
            limit_gb: None,
            expire_at: None,
            up_bytes: 0,
            down_bytes: 0,
            traffic_sample: None,
        };
        let inbound = ServerInbound {
            id: Uuid::new_v4(),
            tag: "vless-8080-abcd".to_string(),
            protocol: Protocol::Vless,
            port: 8080,
            listen: "0.0.0.0".to_string(),
            transport: Transport::Xhttp {
                path: Some("/ws".to_string()),
                host: Some("www.fake-api.io".to_string()),
                mode: Some("auto".to_string()),
            },
            reality: Some(RealityServerSettings {
                dest: "www.fake-api.io:443".to_string(),
                server_names: vec!["www.fake-api.io".to_string()],
                private_key: "priv_key_test".to_string(),
                public_key: "pub_key_test".to_string(),
                short_ids: vec!["deec28aa".to_string()],
                fingerprint: "chrome".to_string(),
            }),
            tls: None,
            clients: vec![client.clone()],
            enabled: true,
        };

        let cfg = generate_server_xray_config(&[inbound.clone()]);
        assert_eq!(
            cfg["inbounds"][1]["settings"]["clients"][0]["flow"],
            Value::Null
        );

        let uri = build_client_uri("191.101.247.145", "Server", &inbound, &client);
        assert!(uri.contains("type=xhttp"));
        assert!(!uri.contains("flow="));

        let node = to_proxy_node("191.101.247.145", "Server", &inbound, &client);
        assert_eq!(node.flow, None);
    }

    #[test]
    fn generates_trojan_tls_and_ss_configs() {
        use crate::vps::models::TlsServerSettings;

        let trojan_client = ServerClient {
            id: Uuid::new_v4(),
            name: "Bob".to_string(),
            credential: "secret-pass".to_string(),
            flow: None,
            enabled: true,
            limit_gb: None,
            expire_at: None,
            up_bytes: 0,
            down_bytes: 0,
            traffic_sample: None,
        };
        let trojan_ib = ServerInbound {
            id: Uuid::new_v4(),
            tag: "trojan-ws-8443".to_string(),
            protocol: Protocol::Trojan,
            port: 8443,
            listen: "0.0.0.0".to_string(),
            transport: Transport::Ws {
                path: Some("/ws".to_string()),
                host: Some("vpn.example.com".to_string()),
            },
            reality: None,
            tls: Some(TlsServerSettings {
                server_name: "vpn.example.com".to_string(),
                cert_file: "/etc/ssl/cert.pem".to_string(),
                key_file: "/etc/ssl/key.pem".to_string(),
                alpn: vec!["http/1.1".to_string()],
            }),
            clients: vec![trojan_client.clone()],
            enabled: true,
        };
        let ss_ib = ServerInbound {
            id: Uuid::new_v4(),
            tag: "ss-8388".to_string(),
            protocol: Protocol::Shadowsocks,
            port: 8388,
            listen: "0.0.0.0".to_string(),
            transport: Transport::Tcp { header_type: None },
            reality: None,
            tls: None,
            clients: vec![trojan_client.clone()],
            enabled: true,
        };

        let cfg = generate_server_xray_config(&[trojan_ib.clone(), ss_ib.clone()]);
        assert_eq!(cfg["inbounds"].as_array().unwrap().len(), 3);
        assert_eq!(cfg["inbounds"][1]["streamSettings"]["security"], "tls");
        assert_eq!(cfg["inbounds"][2]["settings"]["method"], "aes-256-gcm");

        let trojan_uri = build_client_uri("vpn.example.com", "DE", &trojan_ib, &trojan_client);
        assert!(trojan_uri.starts_with("trojan://secret-pass@vpn.example.com:8443?"));
        assert!(trojan_uri.contains("security=tls"));
        assert!(trojan_uri.contains("type=ws"));

        let ss_uri = build_client_uri("1.2.3.4", "DE", &ss_ib, &trojan_client);
        assert!(ss_uri.starts_with("ss://"));
    }

    #[test]
    fn roundtrip_uri_to_client_parser_across_protocols_and_transports() {
        use crate::vps::models::TlsServerSettings;

        let reality = Some(RealityServerSettings {
            dest: "www.microsoft.com:443".to_string(),
            server_names: vec!["www.microsoft.com".to_string()],
            private_key: "priv".to_string(),
            public_key: "pub".to_string(),
            short_ids: vec!["abcd1234".to_string()],
            fingerprint: "chrome".to_string(),
        });
        let tls = Some(TlsServerSettings {
            server_name: "vpn.example.com".to_string(),
            cert_file: "/etc/ssl/cert.pem".to_string(),
            key_file: "/etc/ssl/key.pem".to_string(),
            alpn: vec!["h2".to_string()],
        });

        let cases: Vec<(Protocol, Transport, Option<RealityServerSettings>, Option<TlsServerSettings>, &str)> = vec![
            (
                Protocol::Vless,
                Transport::Tcp { header_type: None },
                reality.clone(),
                None,
                "11111111-1111-1111-1111-111111111111",
            ),
            (
                Protocol::Vless,
                Transport::Ws {
                    path: Some("/vless-ws".to_string()),
                    host: Some("vpn.example.com".to_string()),
                },
                None,
                tls.clone(),
                "11111111-1111-1111-1111-111111111111",
            ),
            (
                Protocol::Vless,
                Transport::Grpc {
                    service_name: Some("tun-grpc".to_string()),
                    mode: None,
                },
                None,
                tls.clone(),
                "11111111-1111-1111-1111-111111111111",
            ),
            (
                Protocol::Vless,
                Transport::Xhttp {
                    path: Some("/xh".to_string()),
                    host: Some("www.microsoft.com".to_string()),
                    mode: Some("auto".to_string()),
                },
                reality,
                None,
                "11111111-1111-1111-1111-111111111111",
            ),
            (
                Protocol::Vless,
                Transport::HttpUpgrade {
                    path: Some("/up".to_string()),
                    host: Some("vpn.example.com".to_string()),
                },
                None,
                None,
                "11111111-1111-1111-1111-111111111111",
            ),
            (
                Protocol::Vmess,
                Transport::Ws {
                    path: Some("/vm".to_string()),
                    host: Some("vpn.example.com".to_string()),
                },
                None,
                tls.clone(),
                "22222222-2222-2222-2222-222222222222",
            ),
            (
                Protocol::Trojan,
                Transport::Ws {
                    path: Some("/tr".to_string()),
                    host: Some("vpn.example.com".to_string()),
                },
                None,
                tls,
                "secret-pass",
            ),
            (
                Protocol::Shadowsocks,
                Transport::Tcp { header_type: None },
                None,
                None,
                "ss-secret-pass",
            ),
        ];

        for (idx, (proto, transport, rel, tls_cfg, cred)) in cases.into_iter().enumerate() {
            let client = ServerClient {
                id: Uuid::new_v4(),
                name: format!("User{idx}"),
                credential: cred.to_string(),
                flow: None,
                enabled: true,
                limit_gb: None,
                expire_at: None,
                up_bytes: 0,
                down_bytes: 0,
                traffic_sample: None,
            };
            let inbound = ServerInbound {
                id: Uuid::new_v4(),
                tag: format!("ib-{idx}"),
                protocol: proto.clone(),
                port: 443 + idx as u16,
                listen: "0.0.0.0".to_string(),
                transport: transport.clone(),
                reality: rel,
                tls: tls_cfg,
                clients: vec![client.clone()],
                enabled: true,
            };

            let uri = build_client_uri("1.2.3.4", "VPS", &inbound, &client);
            let parsed = crate::parser::parse_nodes_from_text(&uri, None)
                .unwrap_or_else(|e| panic!("failed to parse URI {uri}: {e}"));
            assert_eq!(parsed.len(), 1, "expected 1 node for {uri}");
            assert_eq!(parsed[0].protocol, proto, "protocol mismatch for {uri}");
            assert_eq!(parsed[0].port, inbound.port, "port mismatch for {uri}");
            assert_eq!(parsed[0].server, "1.2.3.4", "host mismatch for {uri}");
            assert_eq!(
                std::mem::discriminant(&parsed[0].transport),
                std::mem::discriminant(&transport),
                "transport mismatch for {uri}"
            );
        }
    }

    #[test]
    fn filters_disabled_expired_and_overlimit_clients() {
        use chrono::{Duration, Utc};

        let now = Utc::now();
        let make_client = |name: &str, enabled: bool, limit_gb: Option<u64>, down: u64, exp| ServerClient {
            id: Uuid::new_v4(),
            name: name.to_string(),
            credential: format!("id-{name}"),
            flow: None,
            enabled,
            limit_gb,
            expire_at: exp,
            up_bytes: 0,
            down_bytes: down,
            traffic_sample: None,
        };

        let active = make_client("active", true, Some(10), 1024, Some(now + Duration::days(5)));
        let disabled = make_client("disabled", false, None, 0, None);
        let expired = make_client("expired", true, None, 0, Some(now - Duration::hours(1)));
        let overlimit = make_client("overlimit", true, Some(1), 1024 * 1024 * 1024, None);

        let inbound = ServerInbound {
            id: Uuid::new_v4(),
            tag: "vless-443".to_string(),
            protocol: Protocol::Vless,
            port: 443,
            listen: "0.0.0.0".to_string(),
            transport: Transport::Tcp { header_type: None },
            reality: None,
            tls: None,
            clients: vec![active, disabled, expired, overlimit],
            enabled: true,
        };

        let cfg = generate_server_xray_config(&[inbound]);
        let clients = cfg["inbounds"][1]["settings"]["clients"].as_array().unwrap();
        assert_eq!(clients.len(), 1);
        assert_eq!(clients[0]["id"], "id-active");
    }
}
