/// In `AllowDomains` mode, route DNS for listed domains through the VPN proxy
/// and send all other DNS queries to the router/physical network DNS so that
/// router-side VPN policy routing (FakeIP / ipset) keeps working for `direct` traffic.
pub(super) fn configure_allow_domains_split_dns(
    config: &mut serde_json::Value,
    node_server: &str,
    node_ip: Option<&str>,
    proxy_domains: &[String],
    router_dns: &str,
) {
    let proxy_dns = if router_dns == "1.1.1.1" {
        "8.8.8.8"
    } else {
        "1.1.1.1"
    };
    let mut servers = Vec::new();
    if !proxy_domains.is_empty() {
        servers.push(serde_json::json!({
            "address": proxy_dns,
            "domains": proxy_domains,
            "skipFallback": true
        }));
    }
    servers.push(serde_json::json!(router_dns));

    let mut dns = serde_json::json!({
        "servers": servers,
        "tag": "dns-internal"
    });
    if let Some(ip) = node_ip {
        dns["hosts"] = serde_json::json!({ (node_server): ip });
    }
    config["dns"] = dns;

    if let Some(outbounds) = config["outbounds"].as_array_mut() {
        for ob in outbounds.iter_mut().filter(|ob| ob["tag"] == "direct") {
            ob["settings"] = serde_json::json!({ "domainStrategy": "UseIP" });
        }
        outbounds.push(serde_json::json!({
            "tag": "dns-out",
            "protocol": "dns"
        }));
    }

    if let Some(rules) = config["routing"]["rules"].as_array_mut() {
        let insert_at = usize::from(rules.first().is_some_and(|r| r["outboundTag"] == "api"));
        let mut dns_rules = vec![serde_json::json!({
            "type": "field",
            "inboundTag": ["socks-in"],
            "port": "53",
            "outboundTag": "dns-out"
        })];
        if !proxy_domains.is_empty() {
            dns_rules.push(serde_json::json!({
                "type": "field",
                "inboundTag": ["dns-internal"],
                "ip": [proxy_dns],
                "outboundTag": "proxy"
            }));
        }
        dns_rules.push(serde_json::json!({
            "type": "field",
            "inboundTag": ["dns-internal"],
            "outboundTag": "direct"
        }));
        for (offset, rule) in dns_rules.into_iter().enumerate() {
            rules.insert(insert_at + offset, rule);
        }
    }
}
