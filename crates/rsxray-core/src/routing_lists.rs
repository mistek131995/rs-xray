use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use reqwest::Client;

const RAW_BASE_URL: &str = "https://raw.githubusercontent.com/mistek131995/allow-domains/main";

#[derive(Debug, Clone, Copy)]
pub struct AllowDomainPreset {
    pub path: &'static str,
    pub label_ru: &'static str,
    pub label_en: &'static str,
    pub is_subnet: bool,
}

pub const ALLOW_DOMAINS_PRESETS: &[AllowDomainPreset] = &[
    AllowDomainPreset {
        path: "Russia/inside-raw.lst",
        label_ru: "Заблокированные в РФ (inside-raw)",
        label_en: "Blocked in Russia (inside-raw)",
        is_subnet: false,
    },
    AllowDomainPreset {
        path: "Services/youtube.lst",
        label_ru: "YouTube",
        label_en: "YouTube",
        is_subnet: false,
    },
    AllowDomainPreset {
        path: "Services/discord.lst",
        label_ru: "Discord (домены)",
        label_en: "Discord (Domains)",
        is_subnet: false,
    },
    AllowDomainPreset {
        path: "Subnets/IPv4/discord.lst",
        label_ru: "Discord (IPv4 подсети)",
        label_en: "Discord (IPv4 Subnets)",
        is_subnet: true,
    },
    AllowDomainPreset {
        path: "Services/telegram.lst",
        label_ru: "Telegram (домены)",
        label_en: "Telegram (Domains)",
        is_subnet: false,
    },
    AllowDomainPreset {
        path: "Subnets/IPv4/telegram.lst",
        label_ru: "Telegram (IPv4 подсети)",
        label_en: "Telegram (IPv4 Subnets)",
        is_subnet: true,
    },
    AllowDomainPreset {
        path: "Services/meta.lst",
        label_ru: "Meta (Instagram / Facebook)",
        label_en: "Meta (Instagram / Facebook)",
        is_subnet: false,
    },
    AllowDomainPreset {
        path: "Services/twitter.lst",
        label_ru: "X (Twitter)",
        label_en: "X (Twitter)",
        is_subnet: false,
    },
    AllowDomainPreset {
        path: "Services/tiktok.lst",
        label_ru: "TikTok",
        label_en: "TikTok",
        is_subnet: false,
    },
    AllowDomainPreset {
        path: "Services/google_ai.lst",
        label_ru: "Google AI (Gemini)",
        label_en: "Google AI (Gemini)",
        is_subnet: false,
    },
    AllowDomainPreset {
        path: "Services/cloudflare.lst",
        label_ru: "Cloudflare",
        label_en: "Cloudflare",
        is_subnet: false,
    },
];

#[derive(Debug, Clone, Default)]
pub struct AllowDomainsRules {
    pub domains: Vec<String>,
    pub ips: Vec<String>,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct AllowDomainsStats {
    pub list_count: usize,
    pub domain_count: usize,
    pub ip_count: usize,
}

pub fn default_allow_domains_lists() -> Vec<String> {
    vec!["Russia/inside-raw.lst".to_string()]
}

pub fn routing_lists_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("routing_lists")
}

fn cache_file_path(data_dir: &Path, list_path: &str) -> PathBuf {
    let safe_name = list_path.replace(['/', '\\'], "_");
    routing_lists_dir(data_dir).join(safe_name)
}

fn is_subnet_list(list_path: &str) -> bool {
    list_path.starts_with("Subnets/")
}

fn parse_list_entries(raw: &str, is_subnet: bool) -> Vec<String> {
    raw.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#') && !line.starts_with("//"))
        .map(|line| {
            if is_subnet {
                line.to_string()
            } else if line.contains(':') {
                line.to_string()
            } else {
                format!("domain:{line}")
            }
        })
        .collect()
}

pub fn load_cached_rules(data_dir: &Path, selected_lists: &[String]) -> AllowDomainsRules {
    let mut seen_domains = HashSet::new();
    let mut seen_ips = HashSet::new();
    let mut domains = Vec::new();
    let mut ips = Vec::new();

    for list_path in selected_lists {
        let file_path = cache_file_path(data_dir, list_path);
        let Ok(raw) = std::fs::read_to_string(&file_path) else {
            continue;
        };
        let subnet = is_subnet_list(list_path);
        for entry in parse_list_entries(&raw, subnet) {
            if subnet {
                if seen_ips.insert(entry.clone()) {
                    ips.push(entry);
                }
            } else if seen_domains.insert(entry.clone()) {
                domains.push(entry);
            }
        }
    }

    AllowDomainsRules { domains, ips }
}

fn is_ip_or_cidr(entry: &str) -> bool {
    if entry.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    if let Some((ip_part, prefix_part)) = entry.split_once('/') {
        return ip_part.parse::<std::net::IpAddr>().is_ok()
            && prefix_part.parse::<u8>().is_ok();
    }
    false
}

pub fn normalize_custom_rule(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
        return None;
    }

    const XRAY_PREFIXES: &[&str] = &[
        "domain:",
        "full:",
        "keyword:",
        "regexp:",
        "geosite:",
        "ext:",
    ];
    if XRAY_PREFIXES.iter().any(|p| trimmed.starts_with(p)) {
        return Some(trimmed.to_string());
    }

    if is_ip_or_cidr(trimmed) {
        return Some(trimmed.to_string());
    }

    if trimmed.contains("://") {
        if let Ok(parsed) = url::Url::parse(trimmed) {
            if let Some(host) = parsed.host_str() {
                let clean = host.trim_matches(|c| c == '[' || c == ']').trim_end_matches('.');
                if !clean.is_empty() {
                    return Some(clean.to_ascii_lowercase());
                }
            }
        }
        return None;
    }

    let host_part = trimmed
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .trim();
    let host_no_port = match host_part.rsplit_once(':') {
        Some((h, port)) if !h.is_empty() && port.chars().all(|c| c.is_ascii_digit()) => h,
        _ => host_part,
    };
    let clean = host_no_port
        .trim_start_matches("*.")
        .trim_end_matches('.')
        .trim();
    if clean.is_empty() {
        None
    } else {
        Some(clean.to_ascii_lowercase())
    }
}

pub fn append_custom_rules(rules: &mut AllowDomainsRules, custom_entries: &[String]) {
    let mut seen_domains: HashSet<String> = rules.domains.iter().cloned().collect();
    let mut seen_ips: HashSet<String> = rules.ips.iter().cloned().collect();

    for raw in custom_entries {
        let Some(entry) = normalize_custom_rule(raw) else {
            continue;
        };
        if is_ip_or_cidr(&entry) {
            if seen_ips.insert(entry.clone()) {
                rules.ips.push(entry);
            }
        } else {
            let val = if entry.contains(':') {
                entry
            } else {
                format!("domain:{entry}")
            };
            if seen_domains.insert(val.clone()) {
                rules.domains.push(val);
            }
        }
    }
}

pub fn cached_stats(data_dir: &Path, selected_lists: &[String]) -> AllowDomainsStats {
    let rules = load_cached_rules(data_dir, selected_lists);
    let cached_files = selected_lists
        .iter()
        .filter(|p| cache_file_path(data_dir, p).exists())
        .count();
    AllowDomainsStats {
        list_count: cached_files,
        domain_count: rules.domains.len(),
        ip_count: rules.ips.len(),
    }
}

pub async fn sync_allow_domains_lists(
    data_dir: &Path,
    selected_lists: &[String],
) -> Result<AllowDomainsStats> {
    let dir = routing_lists_dir(data_dir);
    std::fs::create_dir_all(&dir)?;

    let client = Client::builder()
        .timeout(Duration::from_secs(20))
        .user_agent("RsXray")
        .build()?;

    for list_path in selected_lists {
        let url = format!("{RAW_BASE_URL}/{list_path}");
        let resp = client
            .get(&url)
            .send()
            .await
            .with_context(|| format!("Failed to download {list_path}"))?
            .error_for_status()
            .with_context(|| format!("HTTP error downloading {list_path}"))?;
        let body = resp.text().await?;
        let dest = cache_file_path(data_dir, list_path);
        std::fs::write(&dest, body)?;
    }

    Ok(cached_stats(data_dir, selected_lists))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_domain_and_subnet_lists() {
        let domains = parse_list_entries("# comment\n\ndiscord.com\ndiscord.gg\n", false);
        assert_eq!(domains, vec!["domain:discord.com", "domain:discord.gg"]);

        let ips = parse_list_entries("162.159.128.0/24\n# ignore\n66.22.192.0/18\n", true);
        assert_eq!(ips, vec!["162.159.128.0/24", "66.22.192.0/18"]);
    }

    #[test]
    fn test_append_custom_rules_classifies_domains_and_ips() {
        let mut rules = AllowDomainsRules::default();
        append_custom_rules(
            &mut rules,
            &[
                "example.com".into(),
                "full:api.example.org".into(),
                "1.2.3.4".into(),
                "10.20.0.0/16".into(),
            ],
        );
        assert_eq!(
            rules.domains,
            vec!["domain:example.com", "full:api.example.org"]
        );
        assert_eq!(rules.ips, vec!["1.2.3.4", "10.20.0.0/16"]);
    }

    #[test]
    fn test_normalize_custom_rule_strips_scheme_and_path() {
        assert_eq!(
            normalize_custom_rule("https://Sub.Example.com:8443/path?x=1"),
            Some("sub.example.com".to_string())
        );
        assert_eq!(
            normalize_custom_rule("http://192.168.1.10:8080/admin"),
            Some("192.168.1.10".to_string())
        );
        assert_eq!(
            normalize_custom_rule("full:api.example.org"),
            Some("full:api.example.org".to_string())
        );
        assert_eq!(
            normalize_custom_rule("10.0.0.0/8"),
            Some("10.0.0.0/8".to_string())
        );
    }
}
