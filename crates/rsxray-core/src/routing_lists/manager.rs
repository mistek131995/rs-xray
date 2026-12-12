use super::{
    ALLOW_DOMAINS_PRESETS, AllowDomainsRules, AllowDomainsStats, RAW_BASE_URL, append_custom_rules,
    cache_file_path, is_ip_or_cidr, is_subnet_list, parse_list_entries, routing_lists_dir,
};
use crate::models::{AppSettings, RoutingMode};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    fs,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{
    sync::watch,
    task::{JoinSet, spawn_blocking},
};
use uuid::Uuid;

const BUNDLE: &str = "lists-v1.json";
const PARALLEL: usize = 4;
type Cache = HashMap<String, String>;

#[derive(Debug, Serialize, Deserialize)]
pub struct RoutingSnapshot {
    id: Uuid,
    lists: Vec<String>,
    custom: Vec<String>,
    rules: AllowDomainsRules,
}

impl RoutingSnapshot {
    pub(crate) fn id(&self) -> Uuid {
        self.id
    }

    pub(crate) fn matches(&self, settings: &AppSettings) -> bool {
        settings.routing_mode == RoutingMode::AllowDomains
            && self.lists == settings.allow_domains_lists
            && self.custom == settings.custom_allow_domains
    }

    pub(crate) fn rules(&self) -> &AllowDomainsRules {
        &self.rules
    }

    pub fn stats(&self) -> AllowDomainsStats {
        AllowDomainsStats {
            list_count: self.lists.len(),
            domain_count: self.rules.domains.len(),
            ip_count: self.rules.ips.len(),
        }
    }
}

/// Owns the last complete selection. Only a matching revision can publish a replacement.
pub struct RoutingManager {
    dir: PathBuf,
    revision: watch::Sender<u64>,
    loading: bool,
    current: Option<Arc<RoutingSnapshot>>,
}

impl RoutingManager {
    pub fn new(dir: &Path) -> Self {
        Self {
            dir: dir.to_owned(),
            revision: watch::channel(0).0,
            loading: false,
            current: None,
        }
    }

    pub fn loading(&self) -> bool {
        self.loading
    }

    pub fn snapshot(&self, settings: &AppSettings) -> Option<Arc<RoutingSnapshot>> {
        self.current
            .as_ref()
            .filter(|s| s.matches(settings))
            .cloned()
    }

    pub fn cancel(&mut self) {
        self.revision.send_modify(|n| *n += 1);
        self.loading = false;
    }

    pub fn begin(&mut self, settings: &AppSettings, refresh: bool) -> RoutingJob {
        self.cancel();
        self.loading = true;
        RoutingJob {
            revision: *self.revision.borrow(),
            changes: self.revision.subscribe(),
            dir: self.dir.clone(),
            lists: settings.allow_domains_lists.clone(),
            custom: settings.custom_allow_domains.clone(),
            refresh,
        }
    }

    pub fn finish(
        &mut self,
        revision: u64,
        result: Result<Arc<RoutingSnapshot>, String>,
    ) -> Option<Result<AllowDomainsStats, String>> {
        if !self.loading || *self.revision.borrow() != revision {
            return None;
        }
        self.loading = false;
        Some(result.map(|snapshot| {
            let stats = snapshot.stats();
            self.current = Some(snapshot);
            stats
        }))
    }
}

pub struct RoutingJob {
    revision: u64,
    changes: watch::Receiver<u64>,
    dir: PathBuf,
    lists: Vec<String>,
    custom: Vec<String>,
    refresh: bool,
}

impl RoutingJob {
    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub async fn run(self) -> Result<Arc<RoutingSnapshot>> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(20))
            .user_agent("RsXray")
            .build()?;
        self.run_with(move |path| {
            let client = client.clone();
            async move {
                Ok(client
                    .get(format!("{RAW_BASE_URL}/{path}"))
                    .send()
                    .await?
                    .error_for_status()?
                    .text()
                    .await?)
            }
        })
        .await
    }

    async fn run_with<F, Fut>(self, fetch: F) -> Result<Arc<RoutingSnapshot>>
    where
        F: Fn(String) -> Fut,
        Fut: Future<Output = Result<String>> + Send + 'static,
    {
        let mut cancelled = self.changes.clone();
        tokio::select! {
            biased;
            _ = cancelled.changed() => anyhow::bail!("Routing selection changed"),
            result = self.prepare(fetch) => result,
        }
    }

    async fn prepare<F, Fut>(self, fetch: F) -> Result<Arc<RoutingSnapshot>>
    where
        F: Fn(String) -> Fut,
        Fut: Future<Output = Result<String>> + Send + 'static,
    {
        let dir = self.dir.clone();
        let lists = self.lists.clone();
        let refresh = self.refresh;
        let (mut cache, mut parsed) = spawn_blocking(move || {
            let mut cache = read_cache(&dir)?;
            let mut parsed = HashMap::new();
            for path in lists {
                ensure!(
                    ALLOW_DOMAINS_PRESETS.iter().any(|p| p.path == path),
                    "Unknown list: {path}"
                );
                if refresh {
                    continue;
                }
                // Migrate individual files from earlier releases on first use.
                if !cache.contains_key(&path) {
                    if let Ok(raw) = fs::read_to_string(cache_file_path(&dir, &path)) {
                        cache.insert(path.clone(), raw);
                    }
                }
                if let Some(raw) = cache.get(&path) {
                    if let Ok(entries) = validate(&path, raw) {
                        parsed.insert(path, entries);
                    }
                }
            }
            Ok::<_, anyhow::Error>((cache, parsed))
        })
        .await??;

        let mut pending = self
            .lists
            .iter()
            .filter(|p| !parsed.contains_key(*p))
            .cloned()
            .collect::<Vec<_>>();
        let dirty = !pending.is_empty();
        let mut jobs = JoinSet::new();
        while !pending.is_empty() || !jobs.is_empty() {
            while jobs.len() < PARALLEL {
                let Some(path) = pending.pop() else { break };
                let download = fetch(path.clone());
                jobs.spawn(async move {
                    let body = download
                        .await
                        .with_context(|| format!("Failed to download {path}"))?;
                    Ok::<_, anyhow::Error>((path, body))
                });
            }
            if let Some(result) = jobs.join_next().await {
                let (path, body) = result??;
                cache.insert(path, body);
            }
        }

        spawn_blocking(move || {
            let mut rules = AllowDomainsRules::default();
            append_custom_rules(&mut rules, &self.custom);
            let mut seen = HashSet::new();
            for path in &self.lists {
                let entries = match parsed.remove(path) {
                    Some(entries) => entries,
                    None => validate(
                        path,
                        cache
                            .get(path)
                            .with_context(|| format!("Missing list: {path}"))?,
                    )?,
                };
                let dest = if is_subnet_list(path) {
                    &mut rules.ips
                } else {
                    &mut rules.domains
                };
                dest.extend(entries);
            }
            rules.domains.retain(|entry| seen.insert(entry.clone()));
            seen.clear();
            rules.ips.retain(|entry| seen.insert(entry.clone()));
            drop(seen);
            if dirty {
                self.commit(&cache)?;
            }
            Ok(Arc::new(RoutingSnapshot {
                id: Uuid::new_v4(),
                lists: self.lists,
                custom: self.custom,
                rules,
            }))
        })
        .await?
    }

    // One rename publishes the entire batch. A cancelled blocking task cannot
    // overwrite a newer selection, even if its download already completed.
    fn commit(&self, cache: &Cache) -> Result<()> {
        let dir = routing_lists_dir(&self.dir);
        fs::create_dir_all(&dir)?;
        let temp = dir.join(format!("{}.tmp", Uuid::new_v4()));
        let result = (|| {
            fs::write(&temp, serde_json::to_vec(cache)?)?;
            let revision = self.changes.borrow();
            ensure!(*revision == self.revision, "Routing selection changed");
            fs::rename(&temp, dir.join(BUNDLE))?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(temp);
        }
        result
    }
}

fn read_cache(dir: &Path) -> Result<Cache> {
    match fs::read(routing_lists_dir(dir).join(BUNDLE)) {
        Ok(bytes) => Ok(serde_json::from_slice(&bytes).unwrap_or_default()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Cache::new()),
        Err(e) => Err(e.into()),
    }
}

fn validate(path: &str, raw: &str) -> Result<Vec<String>> {
    let subnet = is_subnet_list(path);
    let entries = parse_list_entries(raw.trim_start_matches('\u{feff}'), subnet);
    ensure!(!entries.is_empty(), "Empty list: {path}");
    for item in &entries {
        let valid = if subnet {
            is_ip_or_cidr(item)
        } else {
            item.split_once(':').is_some_and(|(prefix, value)| {
                matches!(
                    prefix,
                    "domain" | "full" | "keyword" | "regexp" | "geosite" | "ext"
                ) && !value.is_empty()
                    && (prefix == "regexp"
                        || (!value.contains(['<', '>', '/'])
                            && !value.contains(char::is_whitespace)))
            })
        };
        ensure!(valid, "Invalid entry in {path}");
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sandbox() -> PathBuf {
        std::env::temp_dir().join(format!("rsxray-rules-{}", Uuid::new_v4()))
    }

    fn settings(count: usize) -> AppSettings {
        AppSettings {
            routing_mode: RoutingMode::AllowDomains,
            allow_domains_lists: ALLOW_DOMAINS_PRESETS[..count]
                .iter()
                .map(|p| p.path.to_owned())
                .collect(),
            ..AppSettings::default()
        }
    }

    #[tokio::test]
    async fn partial_failure_preserves_previous_cache_and_active_snapshot() {
        let dir = sandbox();
        let mut manager = RoutingManager::new(&dir);
        let original = settings(1);
        let job = manager.begin(&original, true);
        let rev = job.revision();
        let old = job
            .run_with(|_| async { Ok("old.example".into()) })
            .await
            .unwrap();
        manager.finish(rev, Ok(old.clone())).unwrap().unwrap();
        let file = routing_lists_dir(&dir).join(BUNDLE);
        let bytes = fs::read(&file).unwrap();
        let changed = settings(2);
        let job = manager.begin(&changed, true);
        let rev = job.revision();
        let result = job
            .run_with(|path| async move {
                if path.contains("youtube") {
                    anyhow::bail!("offline")
                }
                Ok("replacement.example".into())
            })
            .await;
        assert!(
            manager
                .finish(rev, result.map_err(|e| e.to_string()))
                .unwrap()
                .is_err()
        );
        assert!(manager.snapshot(&changed).is_none());
        assert!(Arc::ptr_eq(&manager.snapshot(&original).unwrap(), &old));
        assert_eq!(fs::read(&file).unwrap(), bytes);
        let cached = manager
            .begin(&original, false)
            .run_with(|_| async { anyhow::bail!("unexpected fetch") })
            .await
            .unwrap();
        assert_eq!(cached.rules.domains, ["domain:old.example"]);
        fs::remove_file(file).unwrap();
        fs::remove_dir(routing_lists_dir(&dir)).unwrap();
        fs::remove_dir(dir).unwrap();
    }

    #[tokio::test]
    async fn only_missing_files_are_requested_and_lists_are_deduplicated() {
        let dir = sandbox();
        let mut manager = RoutingManager::new(&dir);
        let mut selection = settings(3);
        selection.custom_allow_domains = vec!["custom.example".into(), "192.0.2.0/24".into()];
        fs::create_dir_all(routing_lists_dir(&dir)).unwrap();
        let legacy = cache_file_path(&dir, &selection.allow_domains_lists[0]);
        fs::write(&legacy, "legacy.example\nshared.example").unwrap();
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let job = manager.begin(&selection, false);
        let result = tokio::time::timeout(
            Duration::from_secs(3),
            job.run_with(|path| {
                assert_ne!(path, ALLOW_DOMAINS_PRESETS[0].path);
                let barrier = barrier.clone();
                async move {
                    barrier.wait().await;
                    Ok("new.example\nshared.example".into())
                }
            }),
        )
        .await
        .expect("missing lists must download concurrently")
        .unwrap();
        assert_eq!(result.stats().list_count, 3);
        assert_eq!(result.stats().domain_count, 4);
        assert_eq!(result.rules.ips, ["192.0.2.0/24"]);
        fs::remove_file(legacy).unwrap();
        fs::remove_file(routing_lists_dir(&dir).join(BUNDLE)).unwrap();
        fs::remove_dir(routing_lists_dir(&dir)).unwrap();
        fs::remove_dir(dir).unwrap();
    }

    #[tokio::test]
    async fn stale_results_cannot_publish_or_clear_loading() {
        let dir = sandbox();
        let mut manager = RoutingManager::new(&dir);
        let first = manager.begin(&settings(0), false);
        let first_rev = first.revision();
        let stale = first
            .run_with(|_| async { anyhow::bail!("unexpected fetch") })
            .await
            .unwrap();
        let obsolete = manager.begin(&settings(1), true);
        let current = manager.begin(&settings(2), true);
        assert!(manager.finish(first_rev, Ok(stale)).is_none());
        assert!(manager.loading());
        assert!(obsolete.commit(&Cache::new()).is_err());
        assert!(!routing_lists_dir(&dir).join(BUNDLE).exists());
        manager.cancel();
        assert!(
            current
                .run_with(|_| async { panic!("cancelled job") })
                .await
                .is_err()
        );
        assert!(!manager.loading());
        fs::remove_dir(routing_lists_dir(&dir)).unwrap();
        fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn invalid_or_empty_lists_are_rejected() {
        assert!(validate("Services/test.lst", "# nothing\n").is_err());
        assert!(validate("Services/test.lst", "<html>error</html>").is_err());
        assert!(validate("Subnets/IPv4/test.lst", "192.0.2.0/33").is_err());
        assert!(validate("Subnets/IPv4/test.lst", "192.0.2.0/24").is_ok());
    }
}
