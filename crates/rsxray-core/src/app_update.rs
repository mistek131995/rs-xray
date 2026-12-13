//! Stable desktop releases, independent of the Xray-core manager.
use crate::storage::Storage;
use chrono::{DateTime, Duration, Utc};
use reqwest::{StatusCode, header::HeaderMap};
use semver::Version;
use serde::{Deserialize, Serialize};

const LATEST: &str = "https://api.github.com/repos/mistek131995/rs-xray/releases/latest";
pub const ARCHIVE: &str = if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
    "rsxray-macos-arm64.dmg"
} else if cfg!(target_os = "macos") {
    "rsxray-macos-x64.dmg"
} else {
    "rsxray-windows-x64.zip"
};

#[derive(Deserialize)]
struct Release {
    tag_name: String,
    draft: bool,
    prerelease: bool,
    assets: Vec<Asset>,
}
#[derive(Deserialize)]
struct Asset {
    name: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub enum CheckError {
    Network,
    Invalid,
    Missing,
    PendingAssets,
    Rejected,
    Limited(DateTime<Utc>),
}

pub type CheckResult = Result<Version, CheckError>;

fn stable(version: &Version) -> bool {
    version.pre.is_empty() && version.build.is_empty()
}

fn evaluate(release: Release, current: &Version) -> CheckResult {
    let version = release
        .tag_name
        .strip_prefix('v')
        .and_then(|tag| Version::parse(tag).ok())
        .filter(stable)
        .ok_or(CheckError::Invalid)?;
    if release.draft || release.prerelease {
        return Err(CheckError::Invalid);
    }
    if version.cmp_precedence(current).is_gt() && !release.assets.iter().any(|a| a.name == ARCHIVE)
    {
        return Err(CheckError::PendingAssets);
    }
    Ok(version)
}

fn status_error(status: StatusCode, headers: &HeaderMap, now: DateTime<Utc>) -> CheckError {
    let header = |key: &str| headers.get(key).and_then(|v| v.to_str().ok());
    let retry = header("retry-after");
    if status == StatusCode::TOO_MANY_REQUESTS
        || (status == StatusCode::FORBIDDEN
            && (retry.is_some() || header("x-ratelimit-remaining") == Some("0")))
    {
        let after = retry.and_then(|value| {
            if let Ok(seconds) = value.parse::<i64>() {
                now.checked_add_signed(Duration::try_seconds(seconds)?)
            } else {
                DateTime::parse_from_rfc2822(value).ok().map(|d| d.to_utc())
            }
        });
        let reset = header("x-ratelimit-reset")
            .and_then(|v| v.parse().ok())
            .and_then(|s| DateTime::from_timestamp(s, 0));
        return CheckError::Limited(
            after
                .max(reset)
                .filter(|t| *t > now)
                .unwrap_or(now + Duration::hours(1)),
        );
    }
    match status {
        StatusCode::NOT_FOUND => CheckError::Missing,
        s if s.is_client_error() => CheckError::Rejected,
        _ => CheckError::Network,
    }
}

pub async fn check(current: Version) -> CheckResult {
    let client = reqwest::Client::builder()
        .user_agent(format!("RsXray/{current}"))
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .map_err(|_| CheckError::Network)?;
    fetch(&client, LATEST, &current).await
}

async fn fetch(client: &reqwest::Client, endpoint: &str, current: &Version) -> CheckResult {
    let response = client
        .get(endpoint)
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .map_err(|_| CheckError::Network)?;
    if !response.status().is_success() {
        return Err(status_error(
            response.status(),
            response.headers(),
            Utc::now(),
        ));
    }
    let release = response.json().await.map_err(|e| {
        if e.is_decode() {
            CheckError::Invalid
        } else {
            CheckError::Network
        }
    })?;
    evaluate(release, current)
}

#[derive(Serialize, Deserialize, Debug)]
pub struct Cache {
    current: Version,
    success: Option<(DateTime<Utc>, Version)>,
    next: Option<DateTime<Utc>>,
    pub error: Option<CheckError>,
}

impl Cache {
    pub fn load(storage: &Storage, current: &str) -> Self {
        let saved = std::fs::read(storage.data_dir().join("app-update.json"))
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok());
        Self::restore(saved, Version::parse(current).expect("Cargo version"))
    }

    fn restore(saved: Option<Self>, current: Version) -> Self {
        let mut empty = Self {
            current,
            success: None,
            next: None,
            error: None,
        };
        if let Some(cache) = saved {
            if cache.current == empty.current
                && cache.success.as_ref().is_none_or(|(_, v)| stable(v))
            {
                return cache;
            }
            if let Some(CheckError::Limited(until)) = cache.error {
                empty.error = Some(CheckError::Limited(until));
            }
        }
        empty
    }

    pub fn save(&self, storage: &Storage) -> anyhow::Result<()> {
        std::fs::write(
            storage.data_dir().join("app-update.json"),
            serde_json::to_vec(self)?,
        )?;
        Ok(())
    }

    pub fn allowed(&self, manual: bool, now: DateTime<Utc>) -> bool {
        !matches!(self.error, Some(CheckError::Limited(until)) if until > now)
            && (manual || self.next.is_none_or(|next| now >= next))
    }

    pub fn current(&self) -> Version {
        self.current.clone()
    }
    pub fn last_success(&self) -> Option<DateTime<Utc>> {
        self.success.as_ref().map(|(time, _)| *time)
    }
    pub fn available(&self) -> Option<&Version> {
        self.success
            .as_ref()
            .map(|(_, v)| v)
            .filter(|v| v.cmp_precedence(&self.current).is_gt())
    }
    pub fn release_url(&self) -> Option<String> {
        self.available()
            .map(|v| format!("https://github.com/mistek131995/rs-xray/releases/tag/v{v}"))
    }

    pub fn record(&mut self, result: CheckResult, now: DateTime<Utc>) {
        self.next = Some(match &result {
            Ok(_) | Err(CheckError::Rejected) => now + Duration::hours(24),
            Err(CheckError::Limited(until)) => *until,
            _ => now + Duration::hours(1),
        });
        match result {
            Ok(version) => {
                self.success = Some((now, version));
                self.error = None;
            }
            Err(error) => self.error = Some(error),
        }
    }
}

#[cfg(test)]
mod tests;
