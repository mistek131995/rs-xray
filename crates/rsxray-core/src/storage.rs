use std::path::{Path, PathBuf};

use anyhow::Result;
use directories::ProjectDirs;
use serde::{Deserialize, Serialize};

use crate::models::{AppSettings, ProxyNode, Subscription};
use crate::vps::dpapi::{protect_vps_secrets, unprotect_vps_secrets};
use crate::vps::models::VpsServer;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AppData {
    pub settings: AppSettings,
    pub nodes: Vec<ProxyNode>,
    pub subscriptions: Vec<Subscription>,
    #[serde(default)]
    pub vps_servers: Vec<VpsServer>,
}

/// Handles loading and saving application state to disk.
pub struct Storage {
    data_dir: PathBuf,
}

impl Storage {
    pub fn new() -> Result<Self> {
        let data_dir = if let Some(proj) = ProjectDirs::from("com", "rsxray", "RsXray") {
            proj.data_local_dir().to_path_buf()
        } else {
            PathBuf::from("./rsxray_data")
        };
        std::fs::create_dir_all(&data_dir)?;
        Ok(Self { data_dir })
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    fn state_file(&self) -> PathBuf {
        self.data_dir.join("state.json")
    }

    pub fn load(&self) -> Result<AppData> {
        let path = self.state_file();
        if !path.exists() {
            return Ok(AppData::default());
        }
        let raw = std::fs::read_to_string(path)?;
        let mut data: AppData = serde_json::from_str(&raw)?;
        unprotect_vps_secrets(&mut data.vps_servers);
        Ok(data)
    }

    pub fn save(&self, data: &AppData) -> Result<()> {
        let mut to_save = data.clone();
        protect_vps_secrets(&mut to_save.vps_servers);
        let raw = serde_json::to_string_pretty(&to_save)?;
        std::fs::write(self.state_file(), raw)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads_legacy_state_without_vps_servers() {
        let legacy_json = r#"{
            "settings": {
                "language": "Russian",
                "routing_mode": "BypassLanAndRu",
                "connection_mode": "SystemProxy",
                "socks_port": 10808,
                "http_port": 10809,
                "ping_interval_secs": 30
            },
            "nodes": [],
            "subscriptions": []
        }"#;

        let data: AppData = serde_json::from_str(legacy_json).expect("legacy state should parse");
        assert!(data.vps_servers.is_empty());
        assert!(!data.settings.auto_check_app_updates);
        assert_eq!(data.settings.socks_port, 10808);
    }
}
