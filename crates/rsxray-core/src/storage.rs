use std::path::{Path, PathBuf};

use anyhow::Result;
use directories::ProjectDirs;
use serde::{Deserialize, Serialize};

use crate::models::{AppSettings, ProxyNode, Subscription};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AppData {
    pub settings: AppSettings,
    pub nodes: Vec<ProxyNode>,
    pub subscriptions: Vec<Subscription>,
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
        let data: AppData = serde_json::from_str(&raw)?;
        Ok(data)
    }

    pub fn save(&self, data: &AppData) -> Result<()> {
        let raw = serde_json::to_string_pretty(data)?;
        std::fs::write(self.state_file(), raw)?;
        Ok(())
    }
}
