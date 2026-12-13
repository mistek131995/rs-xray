use std::path::{Path, PathBuf};

use anyhow::Result;
use directories::ProjectDirs;
use serde::{Deserialize, Serialize};

use crate::models::{AppSettings, ProxyNode, Subscription};
use crate::vps::dpapi::map_secrets;
use crate::vps::models::VpsServer;

#[cfg(any(target_os = "macos", test))]
mod keychain;

pub(crate) fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let mut file = tempfile::NamedTempFile::new_in(path.parent().unwrap())?;
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    file.persist(path)?;
    Ok(())
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AppData {
    pub settings: AppSettings,
    pub nodes: Vec<ProxyNode>,
    pub subscriptions: Vec<Subscription>,
    #[serde(default)]
    pub vps_servers: Vec<VpsServer>,
}

impl VpsServer {
    pub fn ssh_auth(&self) -> Result<crate::vps::models::SshAuth> {
        #[cfg(target_os = "macos")]
        {
            keychain::Vault::unlock(self, &keychain::Mac)
        }
        #[cfg(not(target_os = "macos"))]
        {
            Ok(self.auth.clone())
        }
    }
}

/// Handles loading and saving application state to disk.
pub struct Storage {
    data_dir: PathBuf,
    #[cfg(target_os = "macos")]
    secrets: std::sync::Mutex<keychain::Vault>,
}

impl Storage {
    pub fn new() -> Result<Self> {
        let data_dir = if let Some(proj) = ProjectDirs::from("com", "rsxray", "RsXray") {
            proj.data_local_dir().to_path_buf()
        } else {
            #[cfg(target_os = "macos")]
            anyhow::bail!("Cannot locate Application Support directory");
            #[cfg(not(target_os = "macos"))]
            PathBuf::from("./rsxray_data")
        };
        std::fs::create_dir_all(&data_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&data_dir, std::fs::Permissions::from_mode(0o700))?;
        }
        Ok(Self {
            data_dir,
            #[cfg(target_os = "macos")]
            secrets: Default::default(),
        })
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    fn state_file(&self) -> PathBuf {
        self.data_dir.join("state.json")
    }

    /// Network recovery must run even if parsing state or unlocking credentials fails.
    /// Keep both outcomes so the UI can report either failure independently.
    pub fn load_for_startup(&self) -> (Result<()>, Result<AppData>) {
        let recovery = crate::connection::ConnectionManager::recover(self.data_dir());
        (recovery, self.load())
    }

    pub fn load(&self) -> Result<AppData> {
        let path = self.state_file();
        if !path.exists() {
            return Ok(AppData::default());
        }
        let raw = std::fs::read_to_string(path)?;
        let mut data: AppData = serde_json::from_str(&raw)?;
        #[cfg(target_os = "macos")]
        {
            let migrate = self.secrets.lock().unwrap().load(&mut data.vps_servers)?;
            if migrate {
                self.save(&data)?;
                data = serde_json::from_slice(&std::fs::read(self.state_file())?)?;
            }
        }
        #[cfg(not(target_os = "macos"))]
        map_secrets(&mut data.vps_servers, |_, _, value| {
            anyhow::ensure!(!value.starts_with("keychain:"), "macOS Keychain required");
            crate::vps::dpapi::unprotect_secret(value)
        })?;
        Ok(data)
    }

    pub fn save(&self, data: &AppData) -> Result<()> {
        let mut to_save = data.clone();
        #[cfg(target_os = "macos")]
        {
            let mut servers = std::mem::take(&mut to_save.vps_servers);
            self.secrets
                .lock()
                .unwrap()
                .save(&mut servers, &keychain::Mac, |encoded| {
                    to_save.vps_servers = encoded.to_vec();
                    atomic_write(&self.state_file(), &serde_json::to_vec_pretty(&to_save)?)
                })
        }
        #[cfg(not(target_os = "macos"))]
        {
            map_secrets(&mut to_save.vps_servers, |_, _, value| {
                crate::vps::dpapi::protect_secret(value)
            })?;
            atomic_write(&self.state_file(), &serde_json::to_vec_pretty(&to_save)?)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_recovers_even_with_unreadable_settings() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage {
            data_dir: dir.path().to_owned(),
            #[cfg(target_os = "macos")]
            secrets: Default::default(),
        };
        let runtime = dir.path().join("runtime");
        std::fs::create_dir(&runtime).unwrap();
        let active = runtime.join("active_config.json");
        std::fs::write(&active, b"stale").unwrap();
        std::fs::write(storage.state_file(), b"{broken").unwrap();
        let (recovered, data) = storage.load_for_startup();
        recovered.unwrap();
        assert!(data.is_err());
        assert!(!active.exists());
        assert_eq!(std::fs::read(storage.state_file()).unwrap(), b"{broken");
    }

    #[test]
    fn state_replacement_is_private_and_roundtrips() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage {
            data_dir: dir.path().to_owned(),
            #[cfg(target_os = "macos")]
            secrets: Default::default(),
        };
        let mut data = AppData::default();
        storage.save(&data).unwrap();
        data.settings.http_port = 19009;
        storage.save(&data).unwrap();
        assert_eq!(storage.load().unwrap().settings.http_port, 19009);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                storage
                    .state_file()
                    .metadata()
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
    }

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
