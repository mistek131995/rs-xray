#[cfg(not(target_os = "macos"))]
use anyhow::Result;
#[cfg(any(windows, test))]
use serde::{Deserialize, Serialize};
#[cfg(not(target_os = "macos"))]
use std::path::Path;

#[cfg(any(windows, test))]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct Settings {
    enabled: Option<u32>,
    server: Option<String>,
    exclusions: Option<String>,
}

#[cfg(any(windows, test))]
impl Settings {
    fn local(port: u16) -> Self {
        Self {
            enabled: Some(1),
            server: Some(format!("127.0.0.1:{port}")),
            exclusions: Some("localhost;127.*;10.*;172.16.*;192.168.*;<local>".into()),
        }
    }
}

#[cfg(any(windows, test))]
#[derive(Serialize, Deserialize)]
struct Snapshot {
    before: Settings,
    port: u16,
}

#[cfg(any(windows, test))]
impl Snapshot {
    // Also tolerate a partially completed apply/restore after an interrupted write.
    fn restored(&self, mut current: Settings) -> Settings {
        let ours = Settings::local(self.port);
        if current.server != ours.server && current.server != self.before.server {
            return current;
        }
        if current.enabled == ours.enabled {
            current.enabled = self.before.enabled;
        }
        if current.exclusions == ours.exclusions {
            current.exclusions.clone_from(&self.before.exclusions);
        }
        if current.server == ours.server {
            current.server.clone_from(&self.before.server);
        }
        current
    }
}

#[cfg(windows)]
mod windows {
    use super::*;
    use std::{fs, io::ErrorKind};
    use winreg::{
        RegKey,
        enums::*,
        types::{FromRegValue, ToRegValue},
    };

    fn key() -> Result<RegKey> {
        Ok(RegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags(
            r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
            KEY_QUERY_VALUE | KEY_SET_VALUE,
        )?)
    }

    fn read<T: FromRegValue>(key: &RegKey, name: &str) -> Result<Option<T>> {
        match key.get_value(name) {
            Ok(value) => Ok(Some(value)),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn current(key: &RegKey) -> Result<Settings> {
        Ok(Settings {
            enabled: read(key, "ProxyEnable")?,
            server: read(key, "ProxyServer")?,
            exclusions: read(key, "ProxyOverride")?,
        })
    }

    fn change<T: ToRegValue + PartialEq>(
        key: &RegKey,
        name: &str,
        old: &Option<T>,
        new: &Option<T>,
    ) -> Result<()> {
        if old != new {
            match new {
                Some(v) => key.set_value(name, v)?,
                None => key.delete_value(name)?,
            }
        }
        Ok(())
    }

    fn apply(key: &RegKey, old: &Settings, new: &Settings) -> Result<()> {
        change(key, "ProxyServer", &old.server, &new.server)?;
        change(key, "ProxyOverride", &old.exclusions, &new.exclusions)?;
        change(key, "ProxyEnable", &old.enabled, &new.enabled)
    }

    const FILE: &str = "proxy-restore.json";

    pub(crate) fn enable(dir: &Path, port: u16) -> Result<()> {
        let key = key()?;
        let snapshot = Snapshot {
            before: current(&key)?,
            port,
        };
        let tmp = dir.join("proxy-restore.tmp");
        let file = fs::File::create(&tmp)?;
        serde_json::to_writer(&file, &snapshot)?;
        file.sync_all()?;
        drop(file);
        fs::rename(tmp, dir.join(FILE))?;
        apply(&key, &snapshot.before, &Settings::local(port))
    }

    pub(crate) fn restore(dir: &Path) -> Result<()> {
        let path = dir.join(FILE);
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        let snapshot: Snapshot = serde_json::from_slice(&bytes)?;
        let key = key()?;
        let old = current(&key)?;
        apply(&key, &old, &snapshot.restored(old.clone()))?;
        fs::remove_file(path)?;
        Ok(())
    }
}

#[cfg(windows)]
pub(crate) use windows::{enable, restore};

#[cfg(target_os = "macos")]
pub(crate) use crate::macos::{enable, restore};

#[cfg(not(any(windows, target_os = "macos")))]
pub(crate) fn enable(_: &Path, _: u16) -> Result<()> {
    anyhow::bail!("System proxy is unavailable on this platform")
}
#[cfg(not(any(windows, target_os = "macos")))]
pub(crate) fn restore(_: &Path) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn snapshot() -> Snapshot {
        Snapshot {
            before: Settings {
                enabled: Some(0),
                server: Some("old:80".into()),
                exclusions: None,
            },
            port: 10809,
        }
    }

    #[test]
    fn restores_missing_and_disabled_values_idempotently() {
        let s = snapshot();
        let restored = s.restored(Settings::local(s.port));
        assert_eq!(restored, s.before);
        assert_eq!(s.restored(restored), s.before);
    }

    #[test]
    fn preserves_external_edits() {
        let s = snapshot();
        let mut other = Settings::local(8080);
        assert_eq!(s.restored(other.clone()), other);
        other.server = Settings::local(s.port).server;
        other.exclusions = Some("custom".into());
        assert_eq!(s.restored(other).exclusions.as_deref(), Some("custom"));
    }

    #[test]
    fn restores_preexisting_enabled_proxy_after_partial_apply() {
        let mut s = snapshot();
        s.before.enabled = Some(1);
        let mut current = s.before.clone();
        current.server = Settings::local(s.port).server;
        assert_eq!(s.restored(current), s.before);
    }
}
