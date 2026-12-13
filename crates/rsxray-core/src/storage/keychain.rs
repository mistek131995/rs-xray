use super::{VpsServer, map_secrets};
use anyhow::{Result, ensure};
use std::collections::HashMap;
use uuid::Uuid;

pub(super) trait SecretStore {
    fn get(&self, account: &str) -> Result<String>;
    fn put(&self, account: &str, value: &str) -> Result<()>;
    fn delete(&self, account: &str) -> Result<()>;
}

#[cfg(target_os = "macos")]
pub(super) struct Mac;
#[cfg(target_os = "macos")]
const SERVICE: &str = "com.rsxray.RsXray.ssh";

#[cfg(target_os = "macos")]
impl SecretStore for Mac {
    fn get(&self, account: &str) -> Result<String> {
        Ok(String::from_utf8(
            security_framework::passwords::get_generic_password(SERVICE, account)?,
        )?)
    }
    fn put(&self, account: &str, value: &str) -> Result<()> {
        Ok(security_framework::passwords::set_generic_password(
            SERVICE,
            account,
            value.as_bytes(),
        )?)
    }
    fn delete(&self, account: &str) -> Result<()> {
        Ok(security_framework::passwords::delete_generic_password(
            SERVICE, account,
        )?)
    }
}

#[derive(Default)]
pub(super) struct Vault {
    // Avoid rewriting Keychain when saving unrelated UI settings.
    imported_dpapi: HashMap<(Uuid, &'static str), [u8; 32]>,
    entries: HashMap<(Uuid, &'static str), (String, [u8; 32])>,
}

fn fingerprint(value: &str) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(value.as_bytes()).into()
}

impl Vault {
    pub(super) fn load(&mut self, servers: &mut [VpsServer]) -> Result<bool> {
        let mut migrate = false;
        let mut entries = HashMap::new();
        let mut imported = HashMap::new();
        map_secrets(servers, |id, field, value| {
            if let Some(reference) = value.strip_prefix("keychain:") {
                let revision = Uuid::parse_str(reference)?;
                let account = format!("{id}:{field}:{revision}");
                ensure!(
                    entries
                        .insert((id, field), (account, fingerprint(value)))
                        .is_none(),
                    "Duplicate VPS ID"
                );
            } else if value.starts_with("dpapi:") {
                imported.insert((id, field), fingerprint(value));
            } else {
                migrate |= !value.is_empty();
            }
            Ok(value.to_owned())
        })?;
        self.entries = entries;
        self.imported_dpapi = imported;
        Ok(migrate)
    }

    pub(super) fn unlock(
        server: &VpsServer,
        store: &impl SecretStore,
    ) -> Result<crate::vps::models::SshAuth> {
        let mut copy = server.clone();
        map_secrets(std::slice::from_mut(&mut copy), |id, field, value| {
            ensure!(
                !value.starts_with("dpapi:"),
                "Re-enter the Windows SSH credential on this Mac"
            );
            if let Some(reference) = value.strip_prefix("keychain:") {
                let revision = Uuid::parse_str(reference)?;
                store.get(&format!("{id}:{field}:{revision}"))
            } else {
                Ok(value.to_owned())
            }
        })?;
        Ok(copy.auth)
    }

    pub(super) fn save(
        &mut self,
        servers: &mut [VpsServer],
        store: &impl SecretStore,
        commit: impl FnOnce(&[VpsServer]) -> Result<()>,
    ) -> Result<()> {
        let mut next = HashMap::new();
        let mut created = Vec::new();
        let result = map_secrets(servers, |id, field, value| {
            if value.starts_with("dpapi:") {
                ensure!(
                    self.imported_dpapi.get(&(id, field)) == Some(&fingerprint(value)),
                    "Reserved Windows credential prefix"
                );
                return Ok(value.to_owned());
            }
            if value.is_empty() {
                return Ok(value.to_owned());
            }
            let key = (id, field);
            ensure!(!next.contains_key(&key), "Duplicate VPS ID");
            let hash = fingerprint(value);
            let account =
                if let Some((name, _)) = self.entries.get(&key).filter(|(_, h)| *h == hash) {
                    name.clone()
                } else if let Some(reference) = value.strip_prefix("keychain:") {
                    let account = format!("{id}:{field}:{}", Uuid::parse_str(reference)?);
                    ensure!(
                        self.entries
                            .get(&key)
                            .is_some_and(|(name, _)| name == &account),
                        "Stale Keychain reference"
                    );
                    account
                } else {
                    let name = format!("{id}:{field}:{}", Uuid::new_v4());
                    store.put(&name, value)?;
                    created.push(name.clone());
                    name
                };
            let reference = format!("keychain:{}", account.rsplit(':').next().unwrap());
            next.insert(key, (account, hash));
            Ok(reference)
        })
        .and_then(|_| commit(servers));
        if let Err(err) = result {
            for account in created {
                let _ = store.delete(&account);
            }
            return Err(err);
        }
        for (key, (account, _)) in std::mem::replace(&mut self.entries, next) {
            if self
                .entries
                .get(&key)
                .is_none_or(|(name, _)| *name != account)
            {
                if let Err(err) = store.delete(&account) {
                    tracing::warn!("Cannot remove obsolete SSH credential: {err}");
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "uses the macOS login Keychain on a disposable CI runner"]
    fn mac_keychain_round_trip() -> Result<()> {
        let account = format!("test:{}", Uuid::new_v4());
        let value = Uuid::new_v4().to_string();
        Mac.put(&account, &value)?;
        let read = Mac.get(&account);
        Mac.delete(&account)?;
        assert_eq!(read?, value);
        assert!(Mac.get(&account).is_err());
        Ok(())
    }

    #[derive(Default)]
    struct Mock(RefCell<HashMap<String, String>>);
    impl SecretStore for Mock {
        fn get(&self, key: &str) -> Result<String> {
            self.0
                .borrow()
                .get(key)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("missing"))
        }
        fn put(&self, key: &str, value: &str) -> Result<()> {
            self.0.borrow_mut().insert(key.into(), value.into());
            Ok(())
        }
        fn delete(&self, key: &str) -> Result<()> {
            self.0.borrow_mut().remove(key);
            Ok(())
        }
    }

    #[test]
    fn migration_rotation_rollback_and_removal() {
        let store = Mock::default();
        let mut vault = Vault::default();
        let mut servers: Vec<VpsServer> = serde_json::from_value(serde_json::json!([{
            "id":Uuid::new_v4(),"name":"test","host":"localhost",
            "auth":{"type":"private_key","key_pem":"test-pem","passphrase":"test-pass"}
        }]))
        .unwrap();
        assert!(vault.load(&mut servers).unwrap());
        let original = servers[0].auth.clone();
        vault
            .save(&mut servers, &store, |encoded| {
                assert!(!serde_json::to_string(encoded)?.contains("test-"));
                Ok(())
            })
            .unwrap();
        let mut restored = servers.clone();
        assert!(!vault.load(&mut restored).unwrap());
        assert_ne!(restored[0].auth, original);
        assert_eq!(Vault::unlock(&restored[0], &store).unwrap(), original);
        let before = store.0.borrow().clone();
        restored[0].auth = crate::vps::models::SshAuth::Password {
            password: "new".into(),
        };
        assert!(
            vault
                .save(&mut restored.clone(), &store, |_| anyhow::bail!(
                    "disk full"
                ))
                .is_err()
        );
        assert_eq!(*store.0.borrow(), before);
        vault.save(&mut restored, &store, |_| Ok(())).unwrap();
        assert_eq!(store.0.borrow().len(), 1);
        vault.save(&mut [], &store, |_| Ok(())).unwrap();
        assert!(store.0.borrow().is_empty());
        assert!(!vault.load(&mut servers).unwrap());
        assert!(Vault::unlock(&servers[0], &store).is_err());
    }
}
