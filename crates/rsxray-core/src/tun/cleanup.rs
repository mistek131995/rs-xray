//! Failed cleanup can outlive the worker or the service. Only the elevated
//! TUN owner writes the journal. Never read privileged route operations from
//! a client-provided data directory.
use super::*;
use std::io::ErrorKind;
use winreg::{RegKey, enums::*};

const KEY: &str = r"SOFTWARE\RsXray\PendingBypassRoutes";

fn journal() -> Result<Option<RegKey>> {
    match RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(KEY, KEY_READ | KEY_SET_VALUE) {
        Ok(key) => Ok(Some(key)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn forget(key: &RegKey, ip: &str) -> Result<()> {
    match key.delete_value(ip) {
        Err(e) if e.kind() != ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}

fn matches_host(table: &str, ip: Ipv4Addr, gw: Ipv4Addr) -> bool {
    table.lines().any(|line| {
        let cols: Vec<_> = line.split_whitespace().collect();
        cols.len() == 5
            && cols[0].parse() == Ok(ip)
            && cols[1] == "255.255.255.255"
            && cols[2].parse() == Ok(gw)
            && cols[3].parse::<Ipv4Addr>().is_ok()
    })
}

pub(super) enum Routes {
    System,
    #[cfg(test)]
    Fake(FakeRoutes),
}

#[cfg(test)]
#[derive(Default)]
pub(super) struct FakeRoutes {
    pub table: Option<String>,
    pub reads: usize,
    pub fail_delete: bool,
    pub deleted: Vec<String>,
    pub pending: std::collections::HashMap<String, String>,
}

impl Routes {
    pub(super) async fn add(&mut self, ip: &str, gw: &str) -> Result<()> {
        #[cfg(test)]
        if let Self::Fake(_) = self {
            return Ok(());
        }
        run_cmd("route", &["add", ip, "mask", "255.255.255.255", gw]).await
    }

    async fn table(&mut self) -> Result<String> {
        #[cfg(test)]
        if let Self::Fake(fake) = self {
            fake.reads += 1;
            return fake.table.clone().context("route print failed");
        }
        let output = Command::new("route")
            .args(["print", "-4"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .await?;
        anyhow::ensure!(output.status.success(), "Cannot read IPv4 routes");
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    async fn delete(&mut self, ip: Ipv4Addr, gw: Ipv4Addr) -> Result<()> {
        #[cfg(test)]
        if let Self::Fake(fake) = self {
            fake.deleted.push(ip.to_string());
            anyhow::ensure!(!fake.fail_delete, "route delete failed");
            return Ok(());
        }
        run_cmd(
            "route",
            &[
                "delete",
                &ip.to_string(),
                "mask",
                "255.255.255.255",
                &gw.to_string(),
            ],
        )
        .await
    }

    fn record(&mut self, ip: &str, pending_gateway: Option<&str>) -> Result<()> {
        #[cfg(test)]
        if let Self::Fake(fake) = self {
            if let Some(gw) = pending_gateway {
                fake.pending.insert(ip.into(), gw.into());
            } else {
                fake.pending.remove(ip);
            }
            return Ok(());
        }
        if let Some(gw) = pending_gateway {
            let (key, _) = RegKey::predef(HKEY_LOCAL_MACHINE)
                .create_subkey(KEY)
                .context("Could not persist pending route cleanup")?;
            key.set_value(ip, &gw)?;
        } else if let Some(key) = journal()? {
            forget(&key, ip)?;
        }
        Ok(())
    }

    pub(super) async fn remove(&mut self, ip: &str, gateway: &str) -> Result<()> {
        let addr = ip.parse::<Ipv4Addr>()?;
        let gw = gateway.parse::<Ipv4Addr>()?;
        if let Err(e) = self.delete(addr, gw).await {
            // A failed verification is not evidence that the route is gone.
            if !matches!(self.table().await, Ok(table) if !matches_host(&table, addr, gw)) {
                self.record(ip, Some(gateway))?;
                return Err(e);
            }
        }
        self.record(ip, None)
    }

    pub(super) async fn recover(&mut self, logs: &UnboundedSender<String>) -> Result<()> {
        let Some(key) = journal()? else { return Ok(()) };
        // Finish enumeration before removing any values, which shifts registry indices.
        let entries = pending_routes(key.enum_values(), logs)?;
        self.recover_routes(entries).await
    }

    async fn recover_routes(&mut self, entries: Vec<(Ipv4Addr, Ipv4Addr)>) -> Result<()> {
        if entries.is_empty() {
            return Ok(());
        }
        let table = self.table().await?;
        for (addr, gw) in entries {
            if matches_host(&table, addr, gw) {
                self.delete(addr, gw)
                    .await
                    .with_context(|| format!("Pending route cleanup failed for {addr}"))?;
            }
            self.record(&addr.to_string(), None)?;
        }
        Ok(())
    }
}

fn pending_routes(
    entries: impl Iterator<Item = std::io::Result<(String, winreg::RegValue)>>,
    logs: &UnboundedSender<String>,
) -> Result<Vec<(Ipv4Addr, Ipv4Addr)>> {
    use winreg::types::FromRegValue;
    let mut valid = Vec::new();
    for entry in entries {
        let (name, value) = match entry {
            Ok(pair) => pair,
            // winreg reports invalid UTF-16 names and unknown registry types this way.
            Err(e) if matches!(e.raw_os_error(), Some(13 | 222)) => {
                let _ = logs.send(format!(
                    "[TUN] Skipping unreadable pending bypass route: {e}"
                ));
                continue;
            }
            Err(e) => return Err(e.into()),
        };
        let gateway = if value.vtype == REG_SZ && value.bytes.len().is_multiple_of(2) {
            String::from_reg_value(&value)
                .ok()
                .and_then(|s| s.parse::<Ipv4Addr>().ok())
        } else {
            None
        };
        if let (Ok(ip), Some(gw)) = (name.parse::<Ipv4Addr>(), gateway) {
            valid.push((ip, gw));
        } else {
            let _ = logs.send(format!(
                "[TUN] Skipping invalid pending bypass route {name:?}"
            ));
        }
    }
    Ok(valid)
}

#[tokio::test]
async fn recovery_skips_corrupt_entries_and_reads_routes_once() {
    use winreg::types::ToRegValue;
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let gw = "192.0.2.254";
    let mut truncated = gw.to_reg_value();
    truncated.bytes.pop();
    let entries = [
        Ok(("".into(), gw.to_reg_value())),
        Ok(("invalid".into(), gw.to_reg_value())),
        Ok(("192.0.2.1".into(), gw.to_reg_value())),
        Ok(("192.0.2.3".into(), "bad gateway".to_reg_value())),
        Ok(("192.0.2.4".into(), 42u32.to_reg_value())),
        Ok(("192.0.2.5".into(), truncated)),
        Err(std::io::Error::from_raw_os_error(13)),
        Ok(("192.0.2.2".into(), gw.to_reg_value())),
    ];
    let valid = pending_routes(entries.into_iter(), &tx).unwrap();
    assert_eq!(valid.len(), 2);
    assert_eq!(rx.len(), 6);
    assert!(rx.try_recv().unwrap().contains("Skipping"));
    let mut routes = Routes::Fake(FakeRoutes {
        table: Some("192.0.2.1 255.255.255.255 192.0.2.254 192.0.2.42 5\n192.0.2.2 255.255.255.255 192.0.2.253 192.0.2.42 5".into()),
        pending: [("192.0.2.1".into(), gw.into()), ("192.0.2.2".into(), gw.into())].into(),
        ..Default::default()
    });
    routes.recover_routes(valid).await.unwrap();
    let Routes::Fake(fake) = routes else {
        unreachable!()
    };
    assert_eq!(fake.reads, 1);
    assert_eq!(fake.deleted, ["192.0.2.1"]);
    assert!(fake.pending.is_empty());
}

#[tokio::test]
async fn recovery_preserves_real_errors_and_pending_routes() {
    let (tx, _) = tokio::sync::mpsc::unbounded_channel();
    let denied = std::io::Error::from(ErrorKind::PermissionDenied);
    assert!(pending_routes(std::iter::once(Err(denied)), &tx).is_err());
    let mut routes = Routes::Fake(FakeRoutes {
        table: Some("192.0.2.1 255.255.255.255 192.0.2.254 192.0.2.42 5".into()),
        pending: [("192.0.2.1".into(), "192.0.2.254".into())].into(),
        fail_delete: true,
        ..Default::default()
    });
    routes.recover_routes(vec![]).await.unwrap();
    let entries = vec![("192.0.2.1".parse().unwrap(), "192.0.2.254".parse().unwrap())];
    routes.recover_routes(entries).await.unwrap_err();
    let Routes::Fake(fake) = routes else {
        unreachable!()
    };
    assert_eq!(fake.reads, 1);
    assert_eq!(fake.pending.len(), 1);
}

#[test]
fn recovery_matches_only_an_active_host_route_on_the_original_gateway() {
    let ip = Ipv4Addr::new(192, 0, 2, 1);
    let gw = Ipv4Addr::new(192, 0, 2, 254);
    assert!(matches_host(
        "192.0.2.1 255.255.255.255 192.0.2.254 192.0.2.42 5",
        ip,
        gw
    ));
    assert!(!matches_host(
        "192.0.2.1 255.255.255.255 192.0.2.253 192.0.2.42 5\n\
        192.0.2.1 255.255.255.0 192.0.2.254 192.0.2.42 5\n\
        192.0.2.1 255.255.255.255 192.0.2.254 5",
        ip,
        gw
    ));
}
