use super::*;
use std::time::Duration;
use tokio::time::Instant;

/// Do not infer adapter failure from an unreachable upstream. Keep routing
/// intact and report sustained TCP failures separately from adapter loss.
#[derive(Default)]
pub(super) struct HealthMonitor {
    missed_status: u8,
    upstream_failures: u8,
    next_probe: Option<Instant>,
    probes: tokio::task::JoinSet<bool>,
}

impl HealthMonitor {
    pub(super) async fn check(
        &mut self,
        session: &mut Session,
        logs: &UnboundedSender<String>,
        mut send: impl AsyncFnMut(ServiceRequest) -> Result<ServiceResponse>,
    ) -> Result<()> {
        let Some(active) = session.state.active() else {
            return Ok(());
        };
        #[cfg(target_os = "macos")]
        match active.owner {
            Owner::Proxy => {
                let dir = session.dir.clone();
                tokio::task::spawn_blocking(move || crate::macos::check_proxy(&dir)).await??;
            }
            Owner::PacketTunnel => {
                tokio::task::spawn_blocking(crate::macos::check_tunnel).await??
            }
            _ => {}
        }
        let Some(mut backend) = TunBackend::new(active.owner, &mut session.tun, &mut send) else {
            return Ok(());
        };
        match backend.health_check().await {
            Ok(true) => self.missed_status = 0,
            Ok(false) => bail!("TUN adapter stopped unexpectedly"),
            Err(e) => {
                self.missed_status += 1;
                if self.missed_status >= 3 {
                    return Err(e.context("TUN status unavailable after three attempts"));
                }
                return Ok(());
            }
        }
        if let Some(result) = self.probes.try_join_next() {
            if let Some(message) = self.record_upstream(result?) {
                let _ = logs.send(message.into());
            }
        }
        let now = Instant::now();
        let deadline = self.next_probe.get_or_insert(now + Duration::from_secs(30));
        if now >= *deadline && self.probes.is_empty() {
            *deadline = now + Duration::from_secs(30);
            let ip = active.ips[0].clone();
            let port = active.server_port;
            self.probes.spawn(async move {
                crate::xray::manager::measure_tcp_latency(&ip, port)
                    .await
                    .is_some()
            });
        }
        Ok(())
    }
    fn record_upstream(&mut self, reachable: bool) -> Option<&'static str> {
        if reachable {
            let recovered = self.upstream_failures >= 3;
            self.upstream_failures = 0;
            return recovered.then_some("[TUN] Server TCP connectivity restored");
        }
        self.upstream_failures = self.upstream_failures.saturating_add(1);
        (self.upstream_failures == 3)
            .then_some("[TUN] Server TCP endpoint unreachable for three checks")
    }
}
#[test]
fn transient_outages_are_quiet_and_recovery_is_reported_once() {
    let mut monitor = HealthMonitor::default();
    for ok in [false, true, false, false] {
        assert!(monitor.record_upstream(ok).is_none());
    }
    assert!(monitor.record_upstream(false).is_some());
    assert!(monitor.record_upstream(false).is_none());
    assert!(monitor.record_upstream(true).is_some());
    assert!(monitor.record_upstream(true).is_none());
}
