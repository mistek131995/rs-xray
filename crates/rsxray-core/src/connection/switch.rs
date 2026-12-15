use super::*;
pub(super) fn merge_ips(current: &[String], next: &[String]) -> Vec<String> {
    let mut merged = Vec::with_capacity(current.len() + next.len());
    for ip in current.iter().chain(next.iter()) {
        if !merged.contains(ip) {
            merged.push(ip.clone());
        }
    }
    merged
}

/// Owns the previous configuration until commit, without cloning routing lists.
pub(super) struct SwitchTransaction {
    previous: Box<ActiveSession>,
}

impl SwitchTransaction {
    pub(super) fn begin(session: &mut Session) -> Self {
        let switching = ConnectionState::Switching(session.state.owner());
        let ConnectionState::Connected(previous) = std::mem::replace(&mut session.state, switching)
        else {
            unreachable!("switch requires an active session")
        };
        Self { previous }
    }

    /// Returns the candidate only when a missing adapter requires a cold start.
    pub(super) async fn execute(
        self,
        session: &mut Session,
        next: Box<ActiveSession>,
        logs: &UnboundedSender<String>,
        send: &mut impl AsyncFnMut(ServiceRequest) -> Result<ServiceResponse>,
    ) -> Result<Option<Box<ActiveSession>>> {
        let owner = self.previous.owner;
        if let Some(mut backend) = TunBackend::new(owner, &mut session.tun, send) {
            let both = merge_ips(&self.previous.ips, &next.ips);
            match backend.update_routes(&both, logs).await {
                Ok(RouteUpdate::Applied) => {}
                Ok(RouteUpdate::Missing) => {
                    session.state = ConnectionState::CleanupPending(owner);
                    return Ok(Some(next));
                }
                Ok(RouteUpdate::Rejected(err)) => {
                    session.state = ConnectionState::RollingBack(owner);
                    let undo = backend
                        .update_routes(&self.previous.ips, logs)
                        .await
                        .and_then(RouteUpdate::require_applied);
                    if let Err(e) = undo {
                        session.state = ConnectionState::CleanupPending(owner);
                        return Err(err.context(format!("Route rollback failed: {e:#}")));
                    }
                    session.state = ConnectionState::Connected(self.previous);
                    return Err(err);
                }
                Err(err) => {
                    session.state = ConnectionState::CleanupPending(owner);
                    return Err(err);
                }
            }
        }

        if let Err(err) = next.launch(&mut session.xray, logs.clone()).await {
            return Err(self.rollback(session, logs, send, err).await);
        }
        if let Some(mut backend) = TunBackend::new(owner, &mut session.tun, send) {
            let result = backend
                .update_routes(&next.ips, logs)
                .await
                .context("Failed to verify TUN adapter after switch")
                .and_then(|status| match status {
                    RouteUpdate::Rejected(err) => {
                        Err(err.context("Failed to remove old bypass routes"))
                    }
                    status => status.require_applied(),
                });
            if let Err(err) = result {
                session.state = ConnectionState::CleanupPending(owner);
                return Err(err);
            }
        }
        if !session.xray.is_running() {
            return Err(self
                .rollback(
                    session,
                    logs,
                    send,
                    anyhow::anyhow!("Xray exited while configuring the network"),
                )
                .await);
        }
        session.state = ConnectionState::Connected(next);
        Ok(None)
    }

    async fn rollback(
        self,
        session: &mut Session,
        logs: &UnboundedSender<String>,
        send: &mut impl AsyncFnMut(ServiceRequest) -> Result<ServiceResponse>,
        err: anyhow::Error,
    ) -> anyhow::Error {
        let prev = self.previous;
        session.state = ConnectionState::RollingBack(prev.owner);
        let restored = async {
            // The final update may already have removed the previous route.
            if let Some(mut backend) = TunBackend::new(prev.owner, &mut session.tun, send) {
                backend
                    .update_routes(&prev.ips, logs)
                    .await?
                    .require_applied()?;
            }
            prev.launch(&mut session.xray, logs.clone()).await?;
            // The adapter can exit while the previous core is starting.
            if let Some(mut backend) = TunBackend::new(prev.owner, &mut session.tun, send) {
                anyhow::ensure!(
                    backend.health_check().await?,
                    "TUN adapter stopped during rollback"
                );
            }
            anyhow::ensure!(session.xray.is_running(), "previous Xray exited");
            Ok::<_, anyhow::Error>(())
        }
        .await;
        if let Err(reason) = restored {
            let cleanup = session.stop_with_service(send).await;
            let err = err.context(format!("Rollback failed: {reason:#}"));
            return match cleanup {
                Ok(()) => err,
                Err(e) => err.context(format!("Cleanup failed: {e:#}")),
            };
        }
        session.state = ConnectionState::Connected(prev);
        let _ = logs.send("[RsXray] Switch failed; restored previous connection.".into());
        err
    }
}
