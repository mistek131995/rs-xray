use super::*;

// A transport failure leaves the outcome unknown. A rejected update can
// instead be compensated while the original Xray is still serving traffic.
pub(super) enum RouteUpdate {
    Applied,
    Missing,
    Rejected(anyhow::Error),
}

impl RouteUpdate {
    pub(super) fn require_applied(self) -> Result<()> {
        match self {
            Self::Applied => Ok(()),
            Self::Missing => bail!("TUN adapter stopped unexpectedly during switch"),
            Self::Rejected(err) => Err(err),
        }
    }
}

/// One interface for the local adapter and the Windows service. Tests can
/// inject a service transport without opening sockets or changing routes.
pub(super) enum TunBackend<'a, F> {
    Local(&'a mut TunManager, u16),
    Service(&'a mut F, u16),
}

impl<'a, F: AsyncFnMut(ServiceRequest) -> Result<ServiceResponse>> TunBackend<'a, F> {
    pub(super) fn new(owner: Owner, tun: &'a mut TunManager, send: &'a mut F) -> Option<Self> {
        match owner {
            Owner::LocalTun(port) => Some(Self::Local(tun, port)),
            Owner::ServiceTun(port) => Some(Self::Service(send, port)),
            _ => None,
        }
    }

    pub(super) async fn start(
        &mut self,
        dir: &Path,
        ips: &[String],
        logs: &UnboundedSender<String>,
    ) -> Result<()> {
        match self {
            Self::Local(tun, port) => {
                tun.start(ips.to_vec(), *port, logs.clone()).await?;
                anyhow::ensure!(tun.is_running(), "TUN adapter exited during startup");
            }
            Self::Service(send, port) => {
                let r = send(ServiceRequest::StartTun {
                    data_dir: dir.to_string_lossy().into_owned(),
                    socks_port: *port,
                    bypass_ips: ips.to_vec(),
                })
                .await?;
                for line in r.logs {
                    let _ = logs.send(line);
                }
                anyhow::ensure!(r.ok && r.tun_running, "{}", r.message);
            }
        }
        Ok(())
    }

    pub(super) async fn update_routes(
        &mut self,
        ips: &[String],
        logs: &UnboundedSender<String>,
    ) -> Result<RouteUpdate> {
        match self {
            Self::Local(tun, _) => {
                if !tun.is_running() {
                    return Ok(RouteUpdate::Missing);
                }
                let res = tun.update_bypass_routes(ips).await;
                Ok(if !tun.is_running() {
                    RouteUpdate::Missing
                } else if let Err(e) = res {
                    RouteUpdate::Rejected(e)
                } else {
                    RouteUpdate::Applied
                })
            }
            Self::Service(send, port) => {
                let r = send(ServiceRequest::UpdateBypassRoutes {
                    socks_port: *port,
                    bypass_ips: ips.iter().map(|ip| ip.parse()).collect::<Result<_, _>>()?,
                })
                .await?;
                for line in r.logs {
                    let _ = logs.send(line);
                }
                Ok(if !r.tun_running {
                    RouteUpdate::Missing
                } else if !r.ok {
                    RouteUpdate::Rejected(anyhow::Error::msg(r.message))
                } else {
                    RouteUpdate::Applied
                })
            }
        }
    }
    pub(super) async fn stop(&mut self) -> Result<()> {
        match self {
            Self::Local(tun, _) => tun.stop().await,
            Self::Service(send, _) => {
                let r = send(ServiceRequest::StopTun).await?;
                anyhow::ensure!(r.ok && !r.tun_running, "{}", r.message);
                Ok(())
            }
        }
    }
    pub(super) async fn health_check(&mut self) -> Result<bool> {
        match self {
            Self::Local(tun, _) => Ok(tun.is_running()),
            Self::Service(send, _) => {
                let r = tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    send(ServiceRequest::Status),
                )
                .await??;
                anyhow::ensure!(r.ok, "{}", r.message);
                Ok(r.tun_running)
            }
        }
    }
}
