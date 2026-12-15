use super::*;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Owner {
    Idle,
    LocalOnly,
    Proxy,
    #[cfg_attr(target_os = "macos", allow(dead_code))]
    LocalTun(u16),
    #[cfg_attr(target_os = "macos", allow(dead_code))]
    ServiceTun(u16),
    #[cfg(target_os = "macos")]
    PacketTunnel,
}

impl Owner {
    pub(super) fn for_start(settings: &AppSettings, use_service: bool) -> Self {
        #[cfg(target_os = "macos")]
        let _ = use_service;
        match settings.connection_mode {
            ConnectionMode::SystemProxy => Self::Proxy,
            ConnectionMode::LocalOnly => Self::LocalOnly,
            #[cfg(target_os = "macos")]
            ConnectionMode::Tun => Self::PacketTunnel,
            #[cfg(not(target_os = "macos"))]
            ConnectionMode::Tun if use_service => Self::ServiceTun(settings.socks_port),
            #[cfg(not(target_os = "macos"))]
            ConnectionMode::Tun => Self::LocalTun(settings.socks_port),
        }
    }
}

pub(super) struct ActiveSession {
    pub(super) binary_path: PathBuf,
    pub(super) config: serde_json::Value,
    pub(super) socks_port: u16,
    pub(super) http_port: u16,
    pub(super) server_port: u16,
    pub(super) ips: Vec<String>,
    pub(super) owner: Owner,
    pub(super) routes: Option<Arc<RoutingSnapshot>>,
}

// The owner is the resource to release, including after a partial startup.
// Only Connected can supply a routing revision or a rollback snapshot.
pub(super) enum ConnectionState {
    Disconnected,
    Connecting(Owner),
    Connected(Box<ActiveSession>),
    Switching(Owner),
    RollingBack(Owner),
    Disconnecting(Owner),
    CleanupPending(Owner),
}

impl ConnectionState {
    pub(super) fn owner(&self) -> Owner {
        match self {
            Self::Disconnected => Owner::Idle,
            Self::Connected(active) => active.owner,
            Self::Connecting(owner)
            | Self::Switching(owner)
            | Self::RollingBack(owner)
            | Self::Disconnecting(owner)
            | Self::CleanupPending(owner) => *owner,
        }
    }

    pub(super) fn active(&self) -> Option<&ActiveSession> {
        if let Self::Connected(active) = self {
            Some(active)
        } else {
            None
        }
    }
}
impl ActiveSession {
    pub(super) fn can_reuse(&self, next: &Self) -> bool {
        self.owner == next.owner
            && match next.owner {
                Owner::LocalOnly | Owner::LocalTun(_) | Owner::ServiceTun(_) => true,
                Owner::Proxy => self.http_port == next.http_port,
                _ => false,
            }
    }
    pub(super) async fn launch(
        &self,
        xray: &mut CoreManager,
        logs: UnboundedSender<String>,
    ) -> Result<()> {
        xray.start(
            &self.binary_path,
            &self.config,
            self.socks_port,
            self.http_port,
            logs,
        )
        .await
    }
}
