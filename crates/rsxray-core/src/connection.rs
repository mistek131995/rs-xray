//! A session lives in a headless copy of the client. Its private input pipe closes
//! when the UI exits, even if the UI cannot run destructors.
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io::{self, Write},
    path::{Path, PathBuf},
    process::Stdio,
    sync::Arc,
};
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader},
    process::{Child, Command},
    sync::mpsc::{self, UnboundedSender},
};

use crate::{
    models::{AppSettings, ConnectionMode, InstalledCore, ProxyNode, RoutingMode},
    routing_lists::RoutingSnapshot,
    service_client::{ServiceRequest, ServiceResponse, send_request},
    storage::Storage,
    sysproxy,
    tun::{self, TunManager},
    xray::{config::generate_xray_config_with_lists, manager::CoreManager},
};

pub const WORKER_ARG: &str = "--connection-worker";

mod backend;
#[cfg(any(target_os = "macos", test))]
mod bridge;
mod dns;
mod health;
mod manager;
mod session;
mod state;
mod switch;
#[cfg(test)]
mod tests;
mod worker;

use backend::{RouteUpdate, TunBackend};
#[cfg(any(target_os = "macos", test))]
use bridge::*;
use dns::configure_allow_domains_split_dns;
use health::HealthMonitor;
pub use manager::{ConnectError, ConnectionManager};
use session::Session;
use state::{ActiveSession, ConnectionState, Owner};
use switch::SwitchTransaction;
pub use worker::run_worker;

#[derive(Serialize, Deserialize)]
struct Start {
    node: ProxyNode,
    settings: AppSettings,
    version: String,
    use_service: bool,
    routes: Option<Routes>,
}

// Send a large snapshot only once per revision and worker lifetime.
#[derive(Serialize, Deserialize)]
enum Routes {
    Install(Arc<RoutingSnapshot>),
    Reuse(uuid::Uuid),
}

fn resolve_routes(
    settings: &AppSettings,
    routes: Option<Routes>,
    cached: &mut Option<Arc<RoutingSnapshot>>,
) -> Result<()> {
    if settings.routing_mode != RoutingMode::AllowDomains {
        *cached = None;
        return Ok(());
    }
    let snapshot = match routes {
        Some(Routes::Install(snapshot)) => snapshot,
        Some(Routes::Reuse(id)) => cached
            .as_ref()
            .filter(|s| s.id() == id)
            .cloned()
            .context("Routing revision missing in worker")?,
        None => bail!("Routing rules are not ready"),
    };
    if !snapshot.matches(settings) {
        bail!("Routing selection changed");
    }
    *cached = Some(snapshot);
    Ok(())
}

#[derive(Debug, Serialize, Deserialize)]
struct WorkerError {
    message: String,
    #[serde(default)]
    session_preserved: bool,
}

fn session_lock(dir: &Path) -> Result<File> {
    let lock = File::options()
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join("connection.lock"))?;
    lock.try_lock().context("Another session is still active")?;
    Ok(lock)
}
