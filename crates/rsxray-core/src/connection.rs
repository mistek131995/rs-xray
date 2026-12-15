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

#[derive(Debug, Clone)]
pub struct ConnectError {
    pub message: String,
    pub session_preserved: bool,
}

impl std::fmt::Display for ConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ConnectError {}

#[derive(Debug, Serialize, Deserialize)]
struct WorkerError {
    message: String,
    #[serde(default)]
    session_preserved: bool,
}

#[derive(Default)]
pub struct ConnectionManager {
    worker: Option<Child>,
    sent_routes: Option<uuid::Uuid>,
    has_active_session: bool,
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

impl ConnectionManager {
    /// Reap a finished worker without blocking the UI or starting another process.
    pub fn worker_exited(&mut self) -> Result<bool> {
        if let Some(worker) = &mut self.worker {
            if worker.try_wait()?.is_none() {
                return Ok(false);
            }
            self.worker = None;
            self.sent_routes = None;
            self.has_active_session = false;
        }
        Ok(true)
    }

    /// Fallback if both processes stopped, e.g. a power loss.
    pub fn recover(dir: &Path) -> Result<()> {
        let _lock = session_lock(dir)?;
        let recovery = sysproxy::restore(dir);
        let cleanup = std::fs::remove_file(dir.join("runtime/active_config.json"));
        recovery?;
        match cleanup {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
    }

    pub async fn connect(
        &mut self,
        node: ProxyNode,
        settings: AppSettings,
        core: InstalledCore,
        use_service: bool,
        logs: UnboundedSender<String>,
        snapshot: Option<Arc<RoutingSnapshot>>,
    ) -> std::result::Result<(), ConnectError> {
        if let Err(err) = crate::platform::check_mode(settings.connection_mode) {
            return Err(ConnectError {
                message: format!("{err:#}"),
                session_preserved: self.has_active_session,
            });
        }
        if settings.routing_mode == RoutingMode::AllowDomains
            && !snapshot.as_ref().is_some_and(|s| s.matches(&settings))
        {
            return Err(ConnectError {
                message: "Routing rules are not ready".into(),
                session_preserved: self.has_active_session,
            });
        }
        let revision = snapshot.as_ref().map(|s| s.id());
        let routes = snapshot.map(|s| {
            if self.worker.is_some() && self.sent_routes == Some(s.id()) {
                Routes::Reuse(s.id())
            } else {
                Routes::Install(s)
            }
        });
        let request = Start {
            node,
            settings,
            version: core.version,
            use_service,
            routes,
        };
        if self.worker.is_none() {
            let spawn_res: Result<Child> = (|| {
                let mut cmd = Command::new(std::env::current_exe()?);
                cmd.arg(WORKER_ARG)
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());
                #[cfg(windows)]
                cmd.creation_flags(0x08000000);
                let mut child = cmd.spawn()?;
                let stderr = child.stderr.take().context("Worker stderr unavailable")?;
                tokio::spawn(async move {
                    let mut lines = BufReader::new(stderr).lines();
                    while let Ok(Some(line)) = lines.next_line().await {
                        let _ = logs.send(line);
                    }
                });
                Ok(child)
            })();
            match spawn_res {
                Ok(child) => self.worker = Some(child),
                Err(err) => {
                    self.has_active_session = false;
                    return Err(ConnectError {
                        message: format!("{err:#}"),
                        session_preserved: false,
                    });
                }
            }
        }
        let prev_routes = self.sent_routes;
        self.sent_routes = None;
        match self.request(Some(request)).await {
            Ok(Ok(())) => {
                self.sent_routes = revision;
                self.has_active_session = true;
                Ok(())
            }
            Ok(Err(worker_err)) if worker_err.session_preserved => {
                self.sent_routes = prev_routes;
                self.has_active_session = true;
                Err(ConnectError {
                    message: worker_err.message,
                    session_preserved: true,
                })
            }
            Ok(Err(worker_err)) => {
                self.has_active_session = false;
                let error = anyhow::Error::msg(worker_err.message);
                let message = match self.disconnect().await {
                    Ok(()) => format!("{error:#}"),
                    Err(cleanup) => {
                        format!("{:#}", error.context(format!("Session cleanup failed: {cleanup:#}")))
                    }
                };
                Err(ConnectError {
                    message,
                    session_preserved: false,
                })
            }
            Err(error) => {
                self.has_active_session = false;
                let message = match self.disconnect().await {
                    Ok(()) => format!("{error:#}"),
                    Err(cleanup) => {
                        format!("{:#}", error.context(format!("Session cleanup failed: {cleanup:#}")))
                    }
                };
                Err(ConnectError {
                    message,
                    session_preserved: false,
                })
            }
        }
    }

    async fn request(
        &mut self,
        start: Option<Start>,
    ) -> Result<std::result::Result<(), WorkerError>> {
        let child = self.worker.as_mut().context("Missing connection worker")?;
        let mut request = serde_json::to_vec(&start)?;
        request.push(b'\n');
        child
            .stdin
            .as_mut()
            .context("Missing worker stdin")?
            .write_all(&request)
            .await?;
        let mut response = String::new();
        let stdout = child.stdout.as_mut().context("Missing worker stdout")?;
        if BufReader::new(stdout).read_line(&mut response).await? == 0 {
            bail!("Connection worker exited unexpectedly");
        }
        Ok(serde_json::from_str::<std::result::Result<(), WorkerError>>(&response)?)
    }

    pub async fn disconnect(&mut self) -> Result<()> {
        self.has_active_session = false;
        if self.worker.is_none() {
            return Ok(());
        }
        let result = match self.request(None).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(worker_err)) => Err(anyhow::Error::msg(worker_err.message)),
            Err(error) => Err(error),
        };
        if let Some(child) = self.worker.as_mut() {
            if result.is_err() && child.try_wait()?.is_none() {
                // Keep the session alive for an explicit retry if restoration failed.
                return result;
            }
            drop(child.stdin.take());
            child.wait().await?;
        }
        self.worker = None;
        self.sent_routes = None;
        result
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Owner {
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
    fn for_start(settings: &AppSettings, use_service: bool) -> Self {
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

#[derive(Clone)]
struct ActiveSession {
    binary_path: PathBuf,
    config: serde_json::Value,
    socks_port: u16,
    http_port: u16,
    ips: Vec<String>,
    owner: Owner,
    routes: Option<Arc<RoutingSnapshot>>,
}

fn merge_ips(current: &[String], next: &[String]) -> Vec<String> {
    let mut merged = Vec::with_capacity(current.len() + next.len());
    for ip in current.iter().chain(next.iter()) {
        if !merged.contains(ip) {
            merged.push(ip.clone());
        }
    }
    merged
}

struct Session {
    dir: PathBuf,
    owner: Owner,
    xray: CoreManager,
    tun: TunManager,
    #[cfg(target_os = "macos")]
    probe: tokio::task::JoinSet<()>,
    routes: Option<Arc<RoutingSnapshot>>,
    active: Option<ActiveSession>,
}

impl Session {
    fn new(dir: &Path) -> Self {
        Self {
            dir: dir.to_owned(),
            owner: Owner::Idle,
            xray: CoreManager::new(dir),
            tun: TunManager::new(dir),
            #[cfg(target_os = "macos")]
            probe: tokio::task::JoinSet::new(),
            routes: None,
            active: None,
        }
    }

    fn is_preserved(&mut self) -> bool {
        let Some(active) = &self.active else {
            return false;
        };
        if self.owner != active.owner || !self.xray.is_running() {
            return false;
        }
        match active.owner {
            Owner::LocalTun(_) => self.tun.is_running(),
            _ => true,
        }
    }

    async fn rollback_after_start_error(
        &mut self,
        err: anyhow::Error,
        prev: Option<ActiveSession>,
        keep_tun: bool,
        reuse_owner: bool,
        logs: UnboundedSender<String>,
        mut send_service: impl AsyncFnMut(ServiceRequest) -> Result<ServiceResponse>,
    ) -> anyhow::Error {
        let Some(prev) = prev else {
            return err;
        };
        if !reuse_owner {
            return err;
        }
        if let Err(rollback_err) = self
            .xray
            .start(
                &prev.binary_path,
                &prev.config,
                prev.socks_port,
                prev.http_port,
                logs.clone(),
            )
            .await
        {
            let _ = self.stop_with_service(&mut send_service).await;
            return err.context(format!("Rollback failed: {rollback_err:#}"));
        }
        if keep_tun {
            let tun_ok: Result<()> = match prev.owner {
                Owner::LocalTun(_) => {
                    if !self.tun.is_running() {
                        Err(anyhow::anyhow!("TUN adapter is no longer running"))
                    } else {
                        self.tun.update_bypass_routes(&prev.ips).await
                    }
                }
                Owner::ServiceTun(port) => {
                    match update_service_bypass_routes(port, &prev.ips, &mut send_service).await {
                        Ok(response) => {
                            for line in response.logs {
                                let _ = logs.send(line);
                            }
                            if !response.tun_running {
                                // Keep Owner::ServiceTun so stop_with_service sends StopTun
                                // and cleans up stale routes / SMHNR in the service.
                                Err(anyhow::anyhow!(
                                    "TUN adapter stopped during rollback: {}",
                                    response.message
                                ))
                            } else if !response.ok {
                                Err(anyhow::anyhow!(
                                    "Failed to restore TUN routes: {}",
                                    response.message
                                ))
                            } else {
                                Ok(())
                            }
                        }
                        Err(e) => Err(e),
                    }
                }
                _ => Ok(()),
            };
            if let Err(rollback_err) = tun_ok {
                let _ = self.stop_with_service(&mut send_service).await;
                return err.context(format!("Rollback failed: {rollback_err:#}"));
            }
        }
        if !self.xray.is_running() {
            let _ = self.stop_with_service(&mut send_service).await;
            return err.context("Rollback failed: previous Xray exited");
        }
        self.owner = prev.owner;
        self.routes = prev.routes.clone();
        self.active = Some(prev);
        let _ = logs.send("[RsXray] Switch failed; restored previous connection.".into());
        err
    }

    async fn stop(&mut self) -> Result<()> {
        self.stop_with_service(send_request).await
    }

    async fn stop_with_service(
        &mut self,
        mut send_service: impl AsyncFnMut(ServiceRequest) -> Result<ServiceResponse>,
    ) -> Result<()> {
        self.active = None;
        // A failed network cleanup must never leave the child process running.
        // Keep the owner until cleanup succeeds so the next stop can retry it.
        #[cfg(target_os = "macos")]
        if matches!(self.owner, Owner::Proxy | Owner::PacketTunnel) {
            let dir = self.dir.clone();
            let owner = self.owner;
            let cleanup = tokio::task::spawn_blocking(move || {
                if owner == Owner::Proxy {
                    sysproxy::restore(&dir)
                } else {
                    crate::macos::stop_tunnel()
                }
            })
            .await?;
            self.probe.shutdown().await;
            self.xray.stop().await;
            // A failed proxy restore is recoverable from disk. Do not hold
            // the session hostage if the user switches to local-only mode.
            if self.owner == Owner::Proxy {
                self.owner = Owner::Idle;
            }
            cleanup?;
            self.owner = Owner::Idle;
            return Ok(());
        }
        self.xray.stop().await;
        match self.owner {
            #[cfg(target_os = "macos")]
            Owner::PacketTunnel => unreachable!(),
            Owner::Idle => return Ok(()),
            Owner::LocalOnly => {}
            Owner::Proxy => sysproxy::restore(&self.dir)?,
            Owner::LocalTun(_) => self.tun.stop().await?,
            Owner::ServiceTun(_) => {
                let response = send_service(ServiceRequest::StopTun).await?;
                if !response.ok || response.tun_running {
                    bail!("{}", response.message);
                }
            }
        }
        self.owner = Owner::Idle;
        Ok(())
    }

    async fn start(&mut self, request: Start, logs: UnboundedSender<String>) -> Result<()> {
        self.start_with_service(request, logs, send_request).await
    }

    async fn start_with_service(
        &mut self,
        request: Start,
        logs: UnboundedSender<String>,
        mut send_service: impl AsyncFnMut(ServiceRequest) -> Result<ServiceResponse>,
    ) -> Result<()> {
        let Start {
            node,
            settings,
            version,
            use_service,
            routes,
        } = request;
        crate::platform::check_mode(settings.connection_mode)?;
        let next = Owner::for_start(&settings, use_service);
        let core = self
            .xray
            .list_installed_versions()?
            .into_iter()
            .find(|item| item.version == version)
            .context("Requested core is no longer installed")?;
        let binary_path = PathBuf::from(&core.binary_path);
        let mut next_routes = self.routes.clone();
        resolve_routes(&settings, routes, &mut next_routes)?;
        let rules = next_routes.as_ref().map(|s| s.rules());
        let mut config = generate_xray_config_with_lists(&node, &settings, rules);
        #[cfg(target_os = "macos")]
        if self.owner == Owner::PacketTunnel {
            // Resolve the new upstream on the physical network.
            self.stop().await?;
        }
        let ips = tun::resolve_ipv4(&node.server).await;
        let need_net_info = settings.connection_mode == ConnectionMode::Tun
            || settings.routing_mode == RoutingMode::AllowDomains;
        let net_info = if need_net_info {
            tun::detect_default_network_info().await
        } else {
            tun::DefaultNetworkInfo::default()
        };
        if settings.connection_mode == ConnectionMode::Tun {
            if ips.is_empty() {
                bail!("No IPv4 addresses resolved for VPN server");
            }
            if let Some(iface) = &net_info.interface_name {
                if let Some(outbounds) = config["outbounds"].as_array_mut() {
                    for ob in outbounds.iter_mut().filter(|ob| ob["tag"] == "direct") {
                        ob["streamSettings"] = serde_json::json!({"sockopt":{"interface":iface}});
                    }
                }
                let _ = logs.send(format!("[TUN] Direct outbound bound to interface: {iface}"));
            }
        }
        if let Some(ip) = ips.first() {
            let proxy = &mut config["outbounds"][0]["settings"];
            for key in ["vnext", "servers"] {
                if let Some(server) = proxy.get_mut(key).and_then(|v| v.get_mut(0)) {
                    server["address"] = serde_json::json!(ip);
                }
            }
        }
        if settings.routing_mode == RoutingMode::AllowDomains
            && let Some(router_dns) = &net_info.dns_server
        {
            let proxy_domains = rules.map(|r| r.domains.as_slice()).unwrap_or(&[]);
            configure_allow_domains_split_dns(
                &mut config,
                &node.server,
                ips.first().map(String::as_str),
                proxy_domains,
                router_dns,
            );
            let _ = logs.send(format!(
                "[DNS] Split DNS: direct -> {router_dns}, proxy lists -> {}",
                if router_dns == "1.1.1.1" {
                    "8.8.8.8"
                } else {
                    "1.1.1.1"
                }
            ));
        } else if let Some(ip) = ips.first() {
            config["dns"] =
                serde_json::json!({"hosts":{(node.server):ip},"servers":["1.1.1.1","8.8.8.8"]});
        }

        let prev = self.active.clone();
        let mut keep_tun = self.owner == next
            && match next {
                Owner::LocalTun(_) => self.tun.is_running(),
                Owner::ServiceTun(_) => true,
                _ => false,
            };
        // Install bypass routes for the new server BEFORE launching the new Xray process,
        // while keeping the previous server's routes until Xray finishes switching.
        if keep_tun {
            let pre_ips = prev
                .as_ref()
                .map(|p| merge_ips(&p.ips, &ips))
                .unwrap_or_else(|| ips.clone());
            match next {
                Owner::LocalTun(_) => {
                    if let Err(err) = self.tun.update_bypass_routes(&pre_ips).await {
                        let undo_ok = match &prev {
                            Some(prev) => {
                                self.tun.update_bypass_routes(&prev.ips).await.is_ok()
                                    && self.tun.is_running()
                            }
                            None => false,
                        };
                        if !undo_ok {
                            self.active = None;
                        }
                        return Err(err);
                    }
                }
                Owner::ServiceTun(port) => {
                    let response = match update_service_bypass_routes(
                        port,
                        &pre_ips,
                        &mut send_service,
                    )
                    .await
                    {
                        Ok(response) => response,
                        Err(err) => {
                            // Service is unreachable; we cannot assume the previous TUN session is alive.
                            self.active = None;
                            return Err(err);
                        }
                    };
                    for line in response.logs {
                        let _ = logs.send(line);
                    }
                    if !response.tun_running {
                        // Legacy or restarted service no longer has the adapter: fall back to StartTun.
                        keep_tun = false;
                    } else if !response.ok {
                        let undo_res = match &prev {
                            Some(prev) => {
                                update_service_bypass_routes(port, &prev.ips, &mut send_service)
                                    .await
                            }
                            None => Err(anyhow::anyhow!("Missing previous session")),
                        };
                        match undo_res {
                            Ok(undo) if undo.ok && undo.tun_running => {}
                            _ => {
                                // Keep Owner::ServiceTun so subsequent stop() sends StopTun.
                                self.active = None;
                            }
                        }
                        bail!("{}", response.message);
                    }
                }
                _ => {}
            }
        }

        let reuse_owner = keep_tun
            || (self.owner == next
                && match next {
                    Owner::LocalOnly => true,
                    Owner::Proxy => prev
                        .as_ref()
                        .is_some_and(|p| p.owner == next && p.http_port == settings.http_port),
                    _ => false,
                });

        if !reuse_owner {
            self.stop_with_service(&mut send_service).await?;
        }
        #[cfg(target_os = "macos")]
        let bridge = if next == Owner::PacketTunnel {
            let interface = tokio::task::spawn_blocking(crate::macos::interface).await??;
            let probe = bind_probe(&mut config).await?;
            Some((prepare_tunnel(&mut config, interface, &settings)?, probe))
        } else {
            None
        };
        if let Err(err) = self
            .xray
            .start(
                &binary_path,
                &config,
                settings.socks_port,
                settings.http_port,
                logs.clone(),
            )
            .await
        {
            return Err(self
                .rollback_after_start_error(err, prev, keep_tun, reuse_owner, logs, send_service)
                .await);
        }
        if !reuse_owner {
            self.owner = Owner::LocalOnly;
        }
        if cfg!(windows) && !keep_tun && settings.connection_mode == ConnectionMode::Tun {
            tokio::select! {
                error = self.xray.wait_for_exit() => return Err(error),
                result = self.tun.ensure_installed(Some(settings.http_port), &logs) => result?,
            }
        }
        #[cfg(target_os = "macos")]
        if next == Owner::Proxy && !reuse_owner {
            let dir = self.dir.clone();
            let port = settings.http_port;
            tokio::task::spawn_blocking(move || sysproxy::enable(&dir, port)).await??;
            self.owner = next;
            if !self.xray.is_running() {
                bail!("Xray exited while configuring the proxy");
            }
            self.routes = next_routes;
            self.active = Some(ActiveSession {
                binary_path,
                config,
                socks_port: settings.socks_port,
                http_port: settings.http_port,
                ips,
                owner: next,
                routes: self.routes.clone(),
            });
            return Ok(());
        }
        self.owner = next;
        match next {
            Owner::LocalOnly => {}
            Owner::Proxy if reuse_owner => {}
            Owner::Proxy => sysproxy::enable(&self.dir, settings.http_port)?,
            #[cfg(target_os = "macos")]
            Owner::PacketTunnel => {
                let ((port, interface, secret), probe) = bridge.context("Missing packet bridge")?;
                let probe_port = probe.local_addr()?.port();
                self.probe.spawn(serve_probe(probe));
                verify_bridge(port, &secret).await?;
                let endpoint = ips[0].clone();
                tokio::task::spawn_blocking(move || {
                    crate::macos::start_tunnel(port, &endpoint, &interface, &secret, probe_port)
                })
                .await??;
            }
            Owner::LocalTun(_) if keep_tun => {
                if !self.tun.is_running() {
                    self.active = None;
                    bail!("TUN adapter stopped unexpectedly during switch");
                }
                // Prune stale bypass routes from the previous server; fail if cleanup fails
                // so old server IPs are never silently left bypassed outside TUN.
                if let Err(err) = self.tun.update_bypass_routes(&ips).await {
                    self.active = None;
                    return Err(err.context("Failed to remove old bypass routes"));
                }
                if !self.tun.is_running() {
                    self.active = None;
                    bail!("TUN adapter stopped unexpectedly during switch");
                }
            }
            Owner::LocalTun(port) => self.tun.start(ips.clone(), port, logs.clone()).await?,
            Owner::ServiceTun(port) if keep_tun => {
                match update_service_bypass_routes(port, &ips, &mut send_service).await {
                    Ok(response) => {
                        for line in response.logs {
                            let _ = logs.send(line);
                        }
                        if !response.tun_running {
                            // Keep Owner::ServiceTun(port) so subsequent stop() sends StopTun
                            // to clean up routes and DNS settings left in the service.
                            self.active = None;
                            bail!(
                                "TUN adapter stopped unexpectedly during switch: {}",
                                response.message
                            );
                        }
                        if !response.ok {
                            self.active = None;
                            bail!(
                                "Failed to remove old bypass routes: {}",
                                response.message
                            );
                        }
                    }
                    Err(err) => {
                        // Keep Owner::ServiceTun(port) so subsequent stop() sends StopTun.
                        self.active = None;
                        return Err(err.context("Failed to verify TUN adapter after switch"));
                    }
                }
            }
            Owner::ServiceTun(port) => {
                let response =
                    configure_service_tun(&self.dir, port, ips.clone(), false, &mut send_service)
                        .await?;
                for line in response.logs {
                    let _ = logs.send(line);
                }
                if !response.ok || !response.tun_running {
                    if !response.tun_running {
                        self.owner = Owner::LocalOnly;
                    }
                    bail!("{}", response.message);
                }
            }
            Owner::Idle => unreachable!(),
        }
        if !self.xray.is_running() {
            let err = anyhow::anyhow!("Xray exited while configuring the network");
            return Err(self
                .rollback_after_start_error(err, prev, keep_tun, reuse_owner, logs, send_service)
                .await);
        }
        self.routes = next_routes;
        self.active = Some(ActiveSession {
            binary_path,
            config,
            socks_port: settings.socks_port,
            http_port: settings.http_port,
            ips,
            owner: next,
            routes: self.routes.clone(),
        });
        Ok(())
    }
}

/// In `AllowDomains` mode, route DNS for listed domains through the VPN proxy
/// and send all other DNS queries to the router/physical network DNS so that
/// router-side VPN policy routing (FakeIP / ipset) keeps working for `direct` traffic.
fn configure_allow_domains_split_dns(
    config: &mut serde_json::Value,
    node_server: &str,
    node_ip: Option<&str>,
    proxy_domains: &[String],
    router_dns: &str,
) {
    let proxy_dns = if router_dns == "1.1.1.1" {
        "8.8.8.8"
    } else {
        "1.1.1.1"
    };
    let mut servers = Vec::new();
    if !proxy_domains.is_empty() {
        servers.push(serde_json::json!({
            "address": proxy_dns,
            "domains": proxy_domains,
            "skipFallback": true
        }));
    }
    servers.push(serde_json::json!(router_dns));

    let mut dns = serde_json::json!({
        "servers": servers,
        "tag": "dns-internal"
    });
    if let Some(ip) = node_ip {
        dns["hosts"] = serde_json::json!({ (node_server): ip });
    }
    config["dns"] = dns;

    if let Some(outbounds) = config["outbounds"].as_array_mut() {
        for ob in outbounds.iter_mut().filter(|ob| ob["tag"] == "direct") {
            ob["settings"] = serde_json::json!({ "domainStrategy": "UseIP" });
        }
        outbounds.push(serde_json::json!({
            "tag": "dns-out",
            "protocol": "dns"
        }));
    }

    if let Some(rules) = config["routing"]["rules"].as_array_mut() {
        let insert_at = usize::from(rules.first().is_some_and(|r| r["outboundTag"] == "api"));
        let mut dns_rules = vec![serde_json::json!({
            "type": "field",
            "inboundTag": ["socks-in"],
            "port": "53",
            "outboundTag": "dns-out"
        })];
        if !proxy_domains.is_empty() {
            dns_rules.push(serde_json::json!({
                "type": "field",
                "inboundTag": ["dns-internal"],
                "ip": [proxy_dns],
                "outboundTag": "proxy"
            }));
        }
        dns_rules.push(serde_json::json!({
            "type": "field",
            "inboundTag": ["dns-internal"],
            "outboundTag": "direct"
        }));
        for (offset, rule) in dns_rules.into_iter().enumerate() {
            rules.insert(insert_at + offset, rule);
        }
    }
}

// A private UDP round trip exercises HEV, SOCKS authentication and Xray
// without sending a health check to a third party or relying on Internet access.
#[cfg(any(target_os = "macos", test))]
async fn bind_probe(config: &mut serde_json::Value) -> Result<tokio::net::UdpSocket> {
    use serde_json::json;
    let socket = tokio::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
    let port = socket.local_addr()?.port();
    config["outbounds"]
        .as_array_mut()
        .context("Missing outbounds")?
        .push(json!({
            "tag":"packet-check","protocol":"freedom",
            "settings":{"redirect":format!("127.0.0.1:{port}")}
        }));
    config["routing"]["rules"]
        .as_array_mut()
        .context("Missing rules")?
        .insert(
            0,
            json!({
                "type":"field","inboundTag":["packet-in"],"network":"udp",
                "ip":["192.0.2.1/32"],"port":port.to_string(),"outboundTag":"packet-check"
            }),
        );
    Ok(socket)
}

#[cfg(any(target_os = "macos", test))]
async fn serve_probe(socket: tokio::net::UdpSocket) {
    let mut buf = [0u8; 17];
    while let Ok((n, peer)) = socket.recv_from(&mut buf).await {
        if n == 16 && peer.ip().is_loopback() {
            let _ = socket.send_to(&buf[..n], peer).await;
        }
    }
}

#[cfg(any(target_os = "macos", test))]
async fn verify_bridge(port: u16, secret: &str) -> Result<()> {
    use tokio::io::AsyncReadExt;
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        let mut socket =
            tokio::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port)).await?;
        socket.write_all(&[5, 1, 2]).await?;
        let mut reply = [0; 2];
        socket.read_exact(&mut reply).await?;
        anyhow::ensure!(
            reply == [5, 2],
            "Tunnel SOCKS endpoint does not require authentication"
        );
        let mut login = b"\x01\x06rsxray".to_vec();
        login.push(u8::try_from(secret.len())?);
        login.extend_from_slice(secret.as_bytes());
        socket.write_all(&login).await?;
        socket.read_exact(&mut reply).await?;
        anyhow::ensure!(reply == [1, 0], "Tunnel SOCKS authentication failed");
        Ok(())
    })
    .await
    .context("Tunnel SOCKS handshake timed out")?
}

#[cfg(any(target_os = "macos", test))]
fn prepare_tunnel(
    config: &mut serde_json::Value,
    interface: String,
    settings: &AppSettings,
) -> Result<(u16, String, String)> {
    use serde_json::json;
    use std::net::{Ipv4Addr, TcpListener};
    // Leave the public local SOCKS port unchanged. The extension gets a
    // fresh authenticated loopback endpoint for this one session only.
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let port = listener.local_addr()?.port();
    anyhow::ensure!(
        ![settings.socks_port, settings.http_port, settings.api_port].contains(&port),
        "Tunnel port collision, retry connection"
    );
    let secret = uuid::Uuid::new_v4().to_string();
    config["inbounds"].as_array_mut().context("Missing inbounds")?.push(json!({
        "tag":"packet-in", "listen":"127.0.0.1", "port":port, "protocol":"socks",
        "settings":{"auth":"password","accounts":[{"user":"rsxray","pass":secret}],"udp":true,"ip":"127.0.0.1"},
        "sniffing":{"enabled":true,"destOverride":["http","tls","quic"],"routeOnly":true}
    }));
    for outbound in config["outbounds"]
        .as_array_mut()
        .context("Missing outbounds")?
    {
        if matches!(outbound["tag"].as_str(), Some("direct" | "proxy")) {
            outbound["streamSettings"]["sockopt"]["interface"] = json!(interface);
        }
    }
    // DNS traffic must not fall into the direct catch-all of list routing.
    config["routing"]["rules"]
        .as_array_mut()
        .context("Missing rules")?
        .insert(
            0,
            json!({
                "type":"field","inboundTag":["packet-in"],"port":"53","outboundTag":"proxy"
            }),
        );
    Ok((port, interface, secret))
}

async fn update_service_bypass_routes(
    socks_port: u16,
    ips: &[String],
    mut send: impl AsyncFnMut(ServiceRequest) -> Result<ServiceResponse>,
) -> Result<ServiceResponse> {
    send(ServiceRequest::UpdateBypassRoutes {
        socks_port,
        bypass_ips: ips.iter().map(|ip| ip.parse()).collect::<Result<_, _>>()?,
    })
    .await
}

async fn configure_service_tun(
    dir: &Path,
    socks_port: u16,
    ips: Vec<String>,
    reuse: bool,
    mut send: impl AsyncFnMut(ServiceRequest) -> Result<ServiceResponse>,
) -> Result<ServiceResponse> {
    if reuse {
        let response = update_service_bypass_routes(socks_port, &ips, &mut send).await?;
        // Older services reject unknown commands with ok=false, tun_running=false.
        // StartTun also recovers when a restarted service no longer has the adapter.
        if response.tun_running || response.ok {
            return Ok(response);
        }
    }
    send(ServiceRequest::StartTun {
        data_dir: dir.to_string_lossy().into_owned(),
        socks_port,
        bypass_ips: ips,
    })
    .await
}

pub fn run_worker() -> Result<()> {
    let storage = Storage::new()?;
    let dir = storage.data_dir();
    let _lock = session_lock(dir)?;
    #[cfg(not(target_os = "macos"))]
    sysproxy::restore(dir)?;
    let mut session = Session::new(dir);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let (logs, mut rx) = mpsc::unbounded_channel::<String>();
    runtime.spawn(async move {
        while let Some(line) = rx.recv().await {
            let _ = writeln!(std::io::stderr(), "{line}");
        }
    });
    let result = runtime.block_on(serve(
        &mut session,
        BufReader::new(tokio::io::stdin()),
        io::stdout().lock(),
        logs,
    ));
    // Tokio's blocking stdin read may still be waiting for the UI on child exit.
    // The session has already released its resources. Do not wait for another command.
    runtime.shutdown_background();
    result
}

async fn serve(
    session: &mut Session,
    input: impl AsyncBufRead + Unpin,
    mut output: impl Write,
    logs: UnboundedSender<String>,
) -> Result<()> {
    let result = async {
        let mut lines = input.lines();
        #[cfg(target_os = "macos")]
        let mut health = tokio::time::interval(std::time::Duration::from_secs(2));
        loop {
            let line = tokio::select! {
                error = session.xray.wait_for_exit() => return Err(error),
                line = lines.next_line() => line?,
                _ = async {
                    #[cfg(target_os="macos")]
                    health.tick().await;
                    #[cfg(not(target_os="macos"))]
                    std::future::pending::<()>().await;
                } => {
                    #[cfg(target_os="macos")]
                    match session.owner {
                        Owner::Proxy => {
                            let dir = session.dir.clone();
                            tokio::task::spawn_blocking(move || crate::macos::check_proxy(&dir))
                                .await??;
                        }
                        Owner::PacketTunnel => {
                            tokio::task::spawn_blocking(crate::macos::check_tunnel).await??;
                        }
                        _ => {}
                    }
                    continue;
                },
            };
            let Some(line) = line else { break };
            let request = serde_json::from_str::<Option<Start>>(&line)?;
            let response = match request {
                Some(start) => session.start(start, logs.clone()).await,
                None => session.stop().await,
            };
            let value: std::result::Result<(), WorkerError> = match response {
                Ok(()) => Ok(()),
                Err(err) => Err(WorkerError {
                    message: format!("{err:#}"),
                    session_preserved: session.is_preserved(),
                }),
            };
            serde_json::to_writer(&mut output, &value)?;
            writeln!(output)?;
            output.flush()?;
        }
        Ok::<_, anyhow::Error>(())
    }
    .await;
    // EOF, a broken reply pipe and protocol errors all release the same resources.
    session.stop().await?;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn recovery_cannot_remove_an_active_config() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = dir.path().join("runtime");
        std::fs::create_dir(&runtime).unwrap();
        let config = runtime.join("active_config.json");
        std::fs::write(&config, "{}").unwrap();
        let lock = session_lock(dir.path()).unwrap();
        assert!(ConnectionManager::recover(dir.path()).is_err());
        assert!(config.exists());
        drop(lock);
        ConnectionManager::recover(dir.path()).unwrap();
        assert!(!config.exists());
    }

    #[cfg(not(any(windows, all(target_os = "macos", feature = "macos-tun"))))]
    #[tokio::test]
    async fn unsupported_modes_leave_the_existing_session_alone() {
        let dir = tempfile::tempdir().unwrap();
        let mut session = Session::new(dir.path());
        session.owner = Owner::LocalOnly;
        for mode in [ConnectionMode::Tun, ConnectionMode::SystemProxy] {
            if crate::platform::MODES.contains(&mode) {
                continue;
            }
            let request = Start {
                settings: AppSettings {
                    connection_mode: mode,
                    ..Default::default()
                },
                node: crate::parser::parse_single_uri("trojan://test@localhost:443").unwrap(),
                version: "absent".into(),
                use_service: true,
                routes: None,
            };
            let (tx, _) = mpsc::unbounded_channel();
            let err = session.start(request, tx).await.unwrap_err();
            assert!(err.to_string().contains("Unsupported connection mode"));
            assert_eq!(session.owner, Owner::LocalOnly);
            assert_eq!(dir.path().read_dir().unwrap().count(), 0);
        }
        #[cfg(not(target_os = "macos"))]
        assert!(sysproxy::enable(dir.path(), 8080).is_err());
    }

    #[tokio::test]
    async fn worker_requires_a_complete_matching_routing_revision() {
        use crate::routing_lists::RoutingManager;
        let mut settings = AppSettings {
            routing_mode: RoutingMode::AllowDomains,
            allow_domains_lists: Vec::new(),
            custom_allow_domains: vec!["custom.example".into()],
            ..Default::default()
        };
        let mut manager =
            RoutingManager::new(&std::env::temp_dir().join(uuid::Uuid::new_v4().to_string()));
        let snapshot = manager.begin(&settings, false).run().await.unwrap();
        let id = snapshot.id();
        let mut cache = None;
        assert!(resolve_routes(&settings, None, &mut cache).is_err());
        assert!(resolve_routes(&settings, Some(Routes::Reuse(id)), &mut cache).is_err());
        let wire = serde_json::to_vec(&Routes::Install(snapshot)).unwrap();
        resolve_routes(
            &settings,
            Some(serde_json::from_slice(&wire).unwrap()),
            &mut cache,
        )
        .unwrap();
        let first = cache.clone().unwrap();
        assert_eq!(first.rules().domains, ["domain:custom.example"]);
        resolve_routes(&settings, Some(Routes::Reuse(id)), &mut cache).unwrap();
        assert!(Arc::ptr_eq(&first, cache.as_ref().unwrap()));
        settings
            .allow_domains_lists
            .push("Services/discord.lst".into());
        assert!(resolve_routes(&settings, Some(Routes::Reuse(id)), &mut cache).is_err());
        assert!(Arc::ptr_eq(&first, cache.as_ref().unwrap()));
    }

    #[tokio::test]
    async fn packet_check_is_local_and_does_not_depend_on_selected_routing() {
        let mut config =
            serde_json::json!({"outbounds":[],"routing":{"rules":[{"outboundTag":"direct"}]}});
        let socket = bind_probe(&mut config).await.unwrap();
        let addr = socket.local_addr().unwrap();
        assert!(addr.ip().is_loopback());
        let rule = &config["routing"]["rules"][0];
        assert_eq!(rule["inboundTag"][0], "packet-in");
        assert_eq!(rule["port"], addr.port().to_string());
        assert_eq!(rule["ip"][0], "192.0.2.1/32");
        assert_eq!(
            config["outbounds"][0]["settings"]["redirect"],
            addr.to_string()
        );
        let task = tokio::spawn(serve_probe(socket));
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(addr).await.unwrap();
        let nonce = uuid::Uuid::new_v4();
        client.send(b"invalid").await.unwrap();
        client.send(nonce.as_bytes()).await.unwrap();
        let mut reply = [0; 16];
        let n = tokio::time::timeout(std::time::Duration::from_secs(2), client.recv(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n, 16);
        assert_eq!(&reply, nonce.as_bytes());
        task.abort();
    }

    #[tokio::test]
    async fn bridge_requires_a_matching_auth_response() {
        use tokio::io::AsyncReadExt;
        for status in [0, 1] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let peer = tokio::spawn(async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut greeting = [0; 3];
                sock.read_exact(&mut greeting).await.unwrap();
                assert_eq!(greeting, [5, 1, 2]);
                sock.write_all(&[5, 2]).await.unwrap();
                let mut login = [0; 13];
                sock.read_exact(&mut login).await.unwrap();
                assert_eq!(&login, b"\x01\x06rsxray\x04test");
                sock.write_all(&[1, status]).await.unwrap();
            });
            assert_eq!(verify_bridge(port, "test").await.is_ok(), status == 0);
            peer.await.unwrap();
        }
    }

    #[test]
    fn bridge_has_separate_credentials_and_binds_egress() {
        let settings = AppSettings::default();
        let node = crate::parser::parse_single_uri("trojan://test@localhost:443").unwrap();
        let mut config = crate::xray::config::generate_xray_config(&node, &settings);
        let (port, _, secret) = prepare_tunnel(&mut config, "en0".into(), &settings).unwrap();
        let bridge = &config["inbounds"][3];
        assert_eq!(bridge["port"], port);
        assert_eq!(bridge["settings"]["accounts"][0]["pass"], secret);
        assert_eq!(config["inbounds"][1]["settings"]["auth"], "noauth");
        for i in 0..2 {
            assert_eq!(
                config["outbounds"][i]["streamSettings"]["sockopt"]["interface"],
                "en0"
            );
        }
        assert_eq!(config["routing"]["rules"][0]["port"], "53");
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn service_availability_does_not_claim_other_modes() {
        let mut settings = AppSettings::default();
        settings.connection_mode = ConnectionMode::SystemProxy;
        assert_eq!(Owner::for_start(&settings, true), Owner::Proxy);
        settings.connection_mode = ConnectionMode::LocalOnly;
        assert_eq!(Owner::for_start(&settings, true), Owner::LocalOnly);
        settings.connection_mode = ConnectionMode::Tun;
        assert_eq!(
            Owner::for_start(&settings, true),
            Owner::ServiceTun(settings.socks_port)
        );
        assert_eq!(
            Owner::for_start(&settings, false),
            Owner::LocalTun(settings.socks_port)
        );
    }

    #[tokio::test]
    async fn running_service_updates_routes_without_restarting() {
        let mut requests = Vec::new();
        let ips = vec!["192.0.2.5".to_string()];
        let response = configure_service_tun(Path::new("."), 10808, ips, true, async |req| {
            requests.push(req);
            Ok(ServiceResponse {
                ok: true,
                tun_running: true,
                message: String::new(),
                logs: vec![],
            })
        })
        .await
        .unwrap();
        assert!(response.ok);
        assert!(
            matches!(requests.as_slice(), [ServiceRequest::UpdateBypassRoutes {
            socks_port: 10808, bypass_ips
        }] if bypass_ips == &[std::net::Ipv4Addr::new(192, 0, 2, 5)])
        );
    }

    #[tokio::test]
    async fn legacy_service_rejects_update_then_starts_normally() {
        let mut requests = Vec::new();
        let ips = vec!["192.0.2.5".to_string()];
        let response =
            configure_service_tun(Path::new("."), 10808, ips.clone(), true, async |req| {
                let ok = matches!(req, ServiceRequest::StartTun { .. });
                requests.push(req);
                Ok(ServiceResponse {
                    ok,
                    tun_running: ok,
                    message: String::new(),
                    logs: vec![],
                })
            })
            .await
            .unwrap();
        assert!(response.ok);
        assert!(
            matches!(requests.as_slice(), [ServiceRequest::UpdateBypassRoutes { .. },
            ServiceRequest::StartTun { socks_port: 10808, bypass_ips, .. }] if *bypass_ips == ips)
        );
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn different_socks_port_requires_a_new_adapter() {
        let mut settings = AppSettings {
            connection_mode: ConnectionMode::Tun,
            ..Default::default()
        };
        let original = Owner::for_start(&settings, true);
        settings.socks_port += 1;
        assert_ne!(original, Owner::for_start(&settings, true));
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn failed_proxy_cleanup_preserves_snapshot_and_allows_retry() {
        let dir = std::env::temp_dir().join(format!("rsxray-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let file = dir.join("proxy-restore.json");
        std::fs::write(&file, b"broken").unwrap();
        let mut session = Session::new(&dir);
        session.owner = Owner::Proxy;
        assert!(session.stop().await.is_err());
        assert_eq!(session.owner, Owner::Proxy);
        assert_eq!(std::fs::read(&file).unwrap(), b"broken");
        std::fs::remove_file(file).unwrap();
        session.stop().await.unwrap();
        assert_eq!(session.owner, Owner::Idle);
        std::fs::remove_dir(dir).unwrap();
    }

    #[tokio::test]
    async fn idle_disconnect_is_repeatable() {
        let mut mgr = ConnectionManager::default();
        mgr.disconnect().await.unwrap();
        mgr.disconnect().await.unwrap();
    }

    #[tokio::test]
    async fn child_exit_releases_session_while_ui_pipe_is_still_open() {
        let mut session = Session::new(Path::new("."));
        session.xray = CoreManager::with_short_lived_child();
        session.owner = Owner::LocalOnly;
        let (tx, _) = mpsc::unbounded_channel();
        let (_ui, input) = tokio::io::duplex(64);
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            serve(&mut session, BufReader::new(input), io::sink(), tx),
        )
        .await
        .expect("worker waited for a UI command after child exit");
        assert!(result.unwrap_err().to_string().contains("Xray exited"));
        assert_eq!(session.owner, Owner::Idle);
        assert!(!session.xray.is_running());
    }

    #[tokio::test]
    async fn eof_or_broken_input_stops_an_active_session() {
        for input in ["", "{broken"] {
            let mut session = Session::new(Path::new("."));
            session.owner = Owner::LocalOnly;
            let (tx, _) = mpsc::unbounded_channel();
            let result = serve(&mut session, input.as_bytes(), io::sink(), tx).await;
            assert_eq!(result.is_ok(), input.is_empty());
            assert_eq!(session.owner, Owner::Idle);
        }
    }

    #[tokio::test]
    async fn explicit_stop_then_eof_is_idempotent() {
        let mut session = Session::new(Path::new("."));
        session.owner = Owner::LocalOnly;
        let (tx, _) = mpsc::unbounded_channel();
        let mut replies = Vec::new();
        serve(&mut session, &b"null\nnull\n"[..], &mut replies, tx)
            .await
            .unwrap();
        let replies = String::from_utf8(replies).unwrap();
        assert_eq!(replies.lines().count(), 2);
        for reply in replies.lines() {
            assert!(
                serde_json::from_str::<Result<(), String>>(reply)
                    .unwrap()
                    .is_ok()
            );
        }
        assert_eq!(session.owner, Owner::Idle);
    }

    #[test]
    fn merge_ips_keeps_previous_and_adds_new_without_duplicates() {
        let old = vec!["192.0.2.1".to_string(), "192.0.2.2".to_string()];
        let new = vec!["192.0.2.2".to_string(), "192.0.2.3".to_string()];
        assert_eq!(
            merge_ips(&old, &new),
            vec!["192.0.2.1", "192.0.2.2", "192.0.2.3"]
        );
    }

    #[tokio::test]
    async fn failed_switch_keeps_existing_session_preserved() {
        let dir = tempfile::tempdir().unwrap();
        let mut session = Session::new(dir.path());
        session.owner = Owner::LocalOnly;
        let request = Start {
            settings: AppSettings {
                connection_mode: ConnectionMode::LocalOnly,
                ..Default::default()
            },
            node: crate::parser::parse_single_uri("trojan://test@192.0.2.9:443").unwrap(),
            version: "missing-core".into(),
            use_service: false,
            routes: None,
        };
        let (tx, _) = mpsc::unbounded_channel();
        let err = session.start(request, tx).await.unwrap_err();
        assert!(err.to_string().contains("Requested core is no longer installed"));
        assert_eq!(session.owner, Owner::LocalOnly);
    }

    #[cfg(not(target_os = "macos"))]
    fn setup_fake_session_dir() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let xray_dir = dir.path().join("cores").join("xray").join("v1");
        std::fs::create_dir_all(&xray_dir).unwrap();
        let xray_bin = if cfg!(windows) { "xray.exe" } else { "xray" };
        for file in [xray_bin, "geoip.dat", "geosite.dat"] {
            std::fs::write(xray_dir.join(file), b"dummy").unwrap();
        }
        let tun_dir = dir.path().join("cores").join("tun");
        std::fs::create_dir_all(&tun_dir).unwrap();
        let tun_bin = if cfg!(windows) {
            "tun2socks.exe"
        } else {
            "tun2socks"
        };
        std::fs::write(tun_dir.join(tun_bin), b"dummy").unwrap();
        if cfg!(windows) {
            std::fs::write(tun_dir.join("wintun.dll"), b"dummy").unwrap();
        }
        dir
    }

    #[cfg(not(target_os = "macos"))]
    fn service_tun_request(ip: &str) -> Start {
        Start {
            settings: AppSettings {
                connection_mode: ConnectionMode::Tun,
                ..Default::default()
            },
            node: crate::parser::parse_single_uri(&format!("trojan://test@{ip}:443")).unwrap(),
            version: "v1".into(),
            use_service: true,
            routes: None,
        }
    }

    #[cfg(not(target_os = "macos"))]
    fn xray_server_ip(config: &serde_json::Value) -> String {
        config["outbounds"][0]["settings"]["servers"][0]["address"]
            .as_str()
            .unwrap_or_default()
            .to_string()
    }

    #[cfg(not(target_os = "macos"))]
    #[tokio::test]
    async fn service_tun_switch_installs_new_routes_before_xray_and_prunes_after() {
        use std::sync::{Arc, Mutex};

        let dir = setup_fake_session_dir();
        let mut session = Session::new(dir.path());
        let events: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let xray_events = events.clone();
        session.xray.set_fake_start(move |cfg| {
            xray_events
                .lock()
                .unwrap()
                .push(format!("xray:{}", xray_server_ip(cfg)));
            Ok(())
        });

        let (tx, _) = mpsc::unbounded_channel();
        let svc_events = events.clone();
        session
            .start_with_service(service_tun_request("192.0.2.1"), tx.clone(), async |req| {
                if let ServiceRequest::StartTun { bypass_ips, .. } = req {
                    svc_events
                        .lock()
                        .unwrap()
                        .push(format!("start:{bypass_ips:?}"));
                }
                Ok(ServiceResponse {
                    ok: true,
                    tun_running: true,
                    message: "ok".into(),
                    logs: vec![],
                })
            })
            .await
            .unwrap();
        events.lock().unwrap().clear();

        let svc_events = events.clone();
        session
            .start_with_service(service_tun_request("192.0.2.2"), tx, async |req| {
                if let ServiceRequest::UpdateBypassRoutes { bypass_ips, .. } = req {
                    let ips: Vec<String> = bypass_ips.iter().map(ToString::to_string).collect();
                    svc_events.lock().unwrap().push(format!("routes:{ips:?}"));
                }
                Ok(ServiceResponse {
                    ok: true,
                    tun_running: true,
                    message: "ok".into(),
                    logs: vec![],
                })
            })
            .await
            .unwrap();

        assert_eq!(
            *events.lock().unwrap(),
            vec![
                r#"routes:["192.0.2.1", "192.0.2.2"]"#,
                "xray:192.0.2.2",
                r#"routes:["192.0.2.2"]"#,
            ]
        );
        assert!(session.is_preserved());
    }

    #[cfg(not(target_os = "macos"))]
    #[tokio::test]
    async fn service_tun_lost_after_switch_fails_and_is_not_preserved() {
        let dir = setup_fake_session_dir();
        let mut session = Session::new(dir.path());
        session.xray.set_fake_start(|_| Ok(()));

        let (tx, _) = mpsc::unbounded_channel();
        session
            .start_with_service(service_tun_request("192.0.2.1"), tx.clone(), async |_| {
                Ok(ServiceResponse {
                    ok: true,
                    tun_running: true,
                    message: "ok".into(),
                    logs: vec![],
                })
            })
            .await
            .unwrap();

        let mut update_calls = 0usize;
        let err = session
            .start_with_service(service_tun_request("192.0.2.2"), tx, async |req| {
                assert!(matches!(req, ServiceRequest::UpdateBypassRoutes { .. }));
                update_calls += 1;
                if update_calls == 1 {
                    Ok(ServiceResponse {
                        ok: true,
                        tun_running: true,
                        message: "ok".into(),
                        logs: vec![],
                    })
                } else {
                    Ok(ServiceResponse {
                        ok: false,
                        tun_running: false,
                        message: "adapter gone".into(),
                        logs: vec![],
                    })
                }
            })
            .await
            .unwrap_err();
        assert!(err.to_string().contains("TUN adapter stopped"));
        assert!(!session.is_preserved());
        assert!(session.active.is_none());
    }

    #[cfg(not(target_os = "macos"))]
    #[tokio::test]
    async fn rollback_restores_previous_xray_and_routes_when_new_xray_fails() {
        let dir = setup_fake_session_dir();
        let mut session = Session::new(dir.path());
        session.xray.set_fake_start(|cfg| {
            if xray_server_ip(cfg) == "192.0.2.2" {
                bail!("new xray failed");
            }
            Ok(())
        });

        let (tx, _) = mpsc::unbounded_channel();
        session
            .start_with_service(service_tun_request("192.0.2.1"), tx.clone(), async |_| {
                Ok(ServiceResponse {
                    ok: true,
                    tun_running: true,
                    message: "ok".into(),
                    logs: vec![],
                })
            })
            .await
            .unwrap();

        let mut route_updates = Vec::new();
        let err = session
            .start_with_service(service_tun_request("192.0.2.2"), tx, async |req| {
                if let ServiceRequest::UpdateBypassRoutes { bypass_ips, .. } = req {
                    route_updates.push(
                        bypass_ips
                            .iter()
                            .map(ToString::to_string)
                            .collect::<Vec<_>>(),
                    );
                }
                Ok(ServiceResponse {
                    ok: true,
                    tun_running: true,
                    message: "ok".into(),
                    logs: vec![],
                })
            })
            .await
            .unwrap_err();

        assert!(err.to_string().contains("new xray failed"));
        assert_eq!(
            route_updates,
            vec![
                vec!["192.0.2.1".to_string(), "192.0.2.2".to_string()],
                vec!["192.0.2.1".to_string()],
            ]
        );
        assert!(session.is_preserved());
        assert_eq!(session.active.as_ref().unwrap().ips, vec!["192.0.2.1"]);
    }

    #[cfg(not(target_os = "macos"))]
    #[tokio::test]
    async fn rollback_fails_and_cleans_up_if_tun_is_lost_during_rollback() {
        let dir = setup_fake_session_dir();
        let mut session = Session::new(dir.path());
        session.xray.set_fake_start(|cfg| {
            if xray_server_ip(cfg) == "192.0.2.2" {
                bail!("new xray failed");
            }
            Ok(())
        });

        let (tx, _) = mpsc::unbounded_channel();
        session
            .start_with_service(service_tun_request("192.0.2.1"), tx.clone(), async |_| {
                Ok(ServiceResponse {
                    ok: true,
                    tun_running: true,
                    message: "ok".into(),
                    logs: vec![],
                })
            })
            .await
            .unwrap();

        let mut update_calls = 0usize;
        let err = session
            .start_with_service(service_tun_request("192.0.2.2"), tx, async |req| {
                match req {
                    ServiceRequest::UpdateBypassRoutes { .. } => {
                        update_calls += 1;
                        if update_calls == 1 {
                            Ok(ServiceResponse {
                                ok: true,
                                tun_running: true,
                                message: "ok".into(),
                                logs: vec![],
                            })
                        } else {
                            Ok(ServiceResponse {
                                ok: false,
                                tun_running: false,
                                message: "adapter lost".into(),
                                logs: vec![],
                            })
                        }
                    }
                    _ => Ok(ServiceResponse {
                        ok: true,
                        tun_running: false,
                        message: "stopped".into(),
                        logs: vec![],
                    }),
                }
            })
            .await
            .unwrap_err();

        assert!(err.to_string().contains("Rollback failed"));
        assert!(!session.is_preserved());
        assert!(!session.xray.is_running());
        assert!(session.active.is_none());
    }

    #[cfg(not(target_os = "macos"))]
    #[tokio::test]
    async fn first_tun_start_failure_is_not_preserved() {
        let dir = setup_fake_session_dir();
        let mut session = Session::new(dir.path());
        session.xray.set_fake_start(|_| Ok(()));

        let (tx, _) = mpsc::unbounded_channel();
        let err = session
            .start_with_service(service_tun_request("192.0.2.1"), tx, async |req| {
                assert!(matches!(req, ServiceRequest::StartTun { .. }));
                Ok(ServiceResponse {
                    ok: false,
                    tun_running: false,
                    message: "wintun init failed".into(),
                    logs: vec![],
                })
            })
            .await
            .unwrap_err();

        assert!(err.to_string().contains("wintun init failed"));
        assert!(!session.is_preserved());
        assert!(session.active.is_none());
    }

    #[cfg(not(target_os = "macos"))]
    #[tokio::test]
    async fn service_offline_before_switch_is_not_preserved() {
        let dir = setup_fake_session_dir();
        let mut session = Session::new(dir.path());
        session.xray.set_fake_start(|_| Ok(()));
        let (tx, _) = mpsc::unbounded_channel();
        session
            .start_with_service(service_tun_request("192.0.2.1"), tx.clone(), async |_| {
                Ok(ServiceResponse {
                    ok: true,
                    tun_running: true,
                    message: "ok".into(),
                    logs: vec![],
                })
            })
            .await
            .unwrap();

        let err = session
            .start_with_service(service_tun_request("192.0.2.2"), tx, async |_| {
                bail!("service offline")
            })
            .await
            .unwrap_err();
        assert!(err.to_string().contains("service offline"));
        assert!(!session.is_preserved());
        assert!(session.active.is_none());
    }

    #[cfg(not(target_os = "macos"))]
    #[tokio::test]
    async fn adapter_lost_during_route_undo_is_not_preserved() {
        let dir = setup_fake_session_dir();
        let mut session = Session::new(dir.path());
        session.xray.set_fake_start(|_| Ok(()));
        let (tx, _) = mpsc::unbounded_channel();
        session
            .start_with_service(service_tun_request("192.0.2.1"), tx.clone(), async |_| {
                Ok(ServiceResponse {
                    ok: true,
                    tun_running: true,
                    message: "ok".into(),
                    logs: vec![],
                })
            })
            .await
            .unwrap();

        let mut calls = 0usize;
        session
            .start_with_service(service_tun_request("192.0.2.2"), tx, async |_| {
                calls += 1;
                Ok(ServiceResponse {
                    ok: false,
                    tun_running: calls == 1,
                    message: "route failure".into(),
                    logs: vec![],
                })
            })
            .await
            .unwrap_err();
        assert_eq!(calls, 2);
        assert!(!session.is_preserved());
        assert!(session.active.is_none());
    }

    #[cfg(not(target_os = "macos"))]
    #[tokio::test]
    async fn lost_final_service_reply_keeps_owner_so_stop_sends_stop_tun() {
        let dir = setup_fake_session_dir();
        let mut session = Session::new(dir.path());
        session.xray.set_fake_start(|_| Ok(()));
        let (tx, _) = mpsc::unbounded_channel();
        session
            .start_with_service(service_tun_request("192.0.2.1"), tx.clone(), async |_| {
                Ok(ServiceResponse {
                    ok: true,
                    tun_running: true,
                    message: "ok".into(),
                    logs: vec![],
                })
            })
            .await
            .unwrap();

        let mut updates = 0usize;
        let mut stop_tun_sent = false;
        let mut svc = async |req| {
            if matches!(req, ServiceRequest::StopTun) {
                stop_tun_sent = true;
                return Ok(ServiceResponse {
                    ok: true,
                    tun_running: false,
                    message: "stopped".into(),
                    logs: vec![],
                });
            }
            updates += 1;
            if updates == 2 {
                bail!("lost final reply");
            }
            Ok(ServiceResponse {
                ok: true,
                tun_running: true,
                message: "ok".into(),
                logs: vec![],
            })
        };

        session
            .start_with_service(service_tun_request("192.0.2.2"), tx, &mut svc)
            .await
            .unwrap_err();
        assert!(!session.is_preserved());
        session.stop_with_service(&mut svc).await.unwrap();
        assert!(!session.xray.is_running());
        assert!(stop_tun_sent, "cleanup completed without StopTun");
    }

    #[cfg(not(target_os = "macos"))]
    #[tokio::test]
    async fn local_tun_exit_during_route_prune_fails_switch() {
        let dir = setup_fake_session_dir();
        let mut session = Session::new(dir.path());
        session.xray.set_fake_start(|_| Ok(()));
        session.tun.enable_fake_mode();
        let (tx, _) = mpsc::unbounded_channel();

        let mut first = service_tun_request("192.0.2.1");
        first.use_service = false;
        let mut second = service_tun_request("192.0.2.2");
        second.use_service = false;

        session
            .start_with_service(first, tx.clone(), async |_| unreachable!())
            .await
            .unwrap();
        session.tun.exit_on_prune = true;

        let result = session
            .start_with_service(second, tx, async |_| unreachable!())
            .await;
        assert!(!session.tun.is_running());
        assert!(result.is_err());
        assert!(!session.is_preserved());
        assert!(session.active.is_none());
    }

    #[test]
    fn allow_domains_split_dns_routes_direct_to_router_and_lists_to_proxy() {
        let settings = AppSettings {
            routing_mode: RoutingMode::AllowDomains,
            ..Default::default()
        };
        let node = crate::parser::parse_single_uri("trojan://test@vpn.example:443").unwrap();
        let lists = crate::routing_lists::AllowDomainsRules {
            domains: vec!["domain:gemini.google.com".into()],
            ips: vec![],
        };
        let mut config = generate_xray_config_with_lists(&node, &settings, Some(&lists));

        configure_allow_domains_split_dns(
            &mut config,
            "vpn.example",
            Some("192.0.2.10"),
            &lists.domains,
            "192.168.1.1",
        );

        assert_eq!(config["dns"]["tag"], "dns-internal");
        assert_eq!(config["dns"]["hosts"]["vpn.example"], "192.0.2.10");
        assert_eq!(config["dns"]["servers"][0]["address"], "1.1.1.1");
        assert_eq!(
            config["dns"]["servers"][0]["domains"][0],
            "domain:gemini.google.com"
        );
        assert_eq!(config["dns"]["servers"][1], "192.168.1.1");

        let direct = config["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|ob| ob["tag"] == "direct")
            .unwrap();
        assert_eq!(direct["settings"]["domainStrategy"], "UseIP");
        assert!(
            config["outbounds"]
                .as_array()
                .unwrap()
                .iter()
                .any(|ob| ob["tag"] == "dns-out" && ob["protocol"] == "dns")
        );

        let rules = config["routing"]["rules"].as_array().unwrap();
        assert_eq!(rules[0]["outboundTag"], "api");
        assert_eq!(rules[1]["inboundTag"][0], "socks-in");
        assert_eq!(rules[1]["port"], "53");
        assert_eq!(rules[1]["outboundTag"], "dns-out");
        assert_eq!(rules[2]["inboundTag"][0], "dns-internal");
        assert_eq!(rules[2]["ip"][0], "1.1.1.1");
        assert_eq!(rules[2]["outboundTag"], "proxy");
        assert_eq!(rules[3]["inboundTag"][0], "dns-internal");
        assert_eq!(rules[3]["outboundTag"], "direct");
    }

    #[cfg(not(target_os = "macos"))]
    #[tokio::test]
    async fn explicit_service_tun_exit_still_sends_stop_tun_for_cleanup() {
        let dir = setup_fake_session_dir();
        let mut session = Session::new(dir.path());
        session.xray.set_fake_start(|_| Ok(()));
        let (tx, _) = mpsc::unbounded_channel();
        session
            .start_with_service(service_tun_request("192.0.2.1"), tx.clone(), async |_| {
                Ok(ServiceResponse {
                    ok: true,
                    tun_running: true,
                    message: "ok".into(),
                    logs: vec![],
                })
            })
            .await
            .unwrap();

        let mut calls = 0usize;
        let mut stop_tun_sent = false;
        let mut svc = async |req| match req {
            ServiceRequest::StopTun => {
                stop_tun_sent = true;
                Ok(ServiceResponse {
                    ok: true,
                    tun_running: false,
                    message: "stopped".into(),
                    logs: vec![],
                })
            }
            ServiceRequest::UpdateBypassRoutes { .. } => {
                calls += 1;
                Ok(ServiceResponse {
                    ok: true,
                    tun_running: calls == 1,
                    message: "ok".into(),
                    logs: vec![],
                })
            }
            _ => unreachable!(),
        };

        session
            .start_with_service(service_tun_request("192.0.2.2"), tx, &mut svc)
            .await
            .unwrap_err();
        assert!(!session.is_preserved());
        session.stop_with_service(&mut svc).await.unwrap();
        assert_eq!(calls, 2);
        assert!(stop_tun_sent);
    }

    #[cfg(not(target_os = "macos"))]
    #[tokio::test]
    async fn service_prune_failure_fails_switch_instead_of_leaving_stale_route() {
        let dir = setup_fake_session_dir();
        let mut session = Session::new(dir.path());
        session.xray.set_fake_start(|_| Ok(()));
        let (tx, _) = mpsc::unbounded_channel();
        session
            .start_with_service(service_tun_request("192.0.2.1"), tx.clone(), async |_| {
                Ok(ServiceResponse {
                    ok: true,
                    tun_running: true,
                    message: "ok".into(),
                    logs: vec![],
                })
            })
            .await
            .unwrap();

        let mut svc = async |req| match req {
            ServiceRequest::UpdateBypassRoutes { bypass_ips, .. } => {
                if bypass_ips.len() == 1 && bypass_ips[0].to_string() == "192.0.2.2" {
                    return Ok(ServiceResponse {
                        ok: false,
                        tun_running: true,
                        message: "route delete failed".into(),
                        logs: vec![],
                    });
                }
                Ok(ServiceResponse {
                    ok: true,
                    tun_running: true,
                    message: "ok".into(),
                    logs: vec![],
                })
            }
            ServiceRequest::StopTun => Ok(ServiceResponse {
                ok: true,
                tun_running: false,
                message: "stopped".into(),
                logs: vec![],
            }),
            _ => unreachable!(),
        };

        let err = session
            .start_with_service(service_tun_request("192.0.2.2"), tx, &mut svc)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("Failed to remove old bypass routes"));
        assert!(!session.is_preserved());
        assert!(session.active.is_none());
    }
}
