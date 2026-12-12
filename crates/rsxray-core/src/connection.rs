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

#[derive(Default)]
pub struct ConnectionManager {
    worker: Option<Child>,
    sent_routes: Option<uuid::Uuid>,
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
        }
        Ok(true)
    }

    /// Fallback if both processes stopped, e.g. a power loss.
    pub fn recover(dir: &Path) -> Result<()> {
        let _lock = session_lock(dir)?;
        sysproxy::restore(dir)
    }

    pub async fn connect(
        &mut self,
        node: ProxyNode,
        settings: AppSettings,
        core: InstalledCore,
        use_service: bool,
        logs: UnboundedSender<String>,
        snapshot: Option<Arc<RoutingSnapshot>>,
    ) -> Result<()> {
        if settings.routing_mode == RoutingMode::AllowDomains
            && !snapshot.as_ref().is_some_and(|s| s.matches(&settings))
        {
            bail!("Routing rules are not ready");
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
            self.worker = Some(child);
        }
        self.sent_routes = None;
        if let Err(error) = self.request(Some(request)).await {
            if let Err(cleanup) = self.disconnect().await {
                return Err(error.context(format!("Session cleanup failed: {cleanup:#}")));
            }
            return Err(error);
        }
        self.sent_routes = revision;
        Ok(())
    }

    async fn request(&mut self, start: Option<Start>) -> Result<()> {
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
        serde_json::from_str::<Result<(), String>>(&response)?.map_err(anyhow::Error::msg)
    }

    pub async fn disconnect(&mut self) -> Result<()> {
        if self.worker.is_none() {
            return Ok(());
        }
        let result = self.request(None).await;
        if let Some(child) = self.worker.as_mut() {
            if result.is_err() && child.try_wait()?.is_none() {
                // Keep the session alive for an explicit retry if restoration failed.
                return result;
            }
            drop(child.stdin.take());
            child.wait().await?;
        }
        self.worker = None;
        result
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Owner {
    Idle,
    LocalOnly,
    Proxy,
    LocalTun(u16),
    ServiceTun(u16),
}

impl Owner {
    fn for_start(settings: &AppSettings, use_service: bool) -> Self {
        match settings.connection_mode {
            ConnectionMode::SystemProxy => Self::Proxy,
            ConnectionMode::LocalOnly => Self::LocalOnly,
            ConnectionMode::Tun if use_service => Self::ServiceTun(settings.socks_port),
            ConnectionMode::Tun => Self::LocalTun(settings.socks_port),
        }
    }
}

struct Session {
    dir: PathBuf,
    owner: Owner,
    xray: CoreManager,
    tun: TunManager,
    routes: Option<Arc<RoutingSnapshot>>,
}

impl Session {
    fn new(dir: &Path) -> Self {
        Self {
            dir: dir.to_owned(),
            owner: Owner::Idle,
            xray: CoreManager::new(dir),
            tun: TunManager::new(dir),
            routes: None,
        }
    }

    async fn stop(&mut self) -> Result<()> {
        // A failed network cleanup must never leave the child process running.
        // Keep the owner until cleanup succeeds so the next stop can retry it.
        self.xray.stop().await;
        match self.owner {
            Owner::Idle => return Ok(()),
            Owner::LocalOnly => {}
            Owner::Proxy => sysproxy::restore(&self.dir)?,
            Owner::LocalTun(_) => self.tun.stop().await,
            Owner::ServiceTun(_) => {
                let response = send_request(ServiceRequest::StopTun).await?;
                if !response.ok || response.tun_running {
                    bail!("{}", response.message);
                }
            }
        }
        self.owner = Owner::Idle;
        Ok(())
    }

    async fn start(&mut self, request: Start, logs: UnboundedSender<String>) -> Result<()> {
        let Start {
            node,
            settings,
            version,
            use_service,
            routes,
        } = request;
        let next = Owner::for_start(&settings, use_service);
        let core = self
            .xray
            .list_installed_versions()?
            .into_iter()
            .find(|item| item.version == version)
            .context("Requested core is no longer installed")?;
        resolve_routes(&settings, routes, &mut self.routes)?;
        let rules = self.routes.as_ref().map(|s| s.rules());
        let mut config = generate_xray_config_with_lists(&node, &settings, rules);
        let ips = tun::resolve_ipv4(&node.server).await;
        if settings.connection_mode == ConnectionMode::Tun {
            if ips.is_empty() {
                bail!("No IPv4 addresses resolved for VPN server");
            }
            if let Some(iface) = tun::detect_default_interface_name().await {
                if let Some(outbounds) = config["outbounds"].as_array_mut() {
                    for ob in outbounds.iter_mut().filter(|ob| ob["tag"] == "direct") {
                        ob["streamSettings"] = serde_json::json!({"sockopt":{"interface":iface}});
                    }
                }
                let _ = logs.send(format!("[TUN] Direct outbound bound to interface: {iface}"));
            }
        }
        if let Some(ip) = ips.first() {
            config["dns"] =
                serde_json::json!({"hosts":{(node.server):ip},"servers":["1.1.1.1","8.8.8.8"]});
            let proxy = &mut config["outbounds"][0]["settings"];
            for key in ["vnext", "servers"] {
                if let Some(server) = proxy.get_mut(key).and_then(|v| v.get_mut(0)) {
                    server["address"] = serde_json::json!(ip);
                }
            }
        }

        let keep_tun = self.owner == next
            && match next {
                Owner::LocalTun(_) => self.tun.is_running(),
                Owner::ServiceTun(_) => true,
                _ => false,
            };
        if !keep_tun {
            self.stop().await?;
        }
        self.xray
            .start(
                Path::new(&core.binary_path),
                &config,
                settings.socks_port,
                settings.http_port,
                logs.clone(),
            )
            .await?;
        if !keep_tun {
            self.owner = Owner::LocalOnly;
        }
        if !keep_tun && settings.connection_mode == ConnectionMode::Tun {
            tokio::select! {
                error = self.xray.wait_for_exit() => return Err(error),
                result = self.tun.ensure_installed(Some(settings.http_port), &logs) => result?,
            }
        }
        self.owner = next;
        match next {
            Owner::LocalOnly => {}
            Owner::Proxy => sysproxy::enable(&self.dir, settings.http_port)?,
            Owner::LocalTun(_) if keep_tun => self.tun.update_bypass_routes(&ips).await?,
            Owner::LocalTun(port) => self.tun.start(ips, port, logs).await?,
            Owner::ServiceTun(port) => {
                let response =
                    configure_service_tun(&self.dir, port, ips, keep_tun, send_request).await?;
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
            bail!("Xray exited while configuring the network");
        }
        Ok(())
    }
}

async fn configure_service_tun(
    dir: &Path,
    socks_port: u16,
    ips: Vec<String>,
    reuse: bool,
    mut send: impl AsyncFnMut(ServiceRequest) -> Result<ServiceResponse>,
) -> Result<ServiceResponse> {
    if reuse {
        let response = send(ServiceRequest::UpdateBypassRoutes {
            socks_port,
            bypass_ips: ips.iter().map(|ip| ip.parse()).collect::<Result<_, _>>()?,
        })
        .await?;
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
        loop {
            let line = tokio::select! {
                error = session.xray.wait_for_exit() => return Err(error),
                line = lines.next_line() => line?,
            };
            let Some(line) = line else { break };
            let request = serde_json::from_str::<Option<Start>>(&line)?;
            let response = match request {
                Some(start) => session.start(start, logs.clone()).await,
                None => session.stop().await,
            };
            let value = response.map_err(|err| format!("{err:#}"));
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

    #[test]
    fn service_availability_does_not_claim_other_modes() {
        let mut settings = AppSettings::default();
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
}
