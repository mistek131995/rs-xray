use super::*;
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

#[derive(Default)]
pub struct ConnectionManager {
    worker: Option<Child>,
    active: Option<ConfirmedSession>,
}

// A worker may outlive its connection while network cleanup is pending.
struct ConfirmedSession {
    revision: Option<uuid::Uuid>,
}

impl ConnectionManager {
    /// Reap a finished worker without blocking the UI or starting another process.
    pub fn worker_exited(&mut self) -> Result<bool> {
        if let Some(worker) = &mut self.worker {
            if worker.try_wait()?.is_none() {
                return Ok(false);
            }
            self.worker = None;
            self.active = None;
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
                session_preserved: self.active.is_some(),
            });
        }
        if settings.routing_mode == RoutingMode::AllowDomains
            && !snapshot.as_ref().is_some_and(|s| s.matches(&settings))
        {
            return Err(ConnectError {
                message: "Routing rules are not ready".into(),
                session_preserved: self.active.is_some(),
            });
        }
        let revision = snapshot.as_ref().map(|s| s.id());
        let routes = snapshot.map(|s| {
            if self.active.as_ref().and_then(|a| a.revision) == Some(s.id()) {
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
                    self.active = None;
                    return Err(ConnectError {
                        message: format!("{err:#}"),
                        session_preserved: false,
                    });
                }
            }
        }
        let error = match self.request(Some(request)).await {
            Ok(Ok(())) => {
                self.active = Some(ConfirmedSession { revision });
                return Ok(());
            }
            Ok(Err(err)) if err.session_preserved && self.active.is_some() => {
                return Err(ConnectError {
                    message: err.message,
                    session_preserved: true,
                });
            }
            Ok(Err(err)) => anyhow::Error::msg(err.message),
            Err(error) => error,
        };
        let error = match self.disconnect().await {
            Ok(()) => error,
            Err(cleanup) => error.context(format!("Session cleanup failed: {cleanup:#}")),
        };
        Err(ConnectError {
            message: format!("{error:#}"),
            session_preserved: false,
        })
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
        self.active = None;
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
        result
    }
}
