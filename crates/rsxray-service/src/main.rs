#[cfg(windows)]
mod win_service {
    use std::ffi::OsString;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::Duration;

    use rsxray_core::service_client::{SERVICE_ADDR, SERVICE_NAME, ServiceRequest, ServiceResponse};
    use rsxray_core::tun::TunManager;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::{Mutex, mpsc, oneshot};
    use windows_service::service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
    use windows_service::define_windows_service;

    define_windows_service!(ffi_service_main, service_main);

    pub fn run_dispatcher() -> windows_service::Result<()> {
        windows_service::service_dispatcher::start(SERVICE_NAME, ffi_service_main)
    }

    fn service_main(_arguments: Vec<OsString>) {
        if let Err(_e) = run_service_impl() {}
    }

    fn run_service_impl() -> anyhow::Result<()> {
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let shutdown_tx = Arc::new(std::sync::Mutex::new(Some(shutdown_tx)));

        let status_handle =
            service_control_handler::register(SERVICE_NAME, move |control_event| {
                match control_event {
                    ServiceControl::Stop | ServiceControl::Shutdown => {
                        if let Ok(mut guard) = shutdown_tx.lock() {
                            if let Some(tx) = guard.take() {
                                let _ = tx.send(());
                            }
                        }
                        ServiceControlHandlerResult::NoError
                    }
                    ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
                    _ => ServiceControlHandlerResult::NotImplemented,
                }
            })?;

        status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Running,
            controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        })?;

        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()?;

        rt.block_on(async move {
            run_server(shutdown_rx).await;
        });

        let _ = status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Stopped,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        });

        Ok(())
    }

    struct ActiveTun {
        tun: TunManager,
        socks_port: u16,
    }

    pub async fn run_server(mut shutdown_rx: oneshot::Receiver<()>) {
        let listener = match TcpListener::bind(SERVICE_ADDR).await {
            Ok(l) => l,
            Err(_) => return,
        };
        let tun_state: Arc<Mutex<Option<ActiveTun>>> = Arc::new(Mutex::new(None));

        loop {
            tokio::select! {
                _ = &mut shutdown_rx => {
                    let mut guard = tun_state.lock().await;
                    if let Some(mut active) = guard.take() {
                        let _ = active.tun.stop().await;
                    }
                    break;
                }
                accept_res = listener.accept() => {
                    if let Ok((stream, _)) = accept_res {
                        let state = tun_state.clone();
                        tokio::spawn(async move {
                            handle_client(stream, state).await;
                        });
                    }
                }
            }
        }
    }

    async fn handle_client(stream: TcpStream, tun_state: Arc<Mutex<Option<ActiveTun>>>) {
        let (reader, mut writer) = stream.into_split();
        let mut line = String::new();
        let mut buf_reader = BufReader::new(reader);
        if buf_reader.read_line(&mut line).await.is_err() {
            return;
        }

        let resp = match serde_json::from_str::<ServiceRequest>(line.trim()) {
            Ok(ServiceRequest::Ping) => {
                let mut guard = tun_state.lock().await;
                let running = guard.as_mut().is_some_and(|t| t.tun.is_running());
                ServiceResponse {
                    ok: true,
                    message: "pong".to_string(),
                    tun_running: running,
                    logs: Vec::new(),
                }
            }
            Ok(ServiceRequest::Status) => {
                let mut guard = tun_state.lock().await;
                let running = guard.as_mut().is_some_and(|t| t.tun.is_running());
                ServiceResponse {
                    ok: true,
                    message: if running { "running" } else { "idle" }.to_string(),
                    tun_running: running,
                    logs: Vec::new(),
                }
            }
            Ok(ServiceRequest::StartTun {
                data_dir,
                socks_port,
                bypass_ips,
            }) => {
                let (log_tx, mut log_rx) = mpsc::unbounded_channel();
                let mut guard = tun_state.lock().await;
                if let Some(prev) = guard.as_mut() {
                    if let Err(e) = prev.tun.stop().await {
                        let running = prev.tun.is_running();
                        let resp = ServiceResponse {
                            ok: false,
                            message: format!("{e:#}"),
                            tun_running: running,
                            logs: Vec::new(),
                        };
                        if let Ok(mut json) = serde_json::to_string(&resp) {
                            json.push('\n');
                            let _ = writer.write_all(json.as_bytes()).await;
                            let _ = writer.flush().await;
                        }
                        return;
                    }
                    *guard = None;
                }
                let mut tun = TunManager::new(&PathBuf::from(&data_dir));
                let res = tun.start(bypass_ips, socks_port, log_tx).await;
                let mut logs = Vec::new();
                while let Ok(msg) = log_rx.try_recv() {
                    logs.push(msg);
                }
                match res {
                    Ok(()) => {
                        *guard = Some(ActiveTun { tun, socks_port });
                        ServiceResponse {
                            ok: true,
                            message: "TUN started".to_string(),
                            tun_running: true,
                            logs,
                        }
                    }
                    Err(e) => {
                        let _ = tun.stop().await;
                        ServiceResponse {
                            ok: false,
                            message: format!("{e:#}"),
                            tun_running: false,
                            logs,
                        }
                    }
                }
            }
            Ok(ServiceRequest::UpdateBypassRoutes { socks_port, bypass_ips }) => {
                let mut guard = tun_state.lock().await;
                let active = guard.as_mut().filter(|t| t.socks_port == socks_port);
                if let Some(active) = active && active.tun.is_running() {
                    let ips = bypass_ips.iter().map(ToString::to_string).collect::<Vec<_>>();
                    let result = active.tun.update_bypass_routes(&ips).await;
                    ServiceResponse {
                        ok: result.is_ok(),
                        message: match result {
                            Ok(()) => "TUN routes updated".to_string(),
                            Err(e) => format!("{e:#}"),
                        },
                        tun_running: active.tun.is_running(),
                        logs: Vec::new(),
                    }
                } else {
                    ServiceResponse {
                        ok: false,
                        message: "No matching TUN adapter".to_string(),
                        tun_running: false,
                        logs: Vec::new(),
                    }
                }
            }
            Ok(ServiceRequest::StopTun) => {
                let mut guard = tun_state.lock().await;
                let res = if let Some(active) = guard.as_mut() {
                    active.tun.stop().await
                } else {
                    Ok(())
                };
                match res {
                    Ok(()) => {
                        *guard = None;
                        ServiceResponse {
                            ok: true,
                            message: "TUN stopped".to_string(),
                            tun_running: false,
                            logs: Vec::new(),
                        }
                    }
                    Err(e) => {
                        let running = guard.as_mut().is_some_and(|t| t.tun.is_running());
                        ServiceResponse {
                            ok: false,
                            message: format!("{e:#}"),
                            tun_running: running,
                            logs: Vec::new(),
                        }
                    }
                }
            }
            Err(e) => ServiceResponse {
                ok: false,
                message: format!("Invalid request: {e}"),
                tun_running: false,
                logs: Vec::new(),
            },
        };

        if let Ok(mut json) = serde_json::to_string(&resp) {
            json.push('\n');
            let _ = writer.write_all(json.as_bytes()).await;
            let _ = writer.flush().await;
        }
    }
}

fn main() {
    #[cfg(windows)]
    {
        if std::env::args().any(|a| a == "--console") {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .expect("Failed to build runtime");
            let (_tx, rx) = tokio::sync::oneshot::channel();
            rt.block_on(win_service::run_server(rx));
            return;
        }
        let _ = win_service::run_dispatcher();
    }
}
