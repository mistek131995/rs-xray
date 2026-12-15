use super::*;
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

pub(super) async fn serve(
    session: &mut Session,
    input: impl AsyncBufRead + Unpin,
    mut output: impl Write,
    logs: UnboundedSender<String>,
) -> Result<()> {
    let result = async {
        let mut lines = input.lines();

        let mut monitor = HealthMonitor::default();
        let mut health = tokio::time::interval(std::time::Duration::from_secs(2));
        health.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            let line = tokio::select! {
                error=session.xray.wait_for_exit()=>return Err(error),
                line=lines.next_line()=>line?,
                _=health.tick()=>{
                    monitor.check(session,&logs,send_request).await?;
                    continue;
                }
            };
            let Some(line) = line else { break };
            // Drop any in-flight TCP probe before changing bypass routes.
            monitor = HealthMonitor::default();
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
