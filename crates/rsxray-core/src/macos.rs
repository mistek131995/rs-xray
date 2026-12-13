use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::{
    ffi::{CStr, CString, c_char},
    path::Path,
};

unsafe extern "C" {
    fn rs_network(
        action: *const c_char,
        arguments: *const c_char,
        output: *mut c_char,
        size: usize,
    ) -> bool;
    fn rs_dispatch_main() -> !;
}

// NetworkExtension delivers callbacks on the main queue. The worker's Rust
// command loop runs on its own thread, so it can wait for completion.
pub fn worker_main() -> ! {
    std::thread::spawn(|| {
        let result = std::panic::catch_unwind(crate::connection::run_worker);
        let status = match result {
            Ok(Ok(())) => 0,
            Ok(Err(e)) => {
                eprintln!("[RsXray] {e:#}");
                1
            }
            Err(_) => 1,
        };
        std::process::exit(status)
    });
    unsafe { rs_dispatch_main() }
}

fn call(action: &str, args: Value) -> Result<String> {
    let action = CString::new(action)?;
    let input = CString::new(serde_json::to_vec(&args)?)?;
    let mut out = [0 as c_char; 4096];
    // Both strings are live for this synchronous call. The bridge copies
    // asynchronous inputs and always NUL-terminates the caller-owned buffer.
    let ok = unsafe { rs_network(action.as_ptr(), input.as_ptr(), out.as_mut_ptr(), out.len()) };
    let result = unsafe { CStr::from_ptr(out.as_ptr()) }
        .to_string_lossy()
        .into_owned();
    ensure!(ok, "{result}");
    Ok(result)
}

pub fn primary_name() -> String {
    use std::sync::Mutex;
    use std::time::{Duration, Instant};
    static LAST: Mutex<Option<(Instant, String)>> = Mutex::new(None);
    let mut last = LAST.lock().unwrap();
    if let Some((when, name)) = last.as_ref() {
        if when.elapsed() < Duration::from_secs(2) {
            return name.clone();
        }
    }
    let name = call("name", json!({})).unwrap_or_else(|err| err.to_string());
    *last = Some((Instant::now(), name.clone()));
    name
}
pub(crate) fn interface() -> Result<String> {
    call("interface", json!({}))
}
fn journal(dir: &Path) -> std::path::PathBuf {
    dir.join("macos-proxy.plist")
}
pub fn recovery_pending(dir: &Path) -> bool {
    journal(dir).exists()
}

pub(crate) fn enable(dir: &Path, port: u16) -> Result<()> {
    ensure!(port != 0, "Invalid proxy port");
    ensure!(
        !journal(dir).try_exists()?,
        "Restore the previous system proxy settings first"
    );
    let result = call("enable", json!({"file":journal(dir),"port":port}));
    if let Err(error) = result {
        restore(dir).context(format!("Proxy activation failed: {error}"))?;
        return Err(error);
    }
    Ok(())
}
pub(crate) fn restore(dir: &Path) -> Result<()> {
    if journal(dir).try_exists()? {
        call("restore", json!({"file":journal(dir)}))?;
    }
    Ok(())
}
pub(crate) fn check_proxy(dir: &Path) -> Result<()> {
    call("check", json!({"file":journal(dir)}))?;
    Ok(())
}
pub(crate) fn start_tunnel(
    port: u16,
    endpoint: &str,
    interface: &str,
    secret: &str,
    probe_port: u16,
) -> Result<()> {
    call(
        "start",
        json!({"port":port,"endpoint":endpoint,"interface":interface,"secret":secret,"probePort":probe_port}),
    )?;
    Ok(())
}
pub(crate) fn stop_tunnel() -> Result<()> {
    call("stop", json!({})).map(drop)
}
pub(crate) fn check_tunnel() -> Result<()> {
    call("heartbeat", json!({})).map(drop)
}

#[test]
fn native_proxy_transaction_tests() {
    call("selftest", json!({})).unwrap();
}
