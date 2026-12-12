use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

pub const SERVICE_ADDR: &str = "127.0.0.1:47821";
pub const SERVICE_NAME: &str = "RsXrayService";
pub const SERVICE_EXE_NAME: &str = "rsxray-service.exe";
pub const SERVICE_INSTALL_DIR: &str = r"C:\ProgramData\RsXray";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum ServiceRequest {
    Ping,
    StartTun {
        data_dir: String,
        socks_port: u16,
        bypass_ips: Vec<String>,
    },
    UpdateBypassRoutes {
        socks_port: u16,
        bypass_ips: Vec<std::net::Ipv4Addr>,
    },
    StopTun,
    Status,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceResponse {
    pub ok: bool,
    pub message: String,
    #[serde(default)]
    pub tun_running: bool,
    #[serde(default)]
    pub logs: Vec<String>,
}

pub async fn send_request(req: ServiceRequest) -> Result<ServiceResponse> {
    let stream = tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(SERVICE_ADDR))
        .await
        .context("Timed out connecting to RsXrayService")?
        .context("Failed to connect to RsXrayService")?;

    let (reader, mut writer) = stream.into_split();
    let mut payload = serde_json::to_string(&req)?;
    payload.push('\n');
    writer.write_all(payload.as_bytes()).await?;
    writer.flush().await?;

    let mut line = String::new();
    let mut buf_reader = BufReader::new(reader);
    tokio::time::timeout(Duration::from_secs(30), buf_reader.read_line(&mut line))
        .await
        .context("Timed out waiting for RsXrayService response")?
        .context("Failed reading RsXrayService response")?;

    let resp: ServiceResponse =
        serde_json::from_str(line.trim()).context("Invalid response from RsXrayService")?;
    Ok(resp)
}

pub async fn is_service_running() -> bool {
    let Ok(Ok(stream)) =
        tokio::time::timeout(Duration::from_millis(350), TcpStream::connect(SERVICE_ADDR)).await
    else {
        return false;
    };
    let (reader, mut writer) = stream.into_split();
    if writer.write_all(b"{\"cmd\":\"ping\"}\n").await.is_err() {
        return false;
    }
    let _ = writer.flush().await;
    let mut line = String::new();
    let mut buf_reader = BufReader::new(reader);
    if tokio::time::timeout(Duration::from_millis(500), buf_reader.read_line(&mut line))
        .await
        .is_err()
    {
        return false;
    }
    serde_json::from_str::<ServiceResponse>(line.trim())
        .map(|r| r.ok)
        .unwrap_or(false)
}

pub fn find_service_binary() -> Result<PathBuf> {
    let current_exe = std::env::current_exe().context("Cannot locate current executable")?;
    if let Some(dir) = current_exe.parent() {
        let sibling = dir.join(SERVICE_EXE_NAME);
        if sibling.exists() {
            return Ok(sibling);
        }
    }
    let installed = PathBuf::from(SERVICE_INSTALL_DIR).join(SERVICE_EXE_NAME);
    if installed.exists() {
        return Ok(installed);
    }
    bail!(
        "{SERVICE_EXE_NAME} not found next to rsxray.exe. Rebuild or extract the full release archive."
    )
}

#[cfg(windows)]
pub fn is_service_installed() -> bool {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x08000000;
    std::process::Command::new("sc.exe")
        .args(["query", SERVICE_NAME])
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[cfg(not(windows))]
pub fn is_service_installed() -> bool {
    false
}

#[cfg(windows)]
fn run_elevated_cmd(script_name: &str, script_body: &str) -> Result<()> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x08000000;

    let temp_dir = std::env::temp_dir();
    let cmd_path = temp_dir.join(script_name);
    let log_path = temp_dir.join(format!("{script_name}.log"));
    let _ = std::fs::remove_file(&log_path);
    std::fs::write(&cmd_path, script_body).context("Failed to write temporary installer script")?;

    let cmd_escaped = cmd_path.to_string_lossy().replace('\'', "''");
    let ps_cmd = format!(
        "$p = Start-Process -FilePath '{cmd_escaped}' -Verb RunAs -WindowStyle Hidden -Wait -PassThru; exit $p.ExitCode"
    );

    let output = std::process::Command::new("powershell")
        .args(["-NoProfile", "-Command", &ps_cmd])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .context("Failed to launch elevated helper")?;

    let _ = std::fs::remove_file(&cmd_path);

    if !output.status.success() {
        let log_text = std::fs::read_to_string(&log_path).unwrap_or_default();
        let _ = std::fs::remove_file(&log_path);
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let detail = if !log_text.trim().is_empty() {
            log_text.trim().to_string()
        } else if !stderr.is_empty() {
            stderr
        } else {
            format!("exit code {:?}", output.status.code())
        };
        bail!("Service operation failed: {detail}");
    }
    let _ = std::fs::remove_file(&log_path);
    Ok(())
}

#[cfg(windows)]
pub fn install_service_elevated() -> Result<()> {
    let src_exe = find_service_binary()?;
    let dest_dir = SERVICE_INSTALL_DIR;
    let dest_exe = format!(r"{dest_dir}\{SERVICE_EXE_NAME}");
    let log_path = std::env::temp_dir().join("rsxray-install-service.cmd.log");
    let log_str = log_path.to_string_lossy();
    let src_str = src_exe.to_string_lossy();

    let copy_line = if src_str.eq_ignore_ascii_case(&dest_exe) {
        String::new()
    } else {
        format!("copy /y \"{src_str}\" \"{dest_exe}\" >> \"{log_str}\" 2>&1 || exit /b 1\r\n")
    };

    let cmd_body = format!(
        "@echo off\r\n\
         mkdir \"{dest_dir}\" 2>nul\r\n\
         sc stop {SERVICE_NAME} >nul 2>&1\r\n\
         ping -n 2 127.0.0.1 >nul\r\n\
         {copy_line}\
         sc delete {SERVICE_NAME} >nul 2>&1\r\n\
         ping -n 2 127.0.0.1 >nul\r\n\
         sc create {SERVICE_NAME} binPath= \"\\\"{dest_exe}\\\"\" start= auto DisplayName= \"RsXray TUN Service\" >> \"{log_str}\" 2>&1 || exit /b 2\r\n\
         sc description {SERVICE_NAME} \"Manages RsXray TUN adapter and routing without UAC prompts.\" >nul 2>&1\r\n\
         sc start {SERVICE_NAME} >> \"{log_str}\" 2>&1 || exit /b 3\r\n"
    );

    run_elevated_cmd("rsxray-install-service.cmd", &cmd_body)
}

#[cfg(not(windows))]
pub fn install_service_elevated() -> Result<()> {
    bail!("Windows service is only supported on Windows")
}

#[cfg(windows)]
pub fn uninstall_service_elevated() -> Result<()> {
    let log_path = std::env::temp_dir().join("rsxray-uninstall-service.cmd.log");
    let log_str = log_path.to_string_lossy();
    let cmd_body = format!(
        "@echo off\r\n\
         sc stop {SERVICE_NAME} >nul 2>&1\r\n\
         ping -n 2 127.0.0.1 >nul\r\n\
         sc delete {SERVICE_NAME} >> \"{log_str}\" 2>&1 || exit /b 1\r\n"
    );

    run_elevated_cmd("rsxray-uninstall-service.cmd", &cmd_body)
}

#[cfg(not(windows))]
pub fn uninstall_service_elevated() -> Result<()> {
    bail!("Windows service is only supported on Windows")
}
