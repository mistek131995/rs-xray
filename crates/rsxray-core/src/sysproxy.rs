use anyhow::Result;

/// Enables or disables the OS system HTTP proxy pointing to `127.0.0.1:<http_port>`.
#[cfg(windows)]
pub fn set_system_proxy(enabled: bool, http_port: u16) -> Result<()> {
    use winreg::RegKey;
    use winreg::enums::*;

    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let (key, _) = hkcu.create_subkey(
        "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings",
    )?;

    if enabled {
        key.set_value("ProxyEnable", &1u32)?;
        key.set_value("ProxyServer", &format!("127.0.0.1:{http_port}"))?;
        key.set_value(
            "ProxyOverride",
            &"localhost;127.*;10.*;172.16.*;192.168.*;<local>",
        )?;
    } else {
        key.set_value("ProxyEnable", &0u32)?;
    }

    Ok(())
}

#[cfg(not(windows))]
pub fn set_system_proxy(_enabled: bool, _http_port: u16) -> Result<()> {
    Ok(())
}
