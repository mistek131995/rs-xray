use crate::models::ConnectionMode::{self, *};

pub const MODES: &[ConnectionMode] = if cfg!(windows) {
    &[SystemProxy, Tun, LocalOnly]
} else if cfg!(all(target_os = "macos", feature = "macos-tun")) {
    &[LocalOnly, SystemProxy, Tun]
} else if cfg!(target_os = "macos") {
    &[LocalOnly, SystemProxy]
} else {
    &[LocalOnly]
};

pub fn check_mode(mode: ConnectionMode) -> anyhow::Result<()> {
    anyhow::ensure!(
        MODES.contains(&mode),
        "Unsupported connection mode: {mode:?}"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn defaults_and_available_modes_agree() {
        let settings = crate::models::AppSettings::default();
        assert_eq!(settings.connection_mode, MODES[0]);
        assert_eq!(settings.enable_system_proxy, cfg!(windows));
        assert!(check_mode(LocalOnly).is_ok());
        assert_eq!(
            check_mode(Tun).is_ok(),
            cfg!(any(
                windows,
                all(target_os = "macos", feature = "macos-tun")
            ))
        );
        assert_eq!(
            check_mode(SystemProxy).is_ok(),
            cfg!(any(windows, target_os = "macos"))
        );
    }
}
