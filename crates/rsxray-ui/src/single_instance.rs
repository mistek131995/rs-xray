use std::sync::Mutex;

static INSTANCE_GUARD: Mutex<Option<SingleInstanceGuard>> = Mutex::new(None);

#[cfg(not(windows))]
static ACTIVATION_RX: Mutex<Option<tokio::sync::mpsc::UnboundedReceiver<()>>> = Mutex::new(None);

#[cfg(not(windows))]
pub fn take_activation_rx() -> Option<tokio::sync::mpsc::UnboundedReceiver<()>> {
    ACTIVATION_RX.lock().ok()?.take()
}

#[cfg(windows)]
struct SingleInstanceGuard(isize);

#[cfg(not(windows))]
struct SingleInstanceGuard {
    _lock: std::fs::File,
}

#[cfg(windows)]
impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe {
                CloseHandle(self.0);
            }
            self.0 = 0;
        }
    }
}

#[cfg(any(not(windows), test))]
fn lock_ui(dir: &std::path::Path) -> std::io::Result<std::fs::File> {
    let file = std::fs::File::options()
        .create(true)
        .write(true)
        .truncate(false)
        .open(dir.join("ui.lock"))?;
    file.try_lock()?;
    Ok(file)
}

#[test]
fn ui_lock_excludes_another_process_until_released() {
    const CHILD: &str = "RSXRAY_TEST_UI_LOCK_DIR";
    if let Some(path) = std::env::var_os(CHILD) {
        let err = lock_ui(std::path::Path::new(&path)).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock);
        return;
    }
    let path = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
    std::fs::create_dir(&path).unwrap();
    let lock = lock_ui(&path).unwrap();
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .arg("ui_lock_excludes_another_process_until_released")
        .env(CHILD, &path)
        .status()
        .unwrap();
    drop(lock);
    drop(lock_ui(&path).unwrap());
    std::fs::remove_file(path.join("ui.lock")).unwrap();
    std::fs::remove_dir(path).unwrap();
    assert!(status.success());
}

/// Attempts to acquire the global single-instance lock.
/// Returns `false` if another instance is already running (and focuses its window if found).
pub fn acquire_or_focus_existing(window_title: &str) -> bool {
    #[cfg(windows)]
    {
        let mut name: Vec<u16> = "Local\\RsXray_SingleInstance_Mutex"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();

        let handle = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_mut_ptr()) };
        if handle == 0 {
            return true;
        }

        const ERROR_ALREADY_EXISTS: u32 = 183;
        if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
            unsafe {
                CloseHandle(handle);
            }
            focus_existing_window(window_title);
            return false;
        }

        if let Ok(mut slot) = INSTANCE_GUARD.lock() {
            *slot = Some(SingleInstanceGuard(handle));
        }
        true
    }

    #[cfg(not(windows))]
    {
        let _ = window_title;
        let lock = (|| -> std::io::Result<_> {
            let storage = rsxray_core::storage::Storage::new().map_err(std::io::Error::other)?;
            let file = lock_ui(storage.data_dir())?;
            Ok((storage.data_dir().to_owned(), file))
        })();
        match lock {
            Ok((data_dir, file)) => {
                *INSTANCE_GUARD.lock().unwrap() = Some(SingleInstanceGuard { _lock: file });
                let sock_path = data_dir.join("ui.sock");
                let _ = std::fs::remove_file(&sock_path);
                if let Ok(listener) = std::os::unix::net::UnixListener::bind(&sock_path) {
                    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
                    *ACTIVATION_RX.lock().unwrap() = Some(rx);
                    std::thread::spawn(move || {
                        for conn in listener.incoming() {
                            if conn.is_ok() && tx.send(()).is_err() {
                                break;
                            }
                        }
                    });
                }
                true
            }
            Err(e) => {
                if let Ok(storage) = rsxray_core::storage::Storage::new() {
                    let _ = std::os::unix::net::UnixStream::connect(storage.data_dir().join("ui.sock"));
                }
                eprintln!("Cannot acquire RsXray UI lock: {e}");
                false
            }
        }
    }
}

/// Releases the single-instance lock early (e.g. before spawning an elevated relaunch).
pub fn release() {
    if let Ok(mut slot) = INSTANCE_GUARD.lock() {
        *slot = None;
    }
}

#[cfg(windows)]
fn focus_existing_window(window_title: &str) {
    let title: Vec<u16> = window_title
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        let hwnd = FindWindowW(std::ptr::null(), title.as_ptr());
        if hwnd != 0 {
            const SW_RESTORE: i32 = 9;
            ShowWindow(hwnd, SW_RESTORE);
            SetForegroundWindow(hwnd);
        }
    }
}

#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateMutexW(
        lp_mutex_attributes: *const std::ffi::c_void,
        b_initial_owner: i32,
        lp_name: *const u16,
    ) -> isize;
    fn GetLastError() -> u32;
    fn CloseHandle(h_object: isize) -> i32;
}

#[cfg(windows)]
#[link(name = "user32")]
unsafe extern "system" {
    fn FindWindowW(lp_class_name: *const u16, lp_window_name: *const u16) -> isize;
    fn ShowWindow(h_wnd: isize, n_cmd_show: i32) -> i32;
    fn SetForegroundWindow(h_wnd: isize) -> i32;
}
