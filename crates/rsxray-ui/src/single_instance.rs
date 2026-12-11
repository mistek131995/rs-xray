use std::sync::Mutex;

static INSTANCE_GUARD: Mutex<Option<SingleInstanceGuard>> = Mutex::new(None);

#[cfg(windows)]
struct SingleInstanceGuard(isize);

#[cfg(not(windows))]
struct SingleInstanceGuard;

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
        if let Ok(mut slot) = INSTANCE_GUARD.lock() {
            *slot = Some(SingleInstanceGuard);
        }
        true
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
