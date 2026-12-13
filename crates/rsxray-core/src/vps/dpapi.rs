use super::models::{SshAuth, VpsServer};

#[cfg(windows)]
use base64::Engine;
#[cfg(windows)]
use base64::engine::general_purpose::STANDARD;

const DPAPI_PREFIX: &str = "dpapi:";

use anyhow::{Result, bail};

pub fn protect_secret(plain: &str) -> Result<String> {
    if plain.is_empty() {
        return Ok(String::new());
    }
    #[cfg(windows)]
    if let Some(cipher) = dpapi_encrypt(plain.as_bytes()) {
        return Ok(format!("{DPAPI_PREFIX}{}", STANDARD.encode(cipher)));
    }
    bail!("Cannot protect SSH credentials with Windows DPAPI")
}

pub fn unprotect_secret(stored: &str) -> Result<String> {
    let Some(_encoded) = stored.strip_prefix(DPAPI_PREFIX) else {
        return Ok(stored.to_owned());
    };
    #[cfg(windows)]
    if let Some(bytes) = dpapi_decrypt(&STANDARD.decode(_encoded)?) {
        return Ok(String::from_utf8(bytes)?);
    }
    bail!("Cannot unlock SSH credentials with Windows DPAPI")
}

pub(crate) fn map_secrets(
    servers: &mut [VpsServer],
    mut map: impl FnMut(uuid::Uuid, &'static str, &str) -> Result<String>,
) -> Result<()> {
    for srv in servers {
        match &mut srv.auth {
            SshAuth::Password { password } => *password = map(srv.id, "password", password)?,
            SshAuth::PrivateKey {
                key_pem,
                passphrase,
            } => {
                *key_pem = map(srv.id, "pem", key_pem)?;
                if let Some(p) = passphrase {
                    *p = map(srv.id, "passphrase", p)?;
                }
            }
            SshAuth::PrivateKeyPath {
                passphrase: Some(p),
                ..
            } => *p = map(srv.id, "passphrase", p)?,
            _ => {}
        }
    }
    Ok(())
}

#[cfg(windows)]
#[repr(C)]
struct DataBlob {
    cb_data: u32,
    pb_data: *mut u8,
}

#[cfg(windows)]
#[link(name = "crypt32")]
unsafe extern "system" {
    fn CryptProtectData(
        p_data_in: *const DataBlob,
        sz_data_descr: *const u16,
        p_optional_entropy: *const DataBlob,
        pv_reserved: *mut std::ffi::c_void,
        p_prompt_struct: *mut std::ffi::c_void,
        dw_flags: u32,
        p_data_out: *mut DataBlob,
    ) -> i32;

    fn CryptUnprotectData(
        p_data_in: *const DataBlob,
        ppsz_data_descr: *mut *mut u16,
        p_optional_entropy: *const DataBlob,
        pv_reserved: *mut std::ffi::c_void,
        p_prompt_struct: *mut std::ffi::c_void,
        dw_flags: u32,
        p_data_out: *mut DataBlob,
    ) -> i32;
}

#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn LocalFree(h_mem: *mut std::ffi::c_void) -> *mut std::ffi::c_void;
}

#[cfg(windows)]
fn dpapi_encrypt(data: &[u8]) -> Option<Vec<u8>> {
    const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;
    let input = DataBlob {
        cb_data: data.len() as u32,
        pb_data: data.as_ptr() as *mut u8,
    };
    let mut output = DataBlob {
        cb_data: 0,
        pb_data: std::ptr::null_mut(),
    };

    let ok = unsafe {
        CryptProtectData(
            &input,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if ok == 0 || output.pb_data.is_null() {
        return None;
    }

    let result =
        unsafe { std::slice::from_raw_parts(output.pb_data, output.cb_data as usize) }.to_vec();
    unsafe {
        LocalFree(output.pb_data as *mut std::ffi::c_void);
    }
    Some(result)
}

#[cfg(windows)]
fn dpapi_decrypt(data: &[u8]) -> Option<Vec<u8>> {
    const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;
    let input = DataBlob {
        cb_data: data.len() as u32,
        pb_data: data.as_ptr() as *mut u8,
    };
    let mut output = DataBlob {
        cb_data: 0,
        pb_data: std::ptr::null_mut(),
    };

    let ok = unsafe {
        CryptUnprotectData(
            &input,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if ok == 0 || output.pb_data.is_null() {
        return None;
    }

    let result =
        unsafe { std::slice::from_raw_parts(output.pb_data, output.cb_data as usize) }.to_vec();
    unsafe {
        LocalFree(output.pb_data as *mut std::ffi::c_void);
    }
    Some(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_plaintext_fallback() {
        assert!(unprotect_secret("dpapi:invalid!").is_err());
        #[cfg(not(windows))]
        assert!(protect_secret("password").is_err());
    }

    #[cfg(windows)]
    #[test]
    fn dpapi_roundtrip_works() {
        let secret = "super-secret-ssh-pass-123!";
        let protected = protect_secret(secret).unwrap();
        if cfg!(windows) {
            assert!(protected.starts_with(DPAPI_PREFIX));
            assert_ne!(protected, secret);
        }
        assert_eq!(unprotect_secret(&protected).unwrap(), secret);
        assert_eq!(
            unprotect_secret("legacy-plaintext").unwrap(),
            "legacy-plaintext"
        );
    }
}
