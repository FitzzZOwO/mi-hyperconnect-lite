//! At-rest encryption for account credentials and device private keys.
//!
//! - Windows: native `crypt32.dll` DPAPI (`CryptProtectData` / `CryptUnprotectData`),
//!   zero external dependencies.
//! - Linux: OS Secret Service (`org.freedesktop.secrets`) storing a random 32-byte
//!   master key used with AES-256-GCM (`crate::common::aes_encrypt/decrypt`).
//!   Falls back to `0600` plaintext with a one-time warning when no Secret Service
//!   is available (e.g., headless environments).
//! - Legacy plaintext files (without the `MHDL1` magic prefix) are accepted on read
//!   so existing logins migrate seamlessly.

use crate::Result;

const MAGIC: &[u8; 5] = b"MHDL1";

pub(crate) fn is_protected(bytes: &[u8]) -> bool {
    bytes.starts_with(MAGIC)
}

pub(crate) fn protect(plain: &[u8]) -> Result<Vec<u8>> {
    imp::protect(plain)
}

pub(crate) fn unprotect(bytes: &[u8]) -> Result<Vec<u8>> {
    if !is_protected(bytes) {
        return Ok(bytes.to_vec());
    }
    imp::unprotect(&bytes[MAGIC.len()..])
}

#[cfg(target_os = "windows")]
mod imp {
    use super::MAGIC;
    use crate::Result;
    use anyhow::bail;

    const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;

    #[repr(C)]
    struct DataBlob {
        cb_data: u32,
        pb_data: *mut u8,
    }

    #[link(name = "crypt32")]
    unsafe extern "system" {
        fn CryptProtectData(
            p_data_in: *const DataBlob,
            sz_data_descr: *const u16,
            p_optional_entropy: *const DataBlob,
            pv_reserved: *mut core::ffi::c_void,
            p_prompt_struct: *mut core::ffi::c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;

        fn CryptUnprotectData(
            p_data_in: *const DataBlob,
            ppsz_data_descr: *mut *mut u16,
            p_optional_entropy: *const DataBlob,
            pv_reserved: *mut core::ffi::c_void,
            p_prompt_struct: *mut core::ffi::c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LocalFree(h_mem: *mut core::ffi::c_void) -> *mut core::ffi::c_void;
    }

    pub fn protect(plain: &[u8]) -> Result<Vec<u8>> {
        let len: u32 = plain
            .len()
            .try_into()
            .map_err(|_| anyhow::anyhow!("secret payload too large for DPAPI"))?;
        let input = DataBlob {
            cb_data: len,
            pb_data: plain.as_ptr() as *mut u8,
        };
        let mut output = DataBlob {
            cb_data: 0,
            pb_data: core::ptr::null_mut(),
        };
        let ok = unsafe {
            CryptProtectData(
                &input,
                core::ptr::null(),
                core::ptr::null(),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        };
        if ok == 0 {
            bail!(
                "CryptProtectData failed: {}",
                std::io::Error::last_os_error()
            );
        }
        let slice = unsafe { core::slice::from_raw_parts(output.pb_data, output.cb_data as usize) };
        let mut out = Vec::with_capacity(MAGIC.len() + slice.len());
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(slice);
        unsafe {
            LocalFree(output.pb_data.cast());
        }
        Ok(out)
    }

    pub fn unprotect(cipher: &[u8]) -> Result<Vec<u8>> {
        let len: u32 = cipher
            .len()
            .try_into()
            .map_err(|_| anyhow::anyhow!("secret payload too large for DPAPI"))?;
        let input = DataBlob {
            cb_data: len,
            pb_data: cipher.as_ptr() as *mut u8,
        };
        let mut output = DataBlob {
            cb_data: 0,
            pb_data: core::ptr::null_mut(),
        };
        let ok = unsafe {
            CryptUnprotectData(
                &input,
                core::ptr::null_mut(),
                core::ptr::null(),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        };
        if ok == 0 {
            bail!(
                "CryptUnprotectData failed: {}",
                std::io::Error::last_os_error()
            );
        }
        let slice = unsafe { core::slice::from_raw_parts(output.pb_data, output.cb_data as usize) };
        let plain = slice.to_vec();
        unsafe {
            LocalFree(output.pb_data.cast());
        }
        Ok(plain)
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use super::MAGIC;
    use crate::{
        Result,
        common::{aes_decrypt, aes_encrypt},
    };
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use rand::RngCore as _;
    use std::sync::Once;

    const SERVICE: &str = "mi-hyperconnect-lite";
    const USER: &str = "master-key-v1";
    static WARNED: Once = Once::new();

    fn warn_fallback(err: &str) {
        WARNED.call_once(|| {
            tracing::warn!(
                "[secret_store] OS Secret Service unavailable ({err}); falling back to 0600 file permissions"
            );
        });
    }

    fn get_or_create_key(create: bool) -> Option<[u8; 32]> {
        let entry = match keyring::Entry::new(SERVICE, USER) {
            Ok(e) => e,
            Err(e) => {
                warn_fallback(&e.to_string());
                return None;
            }
        };
        match entry.get_password() {
            Ok(b64) => {
                let raw = STANDARD.decode(b64.trim()).ok()?;
                let key: [u8; 32] = raw.try_into().ok()?;
                Some(key)
            }
            Err(keyring::Error::NoEntry) if create => {
                let mut key = [0u8; 32];
                rand::rngs::OsRng.fill_bytes(&mut key);
                let b64 = STANDARD.encode(key);
                if let Err(e) = entry.set_password(&b64) {
                    warn_fallback(&e.to_string());
                    return None;
                }
                Some(key)
            }
            Err(e) => {
                warn_fallback(&e.to_string());
                None
            }
        }
    }

    pub fn protect(plain: &[u8]) -> Result<Vec<u8>> {
        let Some(key) = get_or_create_key(true) else {
            return Ok(plain.to_vec());
        };
        let ct = aes_encrypt(&key, plain)?;
        let mut out = Vec::with_capacity(MAGIC.len() + ct.len());
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    pub fn unprotect(cipher: &[u8]) -> Result<Vec<u8>> {
        let key = get_or_create_key(false).ok_or_else(|| {
            anyhow::anyhow!("cannot decrypt stored credentials: OS Secret Service key unavailable")
        })?;
        aes_decrypt(&key, cipher)
    }
}

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
mod imp {
    use crate::Result;

    pub fn protect(plain: &[u8]) -> Result<Vec<u8>> {
        Ok(plain.to_vec())
    }

    pub fn unprotect(cipher: &[u8]) -> Result<Vec<u8>> {
        Ok(cipher.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unprotect_passes_through_legacy_plaintext() {
        let legacy = br#"{"user_id":"123"}"#;
        assert!(!is_protected(legacy));
        assert_eq!(unprotect(legacy).unwrap(), legacy);
    }

    #[test]
    fn wrap_roundtrips_with_aes_gcm_and_rejects_tampering() {
        let key = [0x42u8; 32];
        let plain = b"secret-token-value";
        let ct = crate::common::aes_encrypt(&key, plain).unwrap();
        let mut wrapped = Vec::with_capacity(MAGIC.len() + ct.len());
        wrapped.extend_from_slice(MAGIC);
        wrapped.extend_from_slice(&ct);
        assert!(is_protected(&wrapped));
        assert_eq!(
            crate::common::aes_decrypt(&key, &wrapped[MAGIC.len()..]).unwrap(),
            plain
        );
        let last = wrapped.len() - 1;
        wrapped[last] ^= 0xff;
        assert!(crate::common::aes_decrypt(&key, &wrapped[MAGIC.len()..]).is_err());
    }
}
