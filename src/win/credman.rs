use std::ffi::c_void;
use std::ptr;

use windows_sys::Win32::Foundation::{GetLastError, ERROR_NOT_FOUND};
use windows_sys::Win32::Security::Credentials::{
    CredDeleteW, CredFree, CredReadW, CredWriteW, CREDENTIALW, CRED_PERSIST_LOCAL_MACHINE,
    CRED_TYPE_GENERIC,
};
use zeroize::{Zeroize, Zeroizing};

use crate::config::{validate_config, VpnConfig, CRED_TARGET};
use crate::win::{to_wide_null, wide_ptr_to_string};

struct CredGuard(*mut CREDENTIALW);

impl Drop for CredGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                CredFree(self.0 as *const c_void);
            }
        }
    }
}

pub fn load_config() -> Result<Option<VpnConfig>, String> {
    let target = to_wide_null(CRED_TARGET);
    let mut raw_ptr: *mut CREDENTIALW = ptr::null_mut();

    let ok = unsafe { CredReadW(target.as_ptr(), CRED_TYPE_GENERIC, 0, &mut raw_ptr) };
    if ok == 0 {
        let err = unsafe { GetLastError() };
        if err == ERROR_NOT_FOUND {
            return Ok(None);
        }
        return Err(format!(
            "Failed to read Windows Credential Manager entry (error {err})."
        ));
    }

    let _guard = CredGuard(raw_ptr);
    if raw_ptr.is_null() {
        return Ok(None);
    }

    let cred = unsafe { &*raw_ptr };
    let vpn_name = unsafe { wide_ptr_to_string(cred.Comment) };
    let username = unsafe { wide_ptr_to_string(cred.UserName) };

    let blob_len = cred.CredentialBlobSize as usize;
    let mut secret_bytes = if cred.CredentialBlob.is_null() || blob_len == 0 {
        Zeroizing::new(Vec::new())
    } else {
        let slice = unsafe { std::slice::from_raw_parts(cred.CredentialBlob, blob_len) };
        Zeroizing::new(slice.to_vec())
    };

    let raw_bytes = std::mem::take(&mut *secret_bytes);
    let secret = match String::from_utf8(raw_bytes) {
        Ok(s) => Zeroizing::new(s),
        Err(e) => {
            let mut bad = e.into_bytes();
            bad.zeroize();
            return Err(
                "Saved TOTP secret in Windows Credential Manager is not valid UTF-8.".to_string(),
            );
        }
    };

    let cfg = VpnConfig {
        vpn_name,
        username,
        secret,
    };
    validate_config(&cfg)?;
    Ok(Some(cfg))
}

pub fn save_config(cfg: &VpnConfig) -> Result<(), String> {
    validate_config(cfg)?;

    let mut target = to_wide_null(CRED_TARGET);
    let mut comment = to_wide_null(cfg.vpn_name.trim());
    let mut username = to_wide_null(cfg.username.trim());
    let mut secret_bytes = Zeroizing::new(cfg.secret.trim().as_bytes().to_vec());

    let cred_blob_size = u32::try_from(secret_bytes.len())
        .map_err(|_| "TOTP secret size exceeds Windows limit.".to_string())?;

    let mut cred: CREDENTIALW = unsafe { std::mem::zeroed() };
    cred.Type = CRED_TYPE_GENERIC;
    cred.TargetName = target.as_mut_ptr();
    cred.Comment = comment.as_mut_ptr();
    cred.UserName = username.as_mut_ptr();
    cred.CredentialBlob = secret_bytes.as_mut_ptr();
    cred.CredentialBlobSize = cred_blob_size;
    cred.Persist = CRED_PERSIST_LOCAL_MACHINE;

    let ok = unsafe { CredWriteW(&cred, 0) };
    if ok == 0 {
        let err = unsafe { GetLastError() };
        return Err(format!(
            "Failed to save credentials to Windows Credential Manager (error {err})."
        ));
    }
    Ok(())
}

pub fn delete_config() -> Result<bool, String> {
    let target = to_wide_null(CRED_TARGET);
    let ok = unsafe { CredDeleteW(target.as_ptr(), CRED_TYPE_GENERIC, 0) };
    if ok == 0 {
        let err = unsafe { GetLastError() };
        if err == ERROR_NOT_FOUND {
            return Ok(false);
        }
        return Err(format!(
            "Failed to delete Windows Credential Manager entry (error {err})."
        ));
    }
    Ok(true)
}
