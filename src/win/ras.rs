use std::mem::size_of;
use std::ptr;
use std::thread;
use std::time::{Duration, Instant};

use windows_sys::Win32::NetworkManagement::Rras::{
    RasDialW, RasEnumConnectionsW, RasGetConnectStatusW, RasHangUpW, HRASCONN, RASCONNSTATUSW,
    RASCONNW, RASDIALPARAMSW,
};
use zeroize::Zeroize;

use crate::ras_errors::format_ras_error;
use crate::win::{copy_wide_into, matches_entry_name, wide_slice_to_string};

// raserror.h ERROR_BUFFER_TOO_SMALL (distinct from Win32 error 122).
const RAS_ERROR_BUFFER_TOO_SMALL: u32 = 603;
const DISCONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const DISCONNECT_POLL_INTERVAL: Duration = Duration::from_millis(100);

fn enum_connections() -> Result<Vec<(HRASCONN, String)>, String> {
    let entry_size = size_of::<RASCONNW>();
    let mut entries: Vec<RASCONNW> = vec![unsafe { std::mem::zeroed() }];
    entries[0].dwSize = entry_size as u32;

    let mut buf_bytes = (entries.len() * entry_size) as u32;
    let mut conn_count: u32 = 0;

    let mut status =
        unsafe { RasEnumConnectionsW(entries.as_mut_ptr(), &mut buf_bytes, &mut conn_count) };

    if status == RAS_ERROR_BUFFER_TOO_SMALL {
        let needed = (buf_bytes as usize).div_ceil(entry_size).max(1);
        entries = vec![unsafe { std::mem::zeroed() }; needed];
        entries[0].dwSize = entry_size as u32;
        buf_bytes = (entries.len() * entry_size) as u32;
        conn_count = 0;
        status =
            unsafe { RasEnumConnectionsW(entries.as_mut_ptr(), &mut buf_bytes, &mut conn_count) };
    }

    if status != 0 {
        return Err(format_ras_error(status));
    }

    let count = (conn_count as usize).min(entries.len());
    let result = entries[..count]
        .iter()
        .map(|entry| (entry.hrasconn, wide_slice_to_string(&entry.szEntryName)))
        .collect();
    Ok(result)
}

pub fn is_connected(vpn_name: &str) -> Result<bool, String> {
    Ok(enum_connections()?
        .into_iter()
        .any(|(_, name)| matches_entry_name(&name, vpn_name)))
}

fn wait_for_hangup(handle: HRASCONN) {
    let deadline = Instant::now() + DISCONNECT_TIMEOUT;
    while Instant::now() < deadline {
        let mut conn_status: RASCONNSTATUSW = unsafe { std::mem::zeroed() };
        conn_status.dwSize = size_of::<RASCONNSTATUSW>() as u32;
        let ret = unsafe { RasGetConnectStatusW(handle, &mut conn_status) };
        if ret != 0 {
            break;
        }
        thread::sleep(DISCONNECT_POLL_INTERVAL);
    }
}

pub fn connect(vpn_name: &str, username: &str, totp_code: &str) -> Result<(), String> {
    let mut params: RASDIALPARAMSW = unsafe { std::mem::zeroed() };
    params.dwSize = size_of::<RASDIALPARAMSW>() as u32;

    copy_wide_into(&mut params.szEntryName, vpn_name)?;
    copy_wide_into(&mut params.szUserName, username)?;
    if let Err(err) = copy_wide_into(&mut params.szPassword, totp_code) {
        params.szPassword.zeroize();
        return Err(err);
    }

    let mut hrasconn: HRASCONN = ptr::null_mut();
    let status = unsafe {
        RasDialW(
            ptr::null(),
            ptr::null(),
            &params,
            0,
            ptr::null(),
            &mut hrasconn,
        )
    };

    // Always wipe the TOTP code from the parameter struct immediately after dialing.
    params.szPassword.zeroize();

    if status != 0 {
        if !hrasconn.is_null() {
            unsafe {
                RasHangUpW(hrasconn);
            }
            wait_for_hangup(hrasconn);
        }
        return Err(format_ras_error(status));
    }

    Ok(())
}

pub fn disconnect(vpn_name: &str) -> Result<bool, String> {
    let matches: Vec<HRASCONN> = enum_connections()?
        .into_iter()
        .filter(|(_, name)| matches_entry_name(name, vpn_name))
        .map(|(handle, _)| handle)
        .collect();

    if matches.is_empty() {
        return Ok(false);
    }

    let mut first_err: Option<u32> = None;
    for handle in matches {
        if !handle.is_null() {
            let status = unsafe { RasHangUpW(handle) };
            if status != 0 && first_err.is_none() {
                first_err = Some(status);
            }
        }
    }

    if let Some(code) = first_err {
        return Err(format_ras_error(code));
    }

    let deadline = Instant::now() + DISCONNECT_TIMEOUT;
    while Instant::now() < deadline {
        if !is_connected(vpn_name)? {
            break;
        }
        thread::sleep(DISCONNECT_POLL_INTERVAL);
    }

    Ok(true)
}
