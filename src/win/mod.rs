pub mod credman;
pub mod ras;

pub fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn copy_wide_into(dst: &mut [u16], s: &str) -> Result<(), String> {
    if dst.is_empty() {
        return Err("Destination buffer cannot be empty.".to_string());
    }
    let encoded: Vec<u16> = s.encode_utf16().collect();
    if encoded.len() + 1 > dst.len() {
        return Err(format!(
            "Value exceeds maximum length of {} UTF-16 characters.",
            dst.len() - 1
        ));
    }
    dst.fill(0);
    dst[..encoded.len()].copy_from_slice(&encoded);
    dst[encoded.len()] = 0;
    Ok(())
}

pub fn wide_slice_to_string(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

/// Reads a NUL-terminated UTF-16 pointer into a `String`, returning empty string for null.
///
/// # Safety
/// If `ptr` is non-null, it must point to a valid NUL-terminated UTF-16 string.
pub unsafe fn wide_ptr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while *ptr.add(len) != 0 {
        len += 1;
    }
    let slice = std::slice::from_raw_parts(ptr, len);
    String::from_utf16_lossy(slice)
}

pub fn matches_entry_name(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn to_wide_null_encodes_and_terminates() {
        assert_eq!(to_wide_null("ab"), vec![b'a' as u16, b'b' as u16, 0]);
        assert_eq!(to_wide_null(""), vec![0]);
    }

    #[test]
    fn copy_wide_into_handles_exact_fit_and_overflow() {
        let mut buf = [0xFFFFu16; 4];
        copy_wide_into(&mut buf, "abc").unwrap();
        assert_eq!(buf, [b'a' as u16, b'b' as u16, b'c' as u16, 0]);

        let mut small = [0u16; 3];
        assert!(copy_wide_into(&mut small, "abc").is_err());
    }

    #[test]
    fn copy_wide_into_supports_unicode_and_zeroes_tail() {
        let mut buf = [0xFFFFu16; 6];
        copy_wide_into(&mut buf, "é").unwrap();
        assert_eq!(buf, [0x00E9, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn wide_slice_to_string_stops_at_first_nul() {
        let buf = [b'V' as u16, b'P' as u16, b'N' as u16, 0, b'X' as u16];
        assert_eq!(wide_slice_to_string(&buf), "VPN");
    }

    #[test]
    fn matches_entry_name_is_case_insensitive() {
        assert!(matches_entry_name("Work VPN", "work vpn"));
        assert!(matches_entry_name("Übung", "übung"));
        assert!(!matches_entry_name("Work VPN", "Home VPN"));
    }
}
