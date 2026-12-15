use zeroize::Zeroizing;

pub const CRED_TARGET: &str = "VPnErrr";
// Matches CRED_MAX_STRING_LENGTH (256) and RASDIALPARAMSW.szEntryName (256 + NUL).
pub const MAX_VPN_NAME_UTF16: usize = 256;
// Matches RASDIALPARAMSW.szUserName (256 + NUL).
pub const MAX_USERNAME_UTF16: usize = 256;
// Matches CRED_MAX_CREDENTIAL_BLOB_SIZE (5 * 512 = 2560 bytes).
pub const MAX_SECRET_BYTES: usize = 2560;

#[derive(Debug)]
pub struct VpnConfig {
    pub vpn_name: String,
    pub username: String,
    pub secret: Zeroizing<String>,
}

pub fn validate_config(cfg: &VpnConfig) -> Result<(), String> {
    if cfg.vpn_name.trim().is_empty() {
        return Err("VPN profile name cannot be empty.".to_string());
    }
    if cfg.vpn_name.encode_utf16().count() > MAX_VPN_NAME_UTF16 {
        return Err(format!(
            "VPN profile name must be at most {MAX_VPN_NAME_UTF16} UTF-16 characters."
        ));
    }

    if cfg.username.trim().is_empty() {
        return Err("Username cannot be empty.".to_string());
    }
    if cfg.username.encode_utf16().count() > MAX_USERNAME_UTF16 {
        return Err(format!(
            "Username must be at most {MAX_USERNAME_UTF16} UTF-16 characters."
        ));
    }

    if cfg.secret.trim().is_empty() {
        return Err("TOTP secret cannot be empty.".to_string());
    }
    if cfg.secret.len() > MAX_SECRET_BYTES {
        return Err(format!(
            "TOTP secret must be at most {MAX_SECRET_BYTES} bytes."
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(vpn_name: &str, username: &str, secret: &str) -> VpnConfig {
        VpnConfig {
            vpn_name: vpn_name.to_string(),
            username: username.to_string(),
            secret: Zeroizing::new(secret.to_string()),
        }
    }

    #[test]
    fn accepts_valid_config() {
        let cfg = sample("Example VPN", "alice", "JBSWY3DPEHPK3PXP");
        assert_eq!(validate_config(&cfg), Ok(()));
    }

    #[test]
    fn rejects_empty_or_whitespace_fields() {
        assert!(validate_config(&sample("   ", "alice", "JBSWY3DPEHPK3PXP")).is_err());
        assert!(validate_config(&sample("VPN", "\t ", "JBSWY3DPEHPK3PXP")).is_err());
        assert!(validate_config(&sample("VPN", "alice", " ")).is_err());
    }

    #[test]
    fn enforces_vpn_name_utf16_limit() {
        let ok = "a".repeat(MAX_VPN_NAME_UTF16);
        let too_long = "a".repeat(MAX_VPN_NAME_UTF16 + 1);
        assert!(validate_config(&sample(&ok, "alice", "JBSWY3DPEHPK3PXP")).is_ok());
        assert!(validate_config(&sample(&too_long, "alice", "JBSWY3DPEHPK3PXP")).is_err());
    }

    #[test]
    fn enforces_username_utf16_limit() {
        let ok = "u".repeat(MAX_USERNAME_UTF16);
        let too_long = "u".repeat(MAX_USERNAME_UTF16 + 1);
        assert!(validate_config(&sample("VPN", &ok, "JBSWY3DPEHPK3PXP")).is_ok());
        assert!(validate_config(&sample("VPN", &too_long, "JBSWY3DPEHPK3PXP")).is_err());
    }

    #[test]
    fn enforces_utf16_surrogate_pair_count() {
        // Each emoji takes 2 UTF-16 code units.
        let emoji = "🔒".repeat(129); // 258 UTF-16 units (> 256)
        assert!(validate_config(&sample(&emoji, "alice", "JBSWY3DPEHPK3PXP")).is_err());
    }

    #[test]
    fn enforces_secret_byte_limit() {
        let ok = "A".repeat(MAX_SECRET_BYTES);
        let too_long = "A".repeat(MAX_SECRET_BYTES + 1);
        assert!(validate_config(&sample("VPN", "alice", &ok)).is_ok());
        assert!(validate_config(&sample("VPN", "alice", &too_long)).is_err());
    }
}
