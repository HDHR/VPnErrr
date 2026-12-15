pub fn format_ras_error(code: u32) -> String {
    match code {
        623 => "Windows RAS error 623: VPN profile not found. Check the profile name in --setup."
            .to_string(),
        691 => "Windows RAS error 691: Authentication failed. Check your username, TOTP secret, and system clock sync."
            .to_string(),
        756 => "Windows RAS error 756: This VPN connection is already being dialed or is already connected."
            .to_string(),
        800 => "Windows RAS error 800: Unable to establish the VPN connection (server unreachable or blocked)."
            .to_string(),
        809 => "Windows RAS error 809: Could not connect to the VPN server (firewall/NAT/IKEv2 issue)."
            .to_string(),
        812 => "Windows RAS error 812: Connection was prevented by a server policy."
            .to_string(),
        other => format!("Windows RAS error {other}."),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_known_ras_errors_with_hints() {
        assert!(format_ras_error(623).contains("profile not found"));
        assert!(format_ras_error(691).contains("Authentication failed"));
        assert!(format_ras_error(756).contains("already"));
        assert!(format_ras_error(800).contains("unreachable"));
        assert!(format_ras_error(809).contains("IKEv2"));
        assert!(format_ras_error(812).contains("policy"));
    }

    #[test]
    fn formats_unknown_ras_error_with_code() {
        assert_eq!(format_ras_error(12345), "Windows RAS error 12345.");
    }
}
