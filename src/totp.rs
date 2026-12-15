use std::thread;
use std::time::Duration;
use totp_rs::{Algorithm, Builder, Secret, Totp};
use zeroize::Zeroizing;

pub const MIN_TTL_SECS: u64 = 3;

pub fn normalize_base32(raw: &str) -> String {
    let stripped: String = raw
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect();
    stripped.trim_end_matches('=').to_ascii_uppercase()
}

pub fn parse_totp(raw_input: &str) -> Result<Totp, String> {
    let trimmed = raw_input.trim();
    if trimmed.is_empty() {
        return Err("TOTP secret cannot be empty.".to_string());
    }

    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("otpauth://") {
        if !lower.starts_with("otpauth://totp/") {
            return Err("Only otpauth://totp/ URIs are supported.".to_string());
        }
        return Totp::from_url_unchecked(trimmed)
            .map_err(|_| "Invalid otpauth://totp/ URI or secret parameter.".to_string());
    }

    let normalized = Zeroizing::new(normalize_base32(trimmed));
    if normalized.is_empty() {
        return Err("TOTP secret cannot be empty.".to_string());
    }

    let secret = Secret::try_from_base32(&normalized)
        .map_err(|_| "Invalid Base32 TOTP secret.".to_string())?;

    let totp = Builder::new()
        .with_algorithm(Algorithm::SHA1)
        .with_digits(6)
        .with_step_duration(30)
        .with_secret(secret)
        .with_account_name("vpn".to_string())
        .build_noncompliant();

    Ok(totp)
}

pub fn wait_duration_for_ttl(ttl_secs: u64) -> Option<Duration> {
    if ttl_secs < MIN_TTL_SECS {
        Some(Duration::from_secs(ttl_secs + 1))
    } else {
        None
    }
}

pub fn generate_code_with_wait<F: FnOnce(Duration)>(totp: &Totp, on_wait: F) -> Zeroizing<String> {
    let ttl = totp.ttl();
    if let Some(delay) = wait_duration_for_ttl(ttl) {
        on_wait(delay);
        thread::sleep(delay);
    }
    Zeroizing::new(totp.generate_current().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6238_sha1_test_vector() {
        // RFC 6238 test secret ("12345678901234567890" in Base32) at T = 59s -> 287082.
        let totp = parse_totp("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").unwrap();
        assert_eq!(totp.generate(59).to_string(), "287082");
    }

    #[test]
    fn accepts_messy_and_short_base32_secret() {
        let clean = parse_totp("JBSWY3DPEHPK3PXP").unwrap();
        let messy = parse_totp("  jbsw y3dp-ehpk 3pxp=== ").unwrap();
        assert_eq!(clean.generate(1_700_000_000).to_string(), messy.generate(1_700_000_000).to_string());
    }

    #[test]
    fn parses_otpauth_totp_url_with_custom_params() {
        let uri = "otpauth://totp/Example:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&period=30&algorithm=SHA256";
        let totp = parse_totp(uri).unwrap();
        assert_eq!(totp.generate(59).to_string().len(), 8);
    }

    #[test]
    fn rejects_invalid_inputs_without_leaking_secret() {
        assert!(parse_totp("").is_err());
        assert!(parse_totp("   ---=== ").is_err());

        let hotp = "otpauth://hotp/Example:alice?secret=SUPERSECRET12345&counter=1";
        let hotp_err = parse_totp(hotp).unwrap_err();
        assert!(!hotp_err.contains("SUPERSECRET12345"));

        let missing_secret = "otpauth://totp/Example:alice?issuer=Example";
        assert!(parse_totp(missing_secret).is_err());

        let bad_b32 = "NOT!VALID!BASE32!SECRET";
        let bad_err = parse_totp(bad_b32).unwrap_err();
        assert!(!bad_err.contains("NOT!VALID"));
    }

    #[test]
    fn wait_duration_respects_threshold() {
        assert_eq!(wait_duration_for_ttl(0), Some(Duration::from_secs(1)));
        assert_eq!(wait_duration_for_ttl(1), Some(Duration::from_secs(2)));
        assert_eq!(wait_duration_for_ttl(2), Some(Duration::from_secs(3)));
        assert_eq!(wait_duration_for_ttl(3), None);
        assert_eq!(wait_duration_for_ttl(29), None);
    }
}
