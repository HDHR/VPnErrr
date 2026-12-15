use std::thread;
use std::time::Duration;
use totp_rs::{Algorithm, Builder, Secret, Totp};
use zeroize::Zeroizing;

pub const MIN_TTL_SECS: u64 = 3;

pub fn normalize_base32(raw: &str) -> Zeroizing<String> {
    let mut normalized = Zeroizing::new(String::with_capacity(raw.len()));
    for c in raw.chars() {
        if !c.is_whitespace() && c != '-' {
            normalized.push(c);
        }
    }
    while normalized.ends_with('=') {
        normalized.pop();
    }
    normalized.make_ascii_uppercase();
    normalized
}

fn starts_with_ignore_ascii_case(s: &str, prefix: &str) -> bool {
    s.as_bytes()
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
}

fn sanitize_otpauth_url(raw: &str) -> Result<Zeroizing<String>, String> {
    let without_fragment = raw.split('#').next().unwrap_or(raw);
    let Some((base, query)) = without_fragment.split_once('?') else {
        return Err("Invalid otpauth://totp/ URI or secret parameter.".to_string());
    };

    let mut sanitized = Zeroizing::new(String::with_capacity(without_fragment.len()));
    const PREFIX: &str = "otpauth://totp/";
    sanitized.push_str(PREFIX);
    sanitized.push_str(&base[PREFIX.len()..]);
    sanitized.push('?');

    let mut first = true;
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        if !first {
            sanitized.push('&');
        }
        first = false;

        let Some((key, value)) = pair.split_once('=') else {
            sanitized.push_str(pair);
            continue;
        };

        if key.eq_ignore_ascii_case("period") {
            let period = value
                .parse::<u64>()
                .map_err(|_| "Invalid otpauth://totp/ period parameter.".to_string())?;
            if period == 0 {
                return Err("Invalid otpauth://totp/ period: must be greater than 0.".to_string());
            }
            sanitized.push_str(key);
            sanitized.push('=');
            sanitized.push_str(value);
        } else if key.eq_ignore_ascii_case("digits") {
            let digits = value
                .parse::<u32>()
                .map_err(|_| "Invalid otpauth://totp/ digits parameter.".to_string())?;
            if digits == 0 {
                return Err("Invalid otpauth://totp/ digits: must be greater than 0.".to_string());
            }
            sanitized.push_str(key);
            sanitized.push('=');
            sanitized.push_str(value);
        } else if key.eq_ignore_ascii_case("secret") {
            let mut decoded = Zeroizing::new(String::with_capacity(value.len()));
            let mut rest = value;
            while let Some(ch) = rest.chars().next() {
                if let Some(after) = rest
                    .strip_prefix("%3D")
                    .or_else(|| rest.strip_prefix("%3d"))
                {
                    rest = after;
                    continue;
                }
                rest = &rest[ch.len_utf8()..];
                if ch != '=' && ch != '-' && !ch.is_whitespace() {
                    decoded.push(ch.to_ascii_uppercase());
                }
            }
            if decoded.is_empty() {
                return Err("Invalid otpauth://totp/ URI or secret parameter.".to_string());
            }
            sanitized.push_str(key);
            sanitized.push('=');
            sanitized.push_str(&decoded);
        } else {
            sanitized.push_str(pair);
        }
    }

    Ok(sanitized)
}

pub fn parse_totp(raw_input: &str) -> Result<Totp, String> {
    let trimmed = raw_input.trim();
    if trimmed.is_empty() {
        return Err("TOTP secret cannot be empty.".to_string());
    }

    if starts_with_ignore_ascii_case(trimmed, "otpauth://") {
        if !starts_with_ignore_ascii_case(trimmed, "otpauth://totp/") {
            return Err("Only otpauth://totp/ URIs are supported.".to_string());
        }
        let sanitized = sanitize_otpauth_url(trimmed)?;
        return Totp::from_url_unchecked(&sanitized)
            .map_err(|_| "Invalid otpauth://totp/ URI or secret parameter.".to_string());
    }

    let normalized = normalize_base32(trimmed);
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
    fn accepts_padded_and_lowercase_secret_in_otpauth_url() {
        let clean = parse_totp("JBSWY3DPEHPK3PXP").unwrap();
        let padded_uri = "OTPAUTH://TOTP/Example:alice?secret=jbsw-y3dp-ehpk-3pxp===&issuer=Example";
        let percent_padded_uri = "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP%3D%3D&issuer=Example";
        let t = 1_700_000_000;
        assert_eq!(
            clean.generate(t).to_string(),
            parse_totp(padded_uri).unwrap().generate(t).to_string()
        );
        assert_eq!(
            clean.generate(t).to_string(),
            parse_totp(percent_padded_uri).unwrap().generate(t).to_string()
        );
    }

    #[test]
    fn rejects_zero_period_or_digits_in_otpauth_url() {
        let zero_period = "otpauth://totp/Example:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&period=0";
        let zero_digits = "otpauth://totp/Example:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=0";
        let bad_period_err = parse_totp(zero_period).unwrap_err();
        let bad_digits_err = parse_totp(zero_digits).unwrap_err();
        assert!(!bad_period_err.contains("GEZDGNBV"));
        assert!(!bad_digits_err.contains("GEZDGNBV"));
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
