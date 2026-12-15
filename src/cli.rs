#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Toggle,
    Setup,
    Connect,
    Disconnect,
    Status,
    Delete,
    Help,
}

pub fn parse_args<I, S>(args: I) -> Result<Action, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut iter = args.into_iter();
    let Some(first) = iter.next() else {
        return Ok(Action::Toggle);
    };

    if iter.next().is_some() {
        return Err("Expected at most one argument. Run with --help for usage.".to_string());
    }

    match first.as_ref() {
        "--setup" => Ok(Action::Setup),
        "--connect" => Ok(Action::Connect),
        "--disconnect" => Ok(Action::Disconnect),
        "--status" => Ok(Action::Status),
        "--delete" => Ok(Action::Delete),
        "-h" | "--help" => Ok(Action::Help),
        other => Err(format!(
            "Unknown argument: {other}. Run with --help for usage."
        )),
    }
}

pub fn help_text() -> &'static str {
    "\
VPnErrr - One-shot Windows IKEv2 VPN toggle with automatic TOTP

Usage:
  vpnerrr.exe               Toggle VPN connection (runs setup if not configured)
  vpnerrr.exe --setup       Configure or update VPN profile, username, and TOTP secret
  vpnerrr.exe --connect     Connect to the configured VPN
  vpnerrr.exe --disconnect  Disconnect from the configured VPN
  vpnerrr.exe --status      Show current connection status
  vpnerrr.exe --delete      Remove saved credentials from Windows Credential Manager
  vpnerrr.exe --help        Show this help message"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_args_returns_toggle() {
        let empty: [&str; 0] = [];
        assert_eq!(parse_args(empty), Ok(Action::Toggle));
    }

    #[test]
    fn parses_every_valid_flag() {
        assert_eq!(parse_args(["--setup"]), Ok(Action::Setup));
        assert_eq!(parse_args(["--connect"]), Ok(Action::Connect));
        assert_eq!(parse_args(["--disconnect"]), Ok(Action::Disconnect));
        assert_eq!(parse_args(["--status"]), Ok(Action::Status));
        assert_eq!(parse_args(["--delete"]), Ok(Action::Delete));
        assert_eq!(parse_args(["--help"]), Ok(Action::Help));
        assert_eq!(parse_args(["-h"]), Ok(Action::Help));
    }

    #[test]
    fn rejects_unknown_flag() {
        let err = parse_args(["--bogus"]).unwrap_err();
        assert!(err.contains("--bogus"));
    }

    #[test]
    fn rejects_multiple_arguments() {
        assert!(parse_args(["--connect", "--status"]).is_err());
    }

    #[test]
    fn rejects_positional_argument() {
        assert!(parse_args(["workvpn"]).is_err());
    }
}
