use std::io::{self, Write};
use std::thread;
use std::time::Duration;

use zeroize::Zeroizing;

use crate::cli::{help_text, Action};
use crate::config::{validate_config, VpnConfig};
use crate::totp::{generate_code_with_wait, parse_totp};

#[cfg(windows)]
use crate::win::{credman, ras};

const TOGGLE_DONE_PAUSE: Duration = Duration::from_millis(1200);

pub fn pause_for_enter() {
    print!("Press Enter to close...");
    let _ = io::stdout().flush();
    let mut buf = String::new();
    let _ = io::stdin().read_line(&mut buf);
}

#[cfg(windows)]
fn prompt_line(label: &str) -> Result<String, String> {
    print!("{label}");
    io::stdout()
        .flush()
        .map_err(|e| format!("Failed to write prompt: {e}"))?;
    let mut input = String::new();
    io::stdin()
        .read_line(&mut input)
        .map_err(|e| format!("Failed to read input: {e}"))?;
    Ok(input.trim().to_string())
}

#[cfg(windows)]
fn run_setup() -> Result<VpnConfig, String> {
    println!("VPnErrr setup (stored securely in Windows Credential Manager)");
    let vpn_name = prompt_line("Windows VPN profile name: ")?;
    let username = prompt_line("VPN username: ")?;
    let secret = Zeroizing::new(
        rpassword::prompt_password("TOTP secret (Base32 or otpauth://totp/... URI, hidden): ")
            .map_err(|e| format!("Failed to read TOTP secret: {e}"))?,
    );

    let cfg = VpnConfig {
        vpn_name,
        username,
        secret: Zeroizing::new(secret.trim().to_string()),
    };
    validate_config(&cfg)?;
    let _ = parse_totp(&cfg.secret)?;
    credman::save_config(&cfg)?;
    println!("Saved credentials for '{}' in Windows Credential Manager.", cfg.vpn_name);
    Ok(cfg)
}

#[cfg(windows)]
fn load_required_config() -> Result<VpnConfig, String> {
    credman::load_config()?.ok_or_else(|| {
        "VPnErrr is not configured yet. Run vpnerrr.exe --setup first.".to_string()
    })
}

#[cfg(windows)]
fn connect_with(cfg: &VpnConfig) -> Result<(), String> {
    let totp = parse_totp(&cfg.secret)?;
    let code = generate_code_with_wait(&totp, |delay| {
        println!(
            "Waiting {}s for fresh TOTP window...",
            delay.as_secs()
        );
    });
    println!("Connecting to '{}'...", cfg.vpn_name);
    ras::connect(&cfg.vpn_name, &cfg.username, &code)?;
    println!("Connected to '{}'.", cfg.vpn_name);
    Ok(())
}

#[cfg(windows)]
fn disconnect_with(cfg: &VpnConfig) -> Result<(), String> {
    println!("Disconnecting '{}'...", cfg.vpn_name);
    if ras::disconnect(&cfg.vpn_name)? {
        println!("Disconnected '{}'.", cfg.vpn_name);
    } else {
        println!("'{}' is not connected.", cfg.vpn_name);
    }
    Ok(())
}

#[cfg(windows)]
pub fn run(action: Action) -> Result<(), String> {
    match action {
        Action::Help => {
            println!("{}", help_text());
            Ok(())
        }
        Action::Setup => {
            run_setup()?;
            Ok(())
        }
        Action::Toggle => {
            let cfg = match credman::load_config()? {
                Some(existing) => existing,
                None => {
                    let created = run_setup()?;
                    let answer = prompt_line("Connect now? [Y/n]: ")?;
                    if answer.is_empty() || answer.eq_ignore_ascii_case("y") {
                        connect_with(&created)?;
                        thread::sleep(TOGGLE_DONE_PAUSE);
                    }
                    return Ok(());
                }
            };

            if ras::is_connected(&cfg.vpn_name)? {
                disconnect_with(&cfg)?;
            } else {
                connect_with(&cfg)?;
            }
            thread::sleep(TOGGLE_DONE_PAUSE);
            Ok(())
        }
        Action::Connect => {
            let cfg = load_required_config()?;
            if ras::is_connected(&cfg.vpn_name)? {
                println!("'{}' is already connected.", cfg.vpn_name);
                return Ok(());
            }
            connect_with(&cfg)
        }
        Action::Disconnect => {
            let cfg = load_required_config()?;
            disconnect_with(&cfg)
        }
        Action::Status => {
            let cfg = load_required_config()?;
            let state = if ras::is_connected(&cfg.vpn_name)? {
                "connected"
            } else {
                "disconnected"
            };
            println!("{}: {state}", cfg.vpn_name);
            Ok(())
        }
        Action::Delete => {
            if credman::delete_config()? {
                println!("Removed VPnErrr credentials from Windows Credential Manager.");
            } else {
                println!("No saved VPnErrr credentials found.");
            }
            Ok(())
        }
    }
}

#[cfg(not(windows))]
pub fn run(action: Action) -> Result<(), String> {
    match action {
        Action::Help => {
            println!("{}", help_text());
            Ok(())
        }
        _ => Err("VPnErrr only supports Windows.".to_string()),
    }
}
