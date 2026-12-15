# <img src="assets/vpn_lock.svg" alt="VPnErrr icon" width="28" height="28" align="absmiddle" /> VPnErrr

A tiny, one-shot Windows app (written in Rust) that toggles a Windows IKEv2 VPN connection where the username is fixed and the password is a TOTP code.

It does **not** run in the background — launch it, it generates a live TOTP in memory, connects (or disconnects if already connected), shows the result briefly, and exits.

## Download

1. Grab `vpnerrr.exe` from the latest **Releases** page, or from the **Actions** tab → latest `Build Windows Binary` run → `vpnerrr-windows-x86_64` artifact.
2. Put `vpnerrr.exe` anywhere convenient (and optionally pin a shortcut to your taskbar or Start menu).

## Prerequisite

Connect to the VPN once through Windows Settings first so the server certificate is trusted, and leave **Remember my sign-in info** unchecked (otherwise Windows can cache a stale TOTP code).

## Usage

### First-time setup
Double-click `vpnerrr.exe` (or run `vpnerrr.exe --setup`) and enter:
1. Your exact Windows VPN profile name (check via `Get-VpnConnection` in PowerShell).
2. Your VPN username.
3. Your TOTP secret (hidden input; accepts either a raw Base32 secret or an `otpauth://totp/...` URI).

Credentials are stored in **Windows Credential Manager** (`VPnErrr`), DPAPI-encrypted to your signed-in Windows account. No plaintext config file is created.

### Everyday use
Double-click `vpnerrr.exe`:
- If disconnected: generates the current TOTP (waiting briefly if fewer than 3 seconds remain in the window) and dials via Windows' native `RasDialW` API.
- If connected: disconnects cleanly via `RasHangUpW`.

### CLI flags

| Command | Action |
|---|---|
| `vpnerrr.exe` | Toggle VPN connection (runs setup if unconfigured) |
| `vpnerrr.exe --setup` | Configure or update saved profile, username, and TOTP secret |
| `vpnerrr.exe --connect` | Connect to the configured VPN |
| `vpnerrr.exe --disconnect` | Disconnect from the configured VPN |
| `vpnerrr.exe --status` | Print current connection status |
| `vpnerrr.exe --delete` | Remove saved credentials from Windows Credential Manager |
| `vpnerrr.exe --help` | Show usage text |

## How it works

- Calls `CredReadW` / `CredWriteW` / `CredDeleteW` directly (Windows Credential Manager).
- Calls `RasEnumConnectionsW` / `RasDialW` / `RasHangUpW` directly — never spawns `rasdial.exe` with the TOTP code in command-line arguments.
- Never prints the TOTP secret or generated code, and zeroizes secret/password buffers in memory after use.
- Common Windows RAS error codes (`623`, `691`, `756`, `800`, `809`, `812`) are mapped to plain hints.

## Building

Everything builds on GitHub Actions (`windows-latest`). Push to `main` (or trigger `Build Windows Binary` manually) to produce a fresh `vpnerrr-windows-x86_64` artifact, or push a `v*` tag to publish a GitHub Release with `vpnerrr.exe` attached.

## Credits

App icon glyph based on Google Material Symbols Rounded `vpn_lock` (Apache License 2.0).
