mod app;
mod cli;
mod config;
mod ras_errors;
mod totp;
#[cfg(windows)]
mod win;

use cli::{parse_args, Action};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let is_double_click_mode = args.is_empty();

    let action = match parse_args(&args) {
        Ok(action) => action,
        Err(err) => {
            eprintln!("{err}");
            if is_double_click_mode {
                app::pause_for_enter();
            }
            std::process::exit(1);
        }
    };

    if let Err(err) = app::run(action) {
        eprintln!("Error: {err}");
        if action == Action::Toggle || action == Action::Setup {
            app::pause_for_enter();
        }
        std::process::exit(1);
    }
}
