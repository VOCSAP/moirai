use std::process::ExitCode;

use moira::folders::SystemFolders;
use moira::hooks;
use moira::paths::Dirs;

fn main() -> ExitCode {
    if let Err(msg) = hooks::startup_check() {
        eprintln!("moira: {msg}");
        return ExitCode::from(2);
    }
    match std::env::args().nth(1).as_deref() {
        Some("paths") => paths(),
        _ => {
            eprintln!("usage: moira paths");
            eprintln!("moira: no other command is implemented yet");
            ExitCode::from(2)
        }
    }
}

fn paths() -> ExitCode {
    match Dirs::resolve(&SystemFolders) {
        Ok(d) => {
            println!("build={}", hooks::BUILD);
            println!("hooks={}", hooks::active());
            println!("config={}", d.config_file().display());
            println!("db={}", d.db_file().display());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("moira: refused: {e}");
            ExitCode::from(1)
        }
    }
}
