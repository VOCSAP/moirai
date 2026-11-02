use std::process::ExitCode;

use moira::caller::{self, Env, ProcInfo};
use moira::cli::{self, Context};
use moira::folders::SystemFolders;
use moira::hooks;
use moira::paths::Dirs;
use moira::purge;

fn main() -> ExitCode {
    let started_at = std::time::Instant::now();
    if let Err(msg) = hooks::startup_check() {
        eprintln!("moira: {msg}");
        return ExitCode::from(2);
    }
    let args: Vec<String> = std::env::args_os().skip(1).map(|a| a.to_string_lossy().into_owned()).collect();
    match args.first().map(String::as_str) {
        Some("paths") => paths(),
        _ => command(&args, started_at),
    }
}

fn command(args: &[String], started_at: std::time::Instant) -> ExitCode {
    let ancestors = || match hooks::fake_chain() {
        Some(names) => Some(
            names
                .into_iter()
                .enumerate()
                .map(|(i, image)| ProcInfo {
                    pid: 1000 + i as u32,
                    parent: 1001 + i as u32,
                    exe: image.rsplit('\\').next().unwrap_or_default().to_string(),
                    image: Some(image),
                })
                .collect(),
        ),
        None => caller::process_chain(),
    };
    let ctx = Context {
        env: Env::from_process(),
        cwd: std::env::current_dir().unwrap_or_default(),
        folders: &SystemFolders,
        dirs: None,
        now: hooks::now(),
        ancestors: &ancestors,
        hosts: &caller::HostPaths::from_system,
        confirmer: &moira::confirm::ConsoleConfirmer::from_hooks(),
        fault: hooks::fault(),
        trash_root: hooks::trash_root(),
    };
    let code = deliver(cli::run(args, &ctx));
    if args.first().map(String::as_str) == Some("rm") {
        purge::incremental(&ctx, started_at);
    }
    code
}

fn deliver(result: Result<String, cli::Failure>) -> ExitCode {
    ExitCode::from(cli::deliver(&mut std::io::stdout(), &mut std::io::stderr(), result))
}

fn paths() -> ExitCode {
    deliver(match Dirs::resolve(&SystemFolders) {
        Ok(d) => Ok(format!(
            "build={}\nhooks={}\nconfig={}\ndb={}\n",
            hooks::BUILD,
            hooks::active(),
            d.config_file().display(),
            d.db_file().display()
        )),
        Err(e) => Err(cli::Failure {
            code: 1,
            stdout: String::new(),
            stderr: format!("moira: refused: {e}\n"),
        }),
    })
}
