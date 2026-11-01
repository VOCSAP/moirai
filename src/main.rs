use std::process::ExitCode;

fn main() -> ExitCode {
    eprintln!("usage: moira <command> [args]");
    eprintln!("moira: no command is implemented yet");
    ExitCode::from(2)
}
