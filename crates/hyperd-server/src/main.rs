//! `hyperd` CLI and MCP gateway binary.
//!
//! Planned Phase 2 scope: `clap` CLI (`serve`, `validate`, `doctor`) hosting an `rmcp` server
//! over both Streamable HTTP (Axum JWT middleware) and `stdio`.

use std::env;
use std::process::ExitCode;

const VERSION: &str = env!("CARGO_PKG_VERSION");

const USAGE: &str = "\
hyperd - single governed MCP endpoint powered by Apache DataFusion

USAGE:
    hyperd [OPTIONS]

OPTIONS:
    -h, --help       Print help information
    -V, --version    Print version information

STATUS:
    Phase 0 Cargo workspace scaffold. Server commands (`serve`, `validate`,
    `doctor`) arrive in Phase 2.";

fn format_output(args: &[String]) -> Result<String, String> {
    match args.first().map(String::as_str) {
        Some("-V" | "--version") => Ok(format!("hyperd {VERSION}")),
        Some("-h" | "--help") | None => Ok(USAGE.to_owned()),
        Some(other) => Err(format!(
            "unknown argument: {other}\n\nRun `hyperd --help` for usage."
        )),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match format_output(&args) {
        Ok(msg) => {
            println!("{msg}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_flag_prints_binary_and_version() {
        let out = format_output(&["--version".to_owned()]).expect("version output");
        assert_eq!(out, format!("hyperd {}", env!("CARGO_PKG_VERSION")));
        assert_eq!(hyperd_registry::CRATE_NAME, "hyperd-registry");
    }

    #[test]
    fn help_flag_prints_usage() {
        let out = format_output(&["--help".to_owned()]).expect("help output");
        assert!(out.contains("USAGE:"));
        assert!(out.contains("hyperd"));
    }

    #[test]
    fn unknown_arg_returns_error() {
        let err = format_output(&["--nope".to_owned()]).expect_err("should fail");
        assert!(err.contains("unknown argument: --nope"));
    }
}
