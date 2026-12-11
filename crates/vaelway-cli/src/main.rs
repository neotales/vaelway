//! Agent-friendly Vaelway command line entrypoint.

mod auth_cmd;
mod cli;
mod client;
mod commands;
mod doctor;
mod explain;
mod output;

use std::process::ExitCode;

use clap::Parser;

#[tokio::main]
#[allow(deprecated)] // WU-9 mandates the workspace's single ring provider.
async fn main() -> ExitCode {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let args = match cli::Cli::try_parse() {
        Ok(args) => args,
        Err(error) => {
            let json = std::env::args_os().any(|arg| arg == "--json");
            if json {
                let report = if error.use_stderr() {
                    serde_json::json!({"ok": false, "error": error.to_string(), "issues": []})
                } else {
                    serde_json::json!({"ok": true, "help": error.to_string()})
                };
                output::print(true, &report);
            } else {
                let _ = error.print();
            }
            return ExitCode::from(if error.use_stderr() { 2 } else { 0 });
        }
    };
    match commands::run(&args).await {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            output::print(
                args.json,
                &serde_json::json!({
                    "ok": false, "error": format!("{error:#}"), "issues": []
                }),
            );
            ExitCode::FAILURE
        }
    }
}
