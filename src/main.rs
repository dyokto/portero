//! The portero binary: `portero <config.toml>`, or `portero --check <config.toml>`
//! to validate a configuration without starting.

use std::process::ExitCode;

fn usage() -> ExitCode {
    eprintln!("usage: portero [--check] <config.toml>\n       portero --version");
    ExitCode::from(2)
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (check, path) = match args.as_slice() {
        [flag] if flag == "--version" => {
            println!("portero {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        [flag, path] if flag == "--check" => (true, path),
        [path] if !path.starts_with('-') => (false, path),
        _ => return usage(),
    };
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("{path}: {e}");
            return ExitCode::FAILURE;
        }
    };
    let config = match portero::config::Config::parse(&text) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{path}: {e}");
            return ExitCode::FAILURE;
        }
    };
    if check {
        println!("{path}: ok");
        return ExitCode::SUCCESS;
    }
    let tracer = match portero::telemetry::init(&config.telemetry) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    let result = async {
        let enforcer = portero::server::build(&config).await?;
        portero::server::serve(&config, enforcer).await
    }
    .await;
    if let Some(provider) = tracer {
        let _ = provider.shutdown();
    }
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!(error = %e, "portero stopped");
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
