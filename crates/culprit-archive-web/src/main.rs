mod server;

use clap::Parser;
use culprit_archive_web::{
    ArchiveApi, ArchiveWebApp, ArchiveWebOptions, EvidenceConfig, EvidenceRuntime, evidence_runtime,
};
use culprit_model::{
    error::{Error, Result},
    t,
};
use culprit_warehouse::replay::EvidenceService;
use std::{net::SocketAddr, path::PathBuf, process::ExitCode, sync::Arc, time::Duration};
use tokio::net::TcpListener;

const WORKER_SHUTDOWN_GRACE: Duration = Duration::from_secs(1);

#[derive(Parser)]
#[command(name = "culprit-archive-web", version, about = t!("archive_web.cli.about"))]
struct Cli {
    /// Path to the read-only EvidenceConfig JSON file (warehouse + recovery credentials only).
    #[arg(long, value_name = "FILE")]
    config: PathBuf,
    /// Display name for the archive connection in the web UI.
    #[arg(long, default_value = "archive")]
    name: String,
    /// Socket address to listen on (loopback by default).
    #[arg(long, default_value = "127.0.0.1:8080")]
    bind: SocketAddr,
    /// Built frontend bundle directory (`app/dist`).
    #[arg(long, value_name = "DIR")]
    ui_dist: Option<PathBuf>,
    /// Required reverse-proxy identity header (e.g. X-MS-CLIENT-PRINCIPAL-ID or X-Forwarded-User).
    #[arg(long, value_name = "HEADER")]
    require_auth_header: Option<String>,
    #[arg(long, value_name = "ORIGIN", help = t!("archive_web.cli.public_origin"))]
    public_origin: Vec<String>,
    /// Explicitly allow non-loopback binding without a reverse-proxy auth header.
    #[arg(long)]
    allow_unauthenticated_network: bool,
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("culprit-archive-web: {}", err.message);
            if let Some(hint) = err.hint {
                eprintln!("{hint}");
            }
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    let runtime = tokio::runtime::Runtime::new().map_err(|error| Error::internal(error.to_string()))?;
    let result = runtime.block_on(start(cli));
    // A native call can outlive an aborted request after the reported drain deadline.
    // Avoid an unbounded second wait in Runtime::drop.
    runtime.shutdown_timeout(WORKER_SHUTDOWN_GRACE);
    result
}

async fn start(cli: Cli) -> Result<()> {
    let options = ArchiveWebOptions {
        connection_name: cli.name,
        bind: cli.bind,
        ui_dist: cli.ui_dist,
        require_auth_header: cli.require_auth_header,
        public_origins: cli.public_origin.iter().map(|value| value.parse()).collect::<Result<_>>()?,
        allow_unauthenticated_network: cli.allow_unauthenticated_network,
    };
    options.validate()?;
    let config = EvidenceConfig::from_file(&cli.config)?;
    let roster = Arc::new(culprit_portable_roster::builtin_roster());
    let runtime = configure_runtime(evidence_runtime(roster.clone()));
    let connection = ArchiveApi::connection_info_from_config(&options.connection_name, &config, &runtime)?;
    let mut service = Arc::new(runtime.evidence(&config)?);
    let listener = TcpListener::bind(options.bind).await.map_err(|err| Error::internal(err.to_string()))?;
    let api = ArchiveApi::new(connection, service.clone(), service.clone(), roster);
    let app = Arc::new(ArchiveWebApp::new(api, options));
    // Exclusive ownership prevents new dispatch while both transports report their native worker state.
    server::serve(listener, app, move || Arc::get_mut(&mut service).is_some_and(EvidenceService::can_retire)).await
}

fn configure_runtime(runtime: EvidenceRuntime) -> EvidenceRuntime {
    #[cfg(feature = "auth-aws")]
    let aws_runner: Option<Arc<dyn culprit_auth::CommandRunner>> =
        Some(Arc::new(culprit_process::ProgramRunner::with_builder(|| {
            let home =
                std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).map(std::path::PathBuf::from);
            culprit_process::program::Cli::Aws.command(home.as_deref(), &[])
        })));
    #[cfg(not(feature = "auth-aws"))]
    let aws_runner: Option<Arc<dyn culprit_auth::CommandRunner>> = None;
    runtime.with_credential_providers(culprit_store_registry::builtin_credential_registry(aws_runner))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_origins_are_repeatable_and_require_an_exact_http_origin() {
        let cli = Cli::try_parse_from([
            "culprit-archive-web",
            "--config",
            "example.json",
            "--public-origin",
            "https://archive.example",
            "--public-origin",
            "http://[2001:db8::1]:8080",
        ])
        .unwrap();
        assert_eq!(cli.public_origin.len(), 2);
        for value in cli.public_origin {
            assert!(value.parse::<culprit_archive_web::PublicOrigin>().is_ok());
        }
        for value in [
            "archive.example",
            "ftp://archive.example",
            "https://*.example",
            "https://user@archive.example",
            "https://archive.example/path",
            "https://archive.example?q",
            "https://archive.example#x",
            "https://archive.example:65536",
            "https://[::1",
            "https://[]",
        ] {
            let Err(error) = value.parse::<culprit_archive_web::PublicOrigin>() else {
                panic!("invalid public origin accepted");
            };
            assert!(error.message.contains("--public-origin"));
            assert!(error.message.contains("scheme://host[:port]"));
            assert!(!error.message.contains(value));
        }
    }
}
