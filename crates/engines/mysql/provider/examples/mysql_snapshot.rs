//! Print a snapshot of a MySQL database as JSON.
//!
//! CULPRIT_MYSQL_URL='mysql://root:…@127.0.0.1:33306/shop' cargo run -p culprit-mysql-provider --example mysql_snapshot

use culprit_core::{AuthKind, ConnectionSpec, Environment, SnapshotOptions};
use culprit_mysql_provider::MysqlProvider;
use mysql_async::Opts;

#[tokio::main]
async fn main() -> std::result::Result<(), Box<dyn std::error::Error>> {
    let url =
        std::env::var("CULPRIT_MYSQL_URL").map(culprit_core::Secret::from).map_err(|_| "set CULPRIT_MYSQL_URL")?;
    let opts = Opts::from_url(url.expose_secret())?;
    let spec = ConnectionSpec {
        engine: Some(culprit_core::engine_ids::MYSQL),
        host: opts.ip_or_hostname().to_string(),
        port: Some(opts.tcp_port()),
        database: opts.db_name().map(str::to_string),
        user: opts.user().map(str::to_string),
        auth: if opts.pass().is_some() { AuthKind::Password } else { AuthKind::None },
        environment: Environment::Local,
        password: opts.pass().map(Into::into),
        ..Default::default()
    };
    let provider = MysqlProvider::new(&spec)?;
    let snapshot = provider
        .acquire("mysql-demo", &SnapshotOptions::default(), culprit_core::telemetry::check_mysql_event_wire_size)
        .await
        .map(culprit_core::SnapshotAcquisition::from_mysql)
        .and_then(|input| input.compose(provider.engine(), &culprit_portable_roster::builtin_roster()))?;
    println!("{}", serde_json::to_string_pretty(&snapshot)?);
    Ok(())
}
