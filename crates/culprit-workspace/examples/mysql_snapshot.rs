//! Print a snapshot of the MySQL database at CULPRIT_MYSQL_URL as JSON.

use culprit_model::Secret;
use culprit_model::{Environment, snapshot_options::SnapshotOptions};
use culprit_portable_roster::engine_ids;
use culprit_workspace::{connstr, registry};

#[tokio::main]
async fn main() -> std::result::Result<(), Box<dyn std::error::Error>> {
    let url = std::env::var("CULPRIT_MYSQL_URL").map(Secret::from).map_err(|_| "set CULPRIT_MYSQL_URL")?;
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::MYSQL])?;
    let (mut spec, _) = connstr::parse_secret_in(&url, Some(engine_ids::MYSQL), &roster)?;
    spec.environment = Environment::Local;
    let provider = registry::provider(&spec)?;
    let snapshot =
        provider.acquire("mysql-demo", &SnapshotOptions::default()).await?.compose(provider.engine(), &roster)?;
    println!("{}", serde_json::to_string_pretty(&snapshot)?);
    Ok(())
}
