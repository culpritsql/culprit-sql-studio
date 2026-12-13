//! Print a snapshot of the database at `CULPRIT_PG_URL` as JSON.
//!
//! CULPRIT_PG_URL='postgres://user:pass@localhost:5432/db?sslmode=disable' cargo run -p culprit-workspace --example postgres_snapshot
//!
//! Other provider calls, for poking at a server by hand: `-- probe`, `-- live`, `-- explain <sql>`, `-- analyze <sql>`, `-- run <sql>`.

use culprit_portable_roster::engine_ids;

use culprit_model::{Environment, interactive::ExplainMode, snapshot_options::SnapshotOptions};
use culprit_workspace::{connstr, registry};

#[tokio::main]
async fn main() {
    let url = std::env::var("CULPRIT_PG_URL")
        .map(culprit_model::Secret::from)
        .expect("set CULPRIT_PG_URL to a postgres:// URL");
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap();
    let (mut spec, _) = connstr::parse_secret_in(&url, Some(engine_ids::POSTGRES), &roster)
        .expect("CULPRIT_PG_URL is not a valid PostgreSQL connection");
    spec.environment = Environment::Local;
    spec.options.entry("sslmode".into()).or_insert_with(|| "prefer".into());
    let provider = registry::provider(&spec).unwrap_or_else(|e| panic!("{e}"));
    let args: Vec<String> = std::env::args().skip(1).collect();
    let sql = args.get(1).cloned().unwrap_or_default();
    let connection = std::env::var("CULPRIT_CONNECTION").unwrap_or_else(|_| "postgres-demo".into());
    let output = match args.first().map(String::as_str) {
        None | Some("snapshot") => provider
            .acquire(&connection, &SnapshotOptions::default())
            .await
            .and_then(|input| input.compose(provider.engine(), &roster))
            .map(|v| serde_json::to_string_pretty(&v).unwrap()),
        Some("probe") => provider.probe().await.map(|v| serde_json::to_string_pretty(&v).unwrap()),
        Some("live") => provider.live().await.map(|v| serde_json::to_string_pretty(&v).unwrap()),
        Some("deadlocks") => provider
            .deadlocks_in(24.0, culprit_model::engine_access::EngineAccess::admitted(provider.engine()))
            .await
            .map(|v| serde_json::to_string_pretty(&v).unwrap()),
        Some("explain") => {
            provider.explain(&sql, ExplainMode::Estimated).await.map(|v| serde_json::to_string_pretty(&v).unwrap())
        }
        Some("analyze") => {
            provider.explain(&sql, ExplainMode::Analyze).await.map(|v| serde_json::to_string_pretty(&v).unwrap())
        }
        Some("run") => provider.run(&sql, 5).await.map(|v| serde_json::to_string_pretty(&v).unwrap()),
        Some(other) => panic!("unknown command `{other}`"),
    };
    match output {
        Ok(text) => println!("{text}"),
        Err(e) => {
            eprintln!("{}", serde_json::to_string(&e).unwrap());
            std::process::exit(1);
        }
    }
}
