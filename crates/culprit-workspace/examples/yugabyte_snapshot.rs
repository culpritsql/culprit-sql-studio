//! Disposable dev/yugabyte verification; the provider itself never reads process environment credentials.
use culprit_model::{Environment, interactive::ExplainMode, snapshot_options::SnapshotOptions};
use culprit_protocol::connection::ConnectionSpec;
use culprit_workspace::registry;

#[tokio::main]
async fn main() {
    let mut spec = ConnectionSpec {
        engine: Some(culprit_portable_roster::engine_ids::YUGABYTE),
        host: "127.0.0.1".into(),
        port: Some(std::env::var("CULPRIT_YSQL_TEST_PORT").expect("set CULPRIT_YSQL_TEST_PORT").parse().unwrap()),
        database: Some("culprit_yugabyte".into()),
        user: Some("yugabyte".into()),
        environment: Environment::Local,
        ..Default::default()
    };
    spec.options.insert("sslmode".into(), "disable".into());
    let provider = registry::provider(&spec).unwrap();
    let args: Vec<_> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("probe") => provider.probe().await.map(|v| serde_json::to_string_pretty(&v).unwrap()),
        Some("live") => provider.live().await.map(|v| serde_json::to_string_pretty(&v).unwrap()),
        Some("analyze") => provider
            .explain(args.get(1).expect("SQL"), ExplainMode::Analyze)
            .await
            .map(|v| serde_json::to_string_pretty(&v).unwrap()),
        _ => provider
            .acquire("yugabyte-demo", &SnapshotOptions::default())
            .await
            .and_then(|input| input.compose(provider.engine(), &culprit_portable_roster::builtin_roster()))
            .map(|v| serde_json::to_string_pretty(&v).unwrap()),
    };
    match result {
        Ok(s) => println!("{s}"),
        Err(e) => {
            eprintln!("{}", serde_json::to_string(&e).unwrap());
            std::process::exit(1)
        }
    }
}
