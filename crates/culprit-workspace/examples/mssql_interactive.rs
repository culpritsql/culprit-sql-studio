//! Exercises the provider's interactive calls against `CULPRIT_MSSQL_ADO`. Development aid.
//!
//! cargo run -p culprit-workspace --example mssql_interactive -- probe
//! cargo run -p culprit-workspace --example mssql_interactive -- run "SELECT TOP 5 name FROM sys.tables"
//! cargo run -p culprit-workspace --example mssql_interactive -- explain "SELECT …"
//! cargo run -p culprit-workspace --example mssql_interactive -- analyze "SELECT …"
//! cargo run -p culprit-workspace --example mssql_interactive -- live

use culprit_model::interactive::ExplainMode;
use culprit_workspace::{connstr, registry};

#[tokio::main]
async fn main() {
    let ado = std::env::var("CULPRIT_MSSQL_ADO").map(culprit_model::Secret::from).expect("set CULPRIT_MSSQL_ADO");
    let mut args = std::env::args().skip(1);
    let command = args.next().unwrap_or_else(|| "probe".into());
    let sql = args.next().unwrap_or_default();
    let id = culprit_portable_roster::engine_ids::MSSQL;
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&id))
        .expect("the installed roster includes SQL Server");
    let (spec, _) = connstr::parse_secret_in(&ado, Some(id), &roster).expect("valid ADO string");
    let provider = registry::provider(&spec).expect("valid spec");
    let output = match command.as_str() {
        "probe" => provider.probe().await.map(|v| serde_json::to_value(v).unwrap()),
        "run" => provider.run(&sql, 200).await.map(|v| serde_json::to_value(v).unwrap()),
        "explain" => provider.explain(&sql, ExplainMode::Estimated).await.map(|mut p| {
            p.edit_portable(|plan_fields| {
                plan_fields.raw = None;
                Ok(())
            })
            .unwrap();
            serde_json::to_value(p).unwrap()
        }),
        "analyze" => provider.explain(&sql, ExplainMode::Analyze).await.map(|mut p| {
            p.edit_portable(|plan_fields| {
                plan_fields.raw = None;
                Ok(())
            })
            .unwrap();
            serde_json::to_value(p).unwrap()
        }),
        "live" => provider.live().await.map(|v| serde_json::to_value(v).unwrap()),
        other => panic!("unknown command {other}"),
    };
    match output {
        Ok(value) => println!("{}", serde_json::to_string_pretty(&value).unwrap()),
        Err(err) => {
            eprintln!(
                "{}: {} | {}",
                serde_json::to_string(&err.code).unwrap_or_default(),
                err.message,
                err.hint.unwrap_or_default()
            );
            std::process::exit(1);
        }
    }
}
