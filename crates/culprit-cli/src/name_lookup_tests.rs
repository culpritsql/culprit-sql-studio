//! A command finds the connection it was given once, then keeps it. Between two lookups the name can move to another
//! server, so the second half of the command would work on, or be shown as, a database nobody asked about.

use std::sync::Arc;

use clap::Parser;
use culprit_core::{LiveState, SnapshotAcquisition, SnapshotDraft};
use culprit_model::{
    AuthKind, Engine, ServerInfo,
    engine_access::EngineAccess,
    error::Result,
    interactive::{ExplainMode, ResultSet},
    snapshot_options::SnapshotOptions,
};
use culprit_portable_roster::{BuiltinPlan, builtin_roster, engine_ids::MSSQL};
use culprit_protocol::SourceShutdown;
use culprit_workspace::{
    NewConnection, Provider, ProviderConstructionPolicy, ProviderReads, ProviderRegistration, Workspace,
    secrets::Memory, store::name_lookups,
};

use crate::{
    Cli, Command,
    collect_cmd::CollectCommand,
    output::{Format, Out},
};

/// Commands that look a name up more than once, with how often they do.
const LOOKS_UP_AGAIN: &[(&str, usize)] = &[
    // Each side of a comparison is a name of its own.
    ("plan diff shop:{query} shop:{query}", 2),
];

const INDEX: &str = "CREATE INDEX i ON t (c)";

const COMMANDS: &[&str] = &[
    "scan shop",
    "scan shop --full",
    "doctor shop",
    "dashboard shop",
    "dashboard shop --scan",
    "findings shop",
    "top shop",
    "indexes shop",
    "digest shop",
    "export shop",
    "waits shop",
    "waits shop --now",
    "live shop",
    "blocking shop",
    "deadlocks shop",
    "changes shop --no-cloud",
    "events shop --no-cloud",
    "cloud shop",
    "mark shop deployed",
    "mark shop --list",
    "catalog shop",
    "run shop --sql SELECT",
    "explain shop --sql SELECT",
    "explain shop --sql SELECT --analyze",
    "explain shop --sql SELECT --with-index {index}",
    "explain shop --query-id {query}",
    "explain shop --query-id {query} --analyze",
    "explain shop --query-id {query} --with-index {index}",
    "verify shop",
    "lint-sql shop --sql SELECT",
    "plan show shop:{query}",
    "plan diff shop:{query} shop:{query}",
    "live shop --progress 71",
    "conn test shop",
    "conn set shop --env staging",
    "collect once shop --collection activity --output {output}",
];

struct Reads;

fn snapshot() -> SnapshotDraft {
    serde_json::from_str(include_str!("../../../fixtures/mssql-demo.json")).unwrap()
}

#[async_trait::async_trait]
impl culprit_workspace::ScanSource for Reads {
    fn engine(&self) -> Engine {
        builtin_roster().require(&MSSQL).unwrap()
    }
    fn source_shutdown(&self) -> SourceShutdown {
        SourceShutdown::Quiescent
    }
    async fn probe(&self) -> Result<ServerInfo> {
        Ok(snapshot().server)
    }
    async fn acquire(&self, _: &str, options: &SnapshotOptions) -> Result<SnapshotAcquisition> {
        let mut snapshot = snapshot();
        snapshot.taken_at = chrono::Utc::now().to_rfc3339();
        snapshot.options = Some(options.clone());
        SnapshotAcquisition::from_snapshot(snapshot)
    }
}

#[async_trait::async_trait]
impl ProviderReads for Reads {
    async fn deadlocks_in(&self, _: f64, _: EngineAccess) -> Result<culprit_model::plan::DeadlockReport> {
        Ok(Default::default())
    }
}

#[async_trait::async_trait]
impl culprit_workspace::QuerySession for Reads {
    async fn explain(&self, _: &str, _: ExplainMode) -> Result<BuiltinPlan> {
        Ok(snapshot().workload.unwrap().queries.into_iter().find_map(|query| query.plan).unwrap())
    }
    async fn live(&self) -> Result<LiveState> {
        let mut live: serde_json::Value =
            serde_json::from_str(include_str!("../../../fixtures/live.sample.json")).unwrap();
        Ok(serde_json::from_value(live["mssql"].take()).unwrap())
    }
    async fn run(&self, _: &str, _: usize) -> Result<ResultSet> {
        Ok(ResultSet { columns: vec![], rows: vec![], truncated: false, elapsed_ms: 0.0, messages: vec![] })
    }
}

impl Provider for Reads {}

fn scanned(directory: &std::path::Path) -> Workspace {
    let ws = Workspace::create_in(directory, Arc::new(builtin_roster()), Arc::new(Memory::default()))
        .unwrap()
        .with_provider(
            MSSQL,
            ProviderRegistration::new(
                MSSQL,
                Arc::new(|_, _| Ok(Box::new(Reads) as Box<dyn Provider>)),
                ProviderConstructionPolicy::DeferredNativeWork,
                vec![],
            )
            .unwrap(),
        )
        .unwrap();
    let shop = NewConnection {
        name: "shop".into(),
        input: "Server=fixture.invalid;Database=fixture".into(),
        auth: Some(AuthKind::PASSWORD),
        ..Default::default()
    };
    ws.connections().add(shop).unwrap();
    let fixture = concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/mssql-demo.json");
    let report = ws.reports().analyze_file(fixture.as_ref()).unwrap();
    culprit_workspace::reports::save_for_connection(&ws, "shop", &report).unwrap();
    ws
}

#[tokio::test]
async fn a_command_looks_its_connection_up_once() {
    let query = snapshot().workload.unwrap().queries.into_iter().find(|q| q.plan.is_some()).unwrap().id;
    let mut wrong = Vec::new();
    for command in COMMANDS {
        let home = tempfile::tempdir().unwrap();
        let directory = home.path().join("workspace");
        let ws = scanned(&directory);
        name_lookups::take(&directory, "shop");
        let output = home.path().join("capture").display().to_string();
        let words = command
            .split(' ')
            .map(|word| word.replace("{query}", &query).replace("{index}", INDEX).replace("{output}", &output));
        let words = std::iter::once("culprit".to_string()).chain(words);
        let out = Out::new(Format::Json);
        // Some of these end in a refusal, such as the cloud metrics of a server that is in no cloud.
        let _ = match Cli::try_parse_from(words).unwrap().command {
            // It opens the workspace itself, for the identity file it may be given.
            Command::Collect(CollectCommand::Once(args)) => crate::collect_cmd::once(&ws, args, &out).await,
            command => crate::dispatch(command, ws, &out).await,
        };
        let lookups = name_lookups::take(&directory, "shop");
        let allowed = LOOKS_UP_AGAIN.iter().find(|(name, _)| name == command).map_or(1, |(_, times)| *times);
        if lookups != allowed {
            wrong.push(format!("`culprit {command}` looked the connection up {lookups} times, not {allowed}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
