//! One set of populated, engine-owned snapshots for both library and process boundary checks.
use super::disclosure_probe::*;
use culprit_core::{Observation, ObservationBody, RecordedSourceAcquisition, SnapshotDraft};
use culprit_model::{
    EngineId, LocalizedText,
    catalog::{IndexStat, options::partition_bound},
    coverage::{SourceOutcome, SourceState},
    identity::DatabaseIdentity,
    resources::{OpenTransaction, Replica, ReplicaRole},
    workload::LoggedFailure,
};
use culprit_portable_roster::engine_ids;
use serde_json::Value;
use std::collections::BTreeSet;

const INDEX: &str = "zzqindxff37pq";

pub fn engines() -> [EngineId; 6] {
    [
        engine_ids::MSSQL,
        engine_ids::POSTGRES,
        engine_ids::YUGABYTE,
        engine_ids::MYSQL,
        engine_ids::SQLITE,
        engine_ids::CLICKHOUSE,
    ]
}

pub fn demo(engine: &EngineId) -> &'static str {
    if engine == &engine_ids::MSSQL {
        include_str!("../../fixtures/mssql-demo.json")
    } else if engine == &engine_ids::POSTGRES {
        include_str!("../../fixtures/postgres-demo.json")
    } else if engine == &engine_ids::YUGABYTE {
        include_str!("../../fixtures/yugabyte-demo.json")
    } else if engine == &engine_ids::MYSQL {
        include_str!("../../fixtures/mysql-demo.json")
    } else if engine == &engine_ids::SQLITE {
        include_str!("../../fixtures/sqlite-demo.json")
    } else if engine == &engine_ids::CLICKHOUSE {
        include_str!("../../fixtures/clickhouse-demo.json")
    } else {
        panic!("no demo snapshot for {}", engine.as_str());
    }
}

pub fn markup_probe() -> String {
    format!("note zzq<img9m and zzq](http://evil9m {VALUE}")
}

pub fn marked_snapshot(engine: &EngineId) -> SnapshotDraft {
    marked_snapshot_with_sql(engine, planted_sql())
}

pub fn marked_snapshot_with_sql(engine: &EngineId, sql: String) -> SnapshotDraft {
    let mut snapshot: SnapshotDraft = serde_json::from_str(demo(engine)).expect("demo snapshot");
    assert_eq!(&snapshot.server.engine, engine, "wrong fixture owner");
    assert_eq!(snapshot.identity.as_ref().map(|identity| &identity.engine), Some(engine));
    assert!(violation(&sql).is_some(), "the test statement must contain private input");
    snapshot.server.database = DATABASE.into();
    let identity = if engine == &engine_ids::SQLITE {
        DatabaseIdentity::file(engine.clone(), DATABASE, format!("/{TENANT}/{HOST}/{DATABASE}.db"))
    } else {
        DatabaseIdentity::server(engine.clone(), DATABASE, HOST, 1, Some(TENANT.into()))
    };
    snapshot.bind_identity(identity);
    let workload = snapshot.workload.as_mut().expect("each engine fixture must exercise the statement publisher");
    workload.source.push_str(&format!(" (node {NODE}); role {ROLE} only"));
    if let Some(counters) = &mut workload.counter_set {
        // A node without its start would leave the counters without a period, and the scan without a workload.
        let started = counters.members.values().next().cloned().flatten();
        counters.members.insert(NODE.into(), started);
    }
    let query = workload.queries.first_mut().expect("each engine fixture must exercise the statement publisher");
    query.text = sql.clone();
    query.parameters = Some(VALUE.into());
    let qualified = format!("{SERVER}.{DATABASE}.{SCHEMA}.{TABLE}");
    query.object_name = Some(qualified.clone());
    query.resolved_write_target = Some(qualified.clone());
    if let Some(family) = snapshot.query_families.first_mut() {
        family.sample = sql;
    }
    snapshot.notes.push(culprit_model::CollectorNote {
        collector: COLLECTOR.into(),
        message: LocalizedText::engine(markup_probe()),
        table: Some(qualified),
    });
    let pressure = snapshot.pressure.get_or_insert_default();
    pressure.oldest_transaction = Some(OpenTransaction {
        session: SESSION.into(),
        seconds: 7_200.0,
        program: Some(stored_client()),
        database: Some(DATABASE.into()),
        ..Default::default()
    });
    // PostgreSQL names a standby after the application that it reports.
    let mut standby = Replica::new(reported_client(), ReplicaRole::Replica);
    standby.lag_seconds = Some(7_200.0);
    pressure.replicas.push(standby);
    plant_source_coverage(&mut snapshot);
    plant_catalog(&mut snapshot);
    plant_logged_failure(&mut snapshot);
    snapshot
}

/// A default, a definition, an index and the bounds of a partition can each hold a value.
fn plant_catalog(snapshot: &mut SnapshotDraft) {
    let condition = format!("{COLUMN} = '{VALUE}'");
    let postgres = [engine_ids::POSTGRES, engine_ids::YUGABYTE].contains(&snapshot.server.engine);
    let table = snapshot.tables.first_mut().expect("each engine fixture has a table");
    table.definition = Some(format!("CREATE TABLE {TABLE} ({COLUMN} text DEFAULT '{VALUE}' CHECK ({condition}))"));
    let bound = if postgres { format!("FOR VALUES IN ('{VALUE}')") } else { format!("VALUES IN ('{VALUE}'):p1") };
    table.storage.get_or_insert_default().options.push(partition_bound(&bound));
    let expression = format!("(CASE WHEN {condition} THEN 1 END)");
    let base = IndexStat {
        schema: table.schema.clone(),
        table: table.name.clone(),
        name: INDEX.into(),
        kind: "btree".into(),
        columns: vec![expression.clone()],
        include: Vec::new(),
        filter: Some(format!("({condition})")),
        is_unique: false,
        is_primary_key: false,
        is_exclusion: false,
        is_clustered: false,
        is_disabled: false,
        state: None,
        maintained: None,
        missing_parts: None,
        has_statistics: None,
        size_bytes: None,
        reads: None,
        writes: None,
        seeks: None,
        scans: None,
        lookups: None,
        last_read: None,
        unread_days: None,
        definition: Some(format!("CREATE INDEX {INDEX} ON {TABLE} ({expression}) WHERE {condition}")),
        created_at_latest: None,
        partition_of: None,
        missing_parts: None,
        opclasses: None,
        counters_since: None,
        filter_facts: None,
    };
    snapshot.indexes.push(culprit_core::IndexStat { base, native: None });
    let column = snapshot.columns.first_mut().expect("each engine fixture has a column");
    column.default = Some(format!("'{VALUE}'"));
}

fn plant_logged_failure(snapshot: &mut SnapshotDraft) {
    let query = &snapshot.workload.as_ref().expect("planted above").queries[0];
    let failure = LoggedFailure {
        query_id: query.id.clone(),
        // The planted statement ends in an open quote, so nothing can follow it.
        statement: format!("DELETE FROM {TABLE} WHERE {COLUMN} = '{VALUE}';\n{}", query.text),
        code: "1205".into(),
        count: 3.0,
        first_at: None,
        last_at: None,
    };
    snapshot.push_log_failure(failure);
}

// A plugin can describe one read both on the snapshot and inside the observation it supplied.
fn plant_source_coverage(snapshot: &mut SnapshotDraft) {
    let outcome = SourceOutcome {
        source: culprit_model::SourceId::parse(SOURCE).unwrap(),
        state: SourceState::Partial,
        reason: Some(LocalizedText::engine(markup_probe())),
    };
    let mut observation = Observation::database(
        SOURCE,
        ObservationBody::SourceAcquisition(RecordedSourceAcquisition::Unavailable { reason: VALUE.into() }),
    );
    // A saved envelope may carry untrusted sample fields even when this body has no sample identity.
    observation.key = LOGIN.into();
    observation.identity = Some(culprit_model::identity::NativeIdentity::new(TENANT).qualified(LEAD, HOST));
    observation.coverage = Some(outcome.clone());
    snapshot.sources.push(outcome);
    snapshot.observations.push(observation);
}

/// Texts that no client writes: names in the catalog, IDs, times and the words of a fixed list. No password is planted in
/// them, because a name that is made from one, such as that of a proposed index, would no longer say `Pwd=`.
#[allow(dead_code, reason = "Not every package that shares this file uses it")]
const NOT_WRITTEN: &[&str] = &[
    "captured_plan_id",
    "category",
    "code",
    "columns",
    "component",
    "connection",
    "counters_since",
    "created_at_latest",
    "data_type",
    "equality",
    "hash_columns",
    "id",
    "include",
    "index",
    "inequality",
    "kind",
    "last_analyze",
    "last_read",
    "last_seen",
    "last_updated",
    "last_vacuum",
    "location.host",
    "log",
    "name",
    "opclasses",
    "plan_id",
    "query_hash",
    "query_hashes",
    "query_id",
    "ref_columns",
    "ref_schema",
    "ref_table",
    "relation",
    "schema",
    "scope",
    "source",
    "started_at",
    "table",
    "tablegroup",
    "wait_event",
    "wait_type",
];

#[allow(dead_code, reason = "Not every package that shares this file uses it")]
pub fn is_written(field: &str) -> bool {
    let field = field.trim_end_matches("[]");
    !NOT_WRITTEN.iter().any(|kind| field.strip_suffix(kind).is_some_and(|start| start.ends_with('.')))
}

/// `snapshot` with a password in every text that a client can write, and the fields that took it.
#[allow(dead_code, reason = "Not every package that shares this file uses it")]
pub fn with_passwords(snapshot: &SnapshotDraft) -> (SnapshotDraft, BTreeSet<String>) {
    let roster = culprit_portable_roster::builtin_roster();
    let admitted = |record: &Value| {
        let read: SnapshotDraft = serde_json::from_value(record.clone()).ok()?;
        culprit_core::ResolvedSnapshot::resolve(&read, &roster).is_ok().then_some(read)
    };
    // A suggested statement takes a session's ID only as a number, and refuses to be shared otherwise.
    let shared = |scan: SnapshotDraft| {
        let owner = roster.require(&scan.server.engine).unwrap();
        let report = culprit_core::analysis::analyze_admitted(scan, &[], &roster, owner).ok()?;
        let read = culprit_core::ResolvedReport::resolve(&report, &roster).ok()?;
        let mut findings = report.findings.iter();
        findings.all(|finding| culprit_core::redact::redact_finding_in(finding, read.snapshot()).is_ok()).then_some(())
    };
    let mut record = serde_json::to_value(snapshot).unwrap();
    let whole = record.clone();
    let fields: Vec<_> = fields_with("", &record).into_iter().filter(|field| is_written(field)).collect();
    plant_into(&fields, &mut record, &|record| admitted(record).is_some());
    let fields: Vec<_> = fields_with(PASSWORD, &record).into_iter().collect();
    record = whole;
    plant_into(&fields, &mut record, &|record| admitted(record).and_then(shared).is_some());
    let planted = admitted(&record).expect("a scan with passwords");
    let taken = fields_with(PASSWORD, &serde_json::to_value(&planted).unwrap());
    (planted, taken)
}
