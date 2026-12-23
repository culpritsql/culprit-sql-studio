//! One set of populated, engine-owned snapshots for both library and process boundary checks.
use super::disclosure_probe::*;
use culprit_core::{Observation, ObservationBody, RecordedSourceAcquisition, SnapshotDraft};
use culprit_model::{
    EngineId, LocalizedText,
    coverage::{SourceOutcome, SourceState},
    identity::DatabaseIdentity,
};
use culprit_portable_roster::engine_ids;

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

fn demo(engine: &EngineId) -> &'static str {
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
        message: LocalizedText::raw(markup_probe()),
        table: Some(qualified),
    });
    plant_source_coverage(&mut snapshot);
    snapshot
}

/// A scan with nothing planted in it, except that its first statement has a plan of another engine, whose names and
/// literals are private.
pub fn snapshot_with_a_foreign_plan(engine: &EngineId) -> SnapshotDraft {
    // Only SQL Server's plans name the database of a table.
    let (other, table) = if engine == &engine_ids::POSTGRES {
        (engine_ids::MSSQL, format!("{DATABASE}.{SCHEMA}.{TABLE}"))
    } else {
        (engine_ids::POSTGRES, format!("{SCHEMA}.{TABLE}"))
    };
    let other: serde_json::Value = serde_json::from_str(demo(&other)).expect("demo snapshot");
    let queries = other["workload"]["queries"].as_array().unwrap();
    let mut plan = queries.iter().find(|query| query["plan"].is_object()).expect("a demo plan")["plan"].clone();
    plan["statement"] = planted_sql().into();
    mark_steps(&mut plan["root"], &table);

    let mut snapshot: SnapshotDraft = serde_json::from_str(demo(engine)).expect("demo snapshot");
    let query = snapshot.workload.as_mut().unwrap().queries.first_mut().unwrap();
    query.plan = Some(serde_json::from_value(plan).expect("a marked plan"));
    snapshot
}

fn mark_steps(step: &mut serde_json::Value, table: &str) {
    step["object"] = table.into();
    for field in ["predicate", "seek_predicate", "detail"] {
        step[field] = format!("{COLUMN} = '{VALUE}'").into();
    }
    step["children"].as_array_mut().unwrap().iter_mut().for_each(|child| mark_steps(child, table));
}

// A plugin can describe one read both on the snapshot and inside the observation it supplied.
fn plant_source_coverage(snapshot: &mut SnapshotDraft) {
    let outcome = SourceOutcome {
        source: culprit_model::SourceId::parse(SOURCE).unwrap(),
        state: SourceState::Partial,
        reason: Some(LocalizedText::raw(markup_probe())),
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
