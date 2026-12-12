//! One set of populated, engine-owned snapshots for both library and process boundary checks.
use super::disclosure_probe::*;
use culprit_core::{DatabaseIdentity, EngineId, LocalizedText, SnapshotDraft, engine_ids};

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
    let mut snapshot: SnapshotDraft = serde_json::from_str(demo(engine)).expect("demo snapshot");
    let sql = planted_sql();
    snapshot.server.database = DATABASE.into();
    snapshot.bind_identity(DatabaseIdentity::server(engine.clone(), DATABASE, HOST, 1, Some(TENANT.into())));
    if let Some(workload) = snapshot.workload.as_mut()
        && let Some(query) = workload.queries.first_mut()
    {
        query.text = sql.clone();
        query.parameters = Some(VALUE.into());
        let qualified = format!("{SERVER}.{DATABASE}.{SCHEMA}.{TABLE}");
        query.object_name = Some(qualified.clone());
        query.resolved_write_target = Some(qualified);
    }
    if let Some(family) = snapshot.query_families.first_mut() {
        family.sample = sql;
    }
    snapshot.notes.push(culprit_core::CollectorNote {
        collector: "leak-harness".into(),
        message: LocalizedText::raw(markup_probe()),
        table: Some(format!("{SCHEMA}.{TABLE}")),
    });
    snapshot
}
