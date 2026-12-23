//! A scan that holds a plan of another engine than its own.
use super::{disclosure_probe::*, disclosure_snapshot::demo};
use culprit_core::SnapshotDraft;
use culprit_model::EngineId;
use culprit_portable_roster::engine_ids;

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
