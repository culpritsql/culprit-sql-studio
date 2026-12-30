use crate::query_store::reads::fixture::{definition_row, summary_row};
use crate::query_store::reads::window_sql::fixture::row as window_row;
use crate::query_store::reads::workload::{WorkloadResult, finish_query_store, read_query_store};
use crate::row::{NativeRow, Val, replace};
use crate::scan_workload::Workload;
use crate::session::ReadResult;
use culprit_model::snapshot_options::SnapshotOptions;

/// Workload from Query Store over the scan's window. Query Store keeps runtime stats per interval (often an
/// hour), so the window reaches back to the start of the interval its edge falls in.
pub async fn from_query_store<R: crate::session::SqlServerSession>(
    reader: &mut crate::query_store::reads::reader::Reader<R>,
    options: &SnapshotOptions,
) -> culprit_model::Result<WorkloadResult> {
    let mut result = read_query_store(reader, options).await?;
    let window = finish_query_store(reader, &mut result.coverage, options.window_in_minutes()).await?;
    result.database = Some(window.database);
    result.workload.window_hours = window.start.as_ref().zip(window.end.as_ref()).map(|_| window.hours);
    result.workload.window_start = window.start;
    result.workload.window_end = window.end;
    result.workload.population_catalog = reader.population_catalog().cloned();
    if let Some(timeline) = &mut result.workload.timeline {
        timeline.end = result.workload.window_end.clone().ok_or_else(crate::row::invalid_data)?;
    }
    Ok(result)
}

pub const PLAN: &str = r#"<ShowPlanXML><BatchSequence><Batch><Statements>
<StmtSimple StatementText="SELECT 1" StatementSubTreeCost="0">
<QueryPlan><RelOp NodeId="0" PhysicalOp="Constant Scan" LogicalOp="Constant Scan"
EstimateRows="1" EstimatedTotalSubtreeCost="0"><ConstantScan /></RelOp></QueryPlan>
</StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>"#;

pub fn options() -> SnapshotOptions {
    SnapshotOptions { plans: 1, ..Default::default() }.with_window_minutes(60).unwrap()
}

pub fn unavailable_waits_window() -> NativeRow {
    replace(&window_row(), &[("wait_stats_capture_mode_desc", Val::Null)])
}

/// How long Query Store's intervals are.
pub fn interval_row(minutes: i64) -> NativeRow {
    NativeRow::of(&[("minutes", Val::Int(minutes))])
}

pub fn runtime_replies(summary: Vec<NativeRow>) -> Vec<ReadResult<Vec<NativeRow>>> {
    vec![
        Ok(vec![NativeRow::of(&[
            ("engine_edition", Val::Int(3)),
            ("tempdb", Val::Int(0)),
            ("replicas", Val::Int(0)),
            ("no_secondary", Val::Int(0)),
            ("actual_state_desc", Val::Text("READ_WRITE".into())),
            ("log_bytes", Val::Int(0)),
            ("waits", Val::Int(0)),
            ("variants", Val::Int(1)),
            ("page_server_read_availability", Val::Int(0)),
        ])]),
        Ok(vec![unavailable_waits_window()]),
        Ok(summary),
    ]
}

pub fn length_row(definition: &NativeRow) -> NativeRow {
    NativeRow::of(
        &definition
            .columns()
            .filter(|(name, _)| matches!(*name, "id" | "source_bytes"))
            .map(|(name, value)| (name, value.clone()))
            .collect::<Vec<_>>(),
    )
}

pub fn definition_replies(definition: NativeRow) -> Vec<ReadResult<Vec<NativeRow>>> {
    let mut replies = runtime_replies(vec![summary_row()]);
    replies.extend([
        Ok(vec![]), // Optional missing-index askers.
        Ok(vec![length_row(&definition)]),
        Ok(vec![definition]),
    ]);
    replies
}

pub fn plan_row() -> NativeRow {
    let row = replace(&definition_row(PLAN), &[("id", Val::Int(4))]);
    let mut fields = row.columns().map(|(name, value)| (name, value.clone())).collect::<Vec<_>>();
    fields.extend([
        ("definition_plan_id", Val::Int(4)),
        ("plan_hash", Val::Text("0011223344556677".into())),
        ("plan_initial_compile_at", Val::Text("2020-01-01T06:00:00Z".into())),
    ]);
    NativeRow::of(&fields)
}

pub fn complete_replies(
    definition: NativeRow,
    plan: Option<NativeRow>,
    summary: NativeRow,
) -> Vec<ReadResult<Vec<NativeRow>>> {
    let mut replies = definition_replies(definition);
    replies[2] = Ok(vec![summary]);
    if let Some(plan) = plan {
        replies.extend([Ok(vec![length_row(&plan)]), Ok(vec![plan])]);
    }
    replies.extend([
        Ok(vec![interval_row(60)]),
        Ok(vec![]), // No timeline population.
        Ok(vec![unavailable_waits_window()]),
    ]);
    replies
}

pub fn demo_workload() -> Workload {
    // The saved demo names wait categories for display. Native acquisition carries their typed classes.
    let mut snapshot: serde_json::Value =
        serde_json::from_str(include_str!("../../../../../../../../../fixtures/mssql-demo.json")).unwrap();
    let mut workload = snapshot["workload"].take();
    for query in workload["queries"].as_array_mut().unwrap() {
        for wait in query["waits"].as_array_mut().unwrap() {
            let category =
                culprit_model::waits::WaitClass::from_recorded_category(wait["category"].as_str().unwrap()).unwrap();
            wait["category"] = serde_json::to_value(category).unwrap();
        }
    }
    serde_json::from_value(workload).unwrap()
}
