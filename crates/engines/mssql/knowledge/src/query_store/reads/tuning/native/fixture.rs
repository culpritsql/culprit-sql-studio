use crate::query_store::reads::tuning::native::Layout;
use crate::row::{NativeRow, Val, replace};

pub fn layout_row() -> NativeRow {
    NativeRow::of(&[
        ("metadata_visibility", Val::Bool(true)),
        ("automatic_tuning", Val::Int(1)),
        ("recommendations", Val::Int(1)),
        ("query_store", Val::Int(1)),
        ("forcing_type", Val::Int(1)),
        ("runtime_replica", Val::Int(1)),
        ("hints", Val::Int(1)),
        ("hint_replica", Val::Int(1)),
        ("hint_source", Val::Int(1)),
    ])
}

pub fn option_row() -> NativeRow {
    NativeRow::of(&[
        ("name", Val::Text("FORCE_LAST_GOOD_PLAN".into())),
        ("desired_state_desc", Val::Text("ON".into())),
        ("actual_state_desc", Val::Text("OFF".into())),
        ("reason_desc", Val::Text("DISABLED".into())),
    ])
}

pub fn forced_row() -> NativeRow {
    NativeRow::of(&[
        ("query_id", Val::Int(3)),
        ("plan_id", Val::Int(9)),
        ("force_failure_count", Val::Int(9_007_199_254_740_993)),
        ("last_force_failure_reason_desc", Val::Text("NO_PLAN".into())),
        ("last_execution", Val::Text("2020-01-01T00:00:00Z".into())),
        ("forcing", Val::Text("MANUAL".into())),
    ])
}

pub fn recommendation_row() -> NativeRow {
    let mut columns: Vec<(&str, Val)> = [
        "reason",
        "state_reason",
        "native_applied",
        "applied_at",
        "index_schema",
        "index_table",
        "index_name",
        "index_columns",
        "included_columns",
        "regressed_cpu_stdev",
        "recommended_cpu_stdev",
    ]
    .into_iter()
    .map(|name| (name, Val::Null))
    .collect();
    columns.extend([
        ("name", Val::Text("PR_3".into())),
        ("type", Val::Text("FORCE_LAST_GOOD_PLAN".into())),
        ("score", Val::Int(90)),
        ("native_valid_since", Val::Text("2020-01-01T00:00:00.1533333".into())),
        ("last_refresh", Val::Text("2020-01-01T01:00:00.1533333".into())),
        ("valid_since", Val::Text("2019-12-31T22:00:00Z".into())),
        ("state", Val::Text("Active".into())),
        ("query_id", Val::Text("3".into())),
        ("regressed_plan_id", Val::Text("9".into())),
        ("recommended_plan_id", Val::Text("8".into())),
        ("regressed_executions", Val::Text("9007199254740993".into())),
        ("recommended_executions", Val::Text("2".into())),
        ("regressed_aborted", Val::Text("9007199254740993".into())),
        ("recommended_aborted", Val::Text("9007199254740992".into())),
        ("regressed_cpu", Val::Text("10.5".into())),
        ("recommended_cpu", Val::Text("2.5".into())),
        ("script", Val::Text("EXEC sys.sp_query_store_force_plan @query_id=3,@plan_id=8".into())),
        ("last_execution", Val::Text("2020-01-01T00:00:00Z".into())),
        ("is_executable_action", Val::Bool(true)),
        ("is_revertable_action", Val::Bool(true)),
    ]);
    NativeRow::of(&columns)
}

pub fn layout() -> Layout {
    Layout::decode(&layout_row()).unwrap()
}

pub fn partial_layout(hidden: bool, absent: &[&str]) -> Layout {
    let mut changes = absent.iter().map(|name| (*name, Val::Int(0))).collect::<Vec<_>>();
    changes.push(("metadata_visibility", Val::Bool(!hidden)));
    Layout::decode(&replace(&layout_row(), &changes)).unwrap()
}
