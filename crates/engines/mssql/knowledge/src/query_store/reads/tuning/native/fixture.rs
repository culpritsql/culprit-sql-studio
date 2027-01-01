use crate::query_store::reads::tuning::native::Layout;
use crate::reads::{Answers, CUSTOMER_VALUE};
use crate::row::{NativeRow, Val, replace};

pub fn layout_row() -> NativeRow {
    NativeRow::of(&[
        ("automatic_tuning", Val::Int(1)),
        ("recommendations", Val::Int(1)),
        ("query_store", Val::Int(1)),
        ("forcing_type", Val::Int(1)),
        ("runtime_replica", Val::Int(1)),
        ("hints", Val::Int(1)),
        ("hint_replica", Val::Int(1)),
        ("hint_source", Val::Int(1)),
        ("no_secondary", Val::Int(0)),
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

/// A hint for one group of replicas, with a value that somebody wrote into it.
pub fn hint_row() -> NativeRow {
    let hint = format!("OPTION (OPTIMIZE FOR (@region = '{CUSTOMER_VALUE}'))");
    NativeRow::of(&[
        ("query_hint_id", Val::Int(7)),
        ("query_id", Val::Int(3)),
        ("replica_group_id", Val::Int(1)),
        ("source_bytes", Val::Int(2 * hint.len() as i64)),
        ("query_hint_text", Val::Text(hint)),
        ("query_hint_failure_count", Val::Int(2)),
        ("last_query_hint_failure_reason_desc", Val::Text("NO_PLAN".into())),
        ("native_source", Val::Int(0)),
        ("native_source_name", Val::Text("USER".into())),
    ])
}

/// An index that a server recommends for one value of a column.
fn index_row() -> NativeRow {
    let script =
        format!("CREATE NONCLUSTERED INDEX [ix_region] ON [app].[customer] ([id]) WHERE [region] = '{CUSTOMER_VALUE}'");
    let mut columns: Vec<_> = recommendation_row()
        .columns()
        .filter(|(name, _)| {
            ["regressed_", "recommended_", "query_id", "last_execution"].iter().any(|of| name.starts_with(of))
        })
        .map(|(name, _)| (name.to_owned(), Val::Null))
        .collect();
    columns.extend([
        ("name".to_owned(), Val::Text("IR_4".into())),
        ("type".to_owned(), Val::Text("CREATE_INDEX".into())),
        ("index_schema".to_owned(), Val::Text("[app]".into())),
        ("index_table".to_owned(), Val::Text("[customer]".into())),
        ("index_name".to_owned(), Val::Text("ix_region".into())),
        ("index_columns".to_owned(), Val::Text("[id]".into())),
        ("script".to_owned(), Val::Text(script)),
    ]);
    let columns: Vec<_> = columns.iter().map(|(name, value)| (name.as_str(), value.clone())).collect();
    replace(&recommendation_row(), &columns)
}

/// The groups of replicas that Query Store knows. The first one is that of the primary.
pub fn replica_rows(groups: i64) -> Vec<NativeRow> {
    (1..=groups).map(|group| crate::query_store::reads::replicas::fixture::row(group, group, None)).collect()
}

/// What a server knows of its plans and hints depends on its version. The newest ones also keep a history for each group of
/// replicas. If there are several, nobody can tell to which of them a forced plan belongs. A database without a secondary
/// isn't asked for them: its list is empty on SQL Server 2022, and has a group for every role on 2025.
pub fn recordings() -> Vec<Answers> {
    let server = |replica_groups: Option<i64>, hint_replica: i64, hint_source: i64, no_secondary: i64| -> Answers {
        let layout = [
            ("no_secondary", Val::Int(no_secondary)),
            ("runtime_replica", Val::Int(i64::from(replica_groups.is_some()))),
            ("forcing_type", Val::Int(hint_replica)),
            ("hint_replica", Val::Int(hint_replica)),
            ("hint_source", Val::Int(hint_source)),
        ];
        let forced = if hint_replica == 0 { vec![("forcing", Val::Null)] } else { Vec::new() };
        let mut hint = Vec::new();
        if hint_replica == 0 {
            hint.push(("replica_group_id", Val::Null));
        }
        if hint_source == 0 {
            hint.extend([("native_source", Val::Null), ("native_source_name", Val::Null)]);
        }
        vec![
            (&["AS hint_source"], vec![replace(&layout_row(), &layout)]),
            (&["FROM sys.query_store_replicas"], replica_rows(replica_groups.unwrap_or_default())),
            (&["FROM sys.database_automatic_tuning_options"], vec![option_row()]),
            (&["FROM sys.dm_db_tuning_recommendations"], vec![recommendation_row(), index_row()]),
            (&["FROM sys.query_store_plan WHERE is_forced_plan=1"], vec![replace(&forced_row(), &forced)]),
            (&["FROM sys.query_store_query_hints"], vec![replace(&hint_row(), &hint)]),
        ]
    };
    vec![
        server(None, 0, 0, 1),
        server(None, 0, 1, 0),
        server(None, 1, 0, 1),
        server(Some(0), 1, 1, 0),
        server(Some(2), 1, 1, 0),
        server(Some(4), 1, 1, 1),
    ]
}

pub fn layout() -> Layout {
    Layout::decode(&layout_row()).unwrap()
}

pub fn partial_layout(absent: &[&str]) -> Layout {
    let changes = absent.iter().map(|name| (*name, Val::Int(0))).collect::<Vec<_>>();
    Layout::decode(&replace(&layout_row(), &changes)).unwrap()
}
