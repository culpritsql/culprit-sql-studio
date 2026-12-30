//! What a Hyperscale database says about the components of its log rate.
use crate::reads::Answers;
use crate::row::{NativeRow, Val, replace};

pub fn layout_row() -> NativeRow {
    NativeRow::of(&[
        ("edition", Val::Int(5)),
        ("database_edition", Val::Text("Hyperscale".into())),
        ("updateability", Val::Text("READ_WRITE".into())),
        ("database_id", Val::Int(5)),
        ("performance_visibility", Val::Int(1)),
        ("supported_columns", Val::Int(10)),
        ("configured_rate_columns", Val::Int(1)),
    ])
}

pub fn native_row() -> NativeRow {
    NativeRow::of(&[
        ("database_id", Val::Int(5)),
        ("replica_id", Val::Null),
        ("file_id", Val::Int(1)),
        ("component_id", Val::Text("00000001-2222-3333-4444-555555555555".into())),
        ("role", Val::Int(1)),
        ("role_desc", Val::Null),
        ("current_max_log_rate_bps", Val::Int(9_007_199_254_740_993)),
        ("catchup_rate_bps", Val::Int(0)),
        ("catchup_distance_bytes", Val::Int(i64::MAX)),
        ("last_reported_time_without_offset", Val::Null),
        ("configured_max_log_rate_bps", Val::Int(9_007_199_254_740_995)),
    ])
}

/// A database that also says how much log it may write, and one that doesn't have the column for it.
pub fn recordings() -> Vec<Answers> {
    let layout = [("configured_rate_columns", Val::Int(0))];
    let without = replace(&native_row(), &[("configured_max_log_rate_bps", Val::Null)]);
    [(layout_row(), native_row()), (replace(&layout_row(), &layout), without)]
        .map(|(layout, component)| -> Answers {
            vec![(&["AS supported_columns"], vec![layout]), (&["FROM sys.dm_hs_database_log_rate("], vec![component])]
        })
        .into()
}
