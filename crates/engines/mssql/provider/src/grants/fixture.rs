//! Native result rows shared by the decoder and scripted cache reader.
use super::{COLUMNS, Layout};
use crate::{
    resources::test_support::replace,
    value::{Rec, Val},
};

pub(crate) fn row() -> Rec {
    Rec::of(&[
        ("plan_handle", Val::Bytes(vec![1; 64])),
        ("sql_handle", Val::Bytes(vec![2; 64])),
        ("statement_start_offset", Val::Int(0)),
        ("statement_end_offset", Val::Int(-1)),
        ("creation_time", Val::Text("2020-01-01T10:00:00.003".into())),
        ("plan_generation_num", Val::Int(1)),
        ("database_id", Val::Int(5)),
        ("query_hash", Val::Text("0x0123456789ABCDEF".into())),
        ("execution_count", Val::Int(2)),
        ("last_execution", Val::Text("2020-01-01T10:01:00.007".into())),
        ("total_grant_kb", Val::Int(20)),
        ("total_used_grant_kb", Val::Int(10)),
        ("last_grant_kb", Val::Int(12)),
        ("last_used_grant_kb", Val::Int(6)),
        ("min_grant_kb", Val::Int(8)),
        ("min_used_grant_kb", Val::Int(4)),
        ("max_grant_kb", Val::Int(12)),
        ("max_used_grant_kb", Val::Int(6)),
        ("source_text_bytes", Val::Int(16)),
        ("text_complete", Val::Int(1)),
        ("text_prefix", Val::Text("SELECT 1".into())),
        ("engine_internal", Val::Int(0)),
        ("cloud_internal", Val::Int(0)),
    ])
}

pub(crate) fn layout_row(visible: bool, available: &[&str]) -> Rec {
    let mut fields = vec![("metadata_visibility", Val::Int(i64::from(visible)))];
    fields.extend(COLUMNS.into_iter().map(|name| (name, Val::Int(i64::from(available.contains(&name))))));
    Rec::of(&fields)
}

pub(crate) fn platform() -> Rec {
    replace(&crate::instance::test_support::metadata(), &[("edition", Val::Int(5))])
}

pub(crate) fn authority(at: &str) -> Rec {
    replace(
        &crate::activity::database_context::fixture::row(5),
        &[
            ("observed_at", Val::Text(at.into())),
            ("selected_database_id", Val::Int(5)),
            ("catalog_database_id", Val::Int(5)),
            ("database_name", Val::Text("sample".into())),
            ("catalog_database_name", Val::Text("sample".into())),
            ("incarnation", Val::Text("logical-guid".into())),
            ("physical_incarnation", Val::Text("physical-guid".into())),
        ],
    )
}

pub(crate) fn layout() -> Layout {
    Layout { columns: COLUMNS.iter().map(|name| name.to_string()).collect() }
}

#[cfg(all(feature = "native-test-support", debug_assertions))]
pub(crate) fn columns(available: bool) -> Rec {
    layout_row(true, if available { &COLUMNS } else { &[] })
}
