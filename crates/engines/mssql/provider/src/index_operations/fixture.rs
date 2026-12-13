//! Native catalog rows shared with the host capture fixture.
use crate::value::{Rec, Val};
use culprit_mssql_knowledge::catalog::reads::index_operations::layout;

pub(crate) fn row() -> Rec {
    let mut columns = layout::COUNTERS.iter().map(|(_, column)| (*column, Val::Int(0))).collect::<Vec<_>>();
    columns.extend([
        ("database_id", Val::Int(5)),
        ("object_id", Val::Int(100)),
        ("index_id", Val::Int(1)),
        ("partition_number", Val::Int(1)),
        ("hobt_id", Val::Null),
        ("schema_name", Val::Text("dbo".into())),
        ("object_name", Val::Text("Orders".into())),
        ("index_name", Val::Text("ix_Orders".into())),
        ("object_type", Val::Text("U".into())),
        ("engine_internal", Val::Int(0)),
        ("leading_identity", Val::Int(0)),
        ("leading_default", Val::Text("(NEXT VALUE FOR [dbo].[ids])".into())),
        ("optimize_sequential", Val::Null),
    ]);
    Rec::of(&columns)
}

pub(crate) fn layout_row(sequential: bool, missing: &[&str]) -> Rec {
    let mut columns = layout::COUNTERS
        .iter()
        .map(|(_, column)| *column)
        .chain(["database_id", "object_id", "index_id", "partition_number", "hobt_id"])
        .map(|name| (name, Val::Int(i64::from(!missing.contains(&name)))))
        .collect::<Vec<_>>();
    columns.extend([("metadata_visibility", Val::Int(1)), ("sequential_option", Val::Int(i64::from(sequential)))]);
    Rec::of(&columns)
}
