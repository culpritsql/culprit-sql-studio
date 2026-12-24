//! The columns and one row of each kind of NUMA node, as the server answers them.
use crate::{
    catalog::reads::native_counter_fields::fixture::all_columns,
    resources::{
        native_fields::MssqlNativeFieldKind,
        numa_nodes::{MssqlNumaNodeKind, NumaNodeRead},
    },
    row::{NativeRow, Val},
};

pub fn layout(kind: MssqlNumaNodeKind) -> Vec<NativeRow> {
    all_columns(kind.fields())
}

pub fn row(kind: MssqlNumaNodeKind) -> NativeRow {
    NativeRow::of(
        &kind
            .fields()
            .iter()
            .map(|field| {
                (
                    field.name,
                    match field.kind {
                        MssqlNativeFieldKind::TextProperty => Val::Text("ONLINE DAC".into()),
                        MssqlNativeFieldKind::BooleanProperty => Val::Bool(false),
                        MssqlNativeFieldKind::Identity => Val::Int(0),
                        MssqlNativeFieldKind::IntegerProperty if field.name.ends_with("mask") => Val::Int(i64::MIN),
                        _ => Val::Int(17),
                    },
                )
            })
            .collect::<Vec<_>>(),
    )
}
