//! The columns and one row of each kind of NUMA node, as the server answers them.
use crate::{
    catalog::reads::native_counter_fields::fixture::all_columns,
    resources::{
        native_fields::MssqlNativeFieldKind,
        numa_nodes::{MssqlNumaNodeKind, NumaNodeRead},
    },
    row::{NativeRow, Val, replace},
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

/// The columns that each supported version has.
pub fn required_layout(kind: MssqlNumaNodeKind) -> Vec<NativeRow> {
    let required = kind.fields().iter().filter(|field| field.required_column);
    required.map(|field| NativeRow::of(&[("name", Val::Text(field.name.into()))])).collect()
}

/// The same row where the server shows no more than those.
pub fn required_row(kind: MssqlNumaNodeKind) -> NativeRow {
    let missing = kind.fields().iter().filter(|field| !field.required_column);
    replace(&row(kind), &missing.map(|field| (field.name, Val::Null)).collect::<Vec<_>>())
}
