use crate::row::{NativeRow, Val};

pub fn performance_row() -> NativeRow {
    NativeRow::of(&[
        ("counter_observed_at", Val::Text("2020-01-01T12:00:00.5Z".into())),
        ("engine_edition", Val::Int(3)),
        ("database_edition", Val::Null),
        ("replica_id", Val::Null),
        ("native_object", Val::Text("SQLServer:SQL Statistics".into())),
        ("native_name", Val::Text("Batch Requests/sec".into())),
        ("native_instance", Val::Text("".into())),
        ("native_type", Val::Int(272_696_576)),
        ("value", Val::Int(9_007_199_254_740_993)),
    ])
}

pub fn instance_row(at: &str) -> NativeRow {
    let mut values = performance_row()
        .columns()
        .map(|(key, value)| (key.to_owned(), value.clone()))
        .collect::<std::collections::BTreeMap<_, _>>();
    for row in [crate::instance::fixture::metadata(), crate::instance::fixture::epoch(100)] {
        values.extend(row.columns().map(|(key, value)| (key.to_owned(), value.clone())));
    }
    for column in ["observed_at", "counter_observed_at"] {
        values.insert(column.into(), Val::Text(at.into()));
    }
    for column in ["rg_group_id", "rg_pool_id", "rg_name", "rg_statistics_started_without_offset"] {
        values.insert(column.into(), Val::Null);
    }
    NativeRow::of(&values.iter().map(|(key, value)| (key.as_str(), value.clone())).collect::<Vec<_>>())
}
