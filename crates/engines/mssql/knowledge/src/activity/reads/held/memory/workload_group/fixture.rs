use crate::activity::reads::held::memory::workload_group::{
    LIMITS, alias, inventory_name, limit_alias, limit_inventory_name, limit_names, names,
};
use crate::row::{NativeRow, Val};

pub fn columns(stored: bool) -> Vec<NativeRow> {
    let group = names().map(|name| NativeRow::of(&[("name", Val::Text(inventory_name(name)))]));
    let limits =
        limit_names().filter(|_| stored).map(|name| NativeRow::of(&[("name", Val::Text(limit_inventory_name(name)))]));
    crate::activity::reads::held::memory::fixture::columns().into_iter().chain(group).chain(limits).collect()
}

pub fn row() -> NativeRow {
    let original = crate::activity::reads::held::memory::fixture::row();
    let mut columns = original.columns().map(|(name, value)| (name.to_owned(), value.clone())).collect::<Vec<_>>();
    for (name, value) in [
        ("group_id", Val::Int(7)),
        ("pool_id", Val::Int(2)),
        ("statistics_start_time", Val::Text("2020-01-01T05:59:00.003".into())),
        ("tempdb_data_space_kb", Val::Int(0)),
        ("peak_tempdb_data_space_kb", Val::Int(9_007_199_254_740_993)),
        ("total_tempdb_data_limit_violation_count", Val::Int(3)),
    ] {
        columns.push((alias(name), value));
    }
    for (name, value) in [
        ("group_id", Val::Int(7)),
        ("pool_id", Val::Int(2)),
        (LIMITS[0], Val::Float(0.5)),
        (LIMITS[1], Val::Float(10.25)),
    ] {
        columns.push((limit_alias(name), value));
    }
    NativeRow::of(&columns.iter().map(|(name, value)| (name.as_str(), value.clone())).collect::<Vec<_>>())
}
