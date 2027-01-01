use crate::plan_cache::reads::cached_runtime::{STATISTICS, native_suffix};
use crate::plan_cache::{reads::cached_statements::fixture::with_role, runtime::CachedRuntimeMetric};
use crate::row::{NativeRow, Val};

pub fn row() -> NativeRow {
    let context = crate::plan_cache::reads::grants::fixture::row();
    let mut fields = context.columns().map(|(name, value)| (name.to_string(), value.clone())).collect::<Vec<_>>();
    fields.push(("query_plan_hash".into(), Val::Text("0x0123456789ABCDEF".into())));
    for metric in CachedRuntimeMetric::ALL {
        for statistic in ["total", "last", "min", "max"] {
            fields.push((format!("{statistic}_{}", native_suffix(metric)), Val::Int(9_007_199_254_740_993)));
        }
    }
    NativeRow::of(&fields.iter().map(|(name, value)| (name.as_str(), value.clone())).collect::<Vec<_>>())
}

/// As the capture reads it, from a database that is writable.
pub fn recorded() -> NativeRow {
    with_role(&row(), true)
}

pub fn spill_columns() -> Vec<NativeRow> {
    STATISTICS.map(|statistic| NativeRow::of(&[("name", Val::Text(format!("{statistic}_spills")))])).into()
}

pub fn summary_row() -> NativeRow {
    NativeRow::of(&[
        ("query_hash", Val::Text("0x0123456789ABCDEF".into())),
        ("unqualified_entries", Val::Int(0)),
        ("executions", Val::Int(9_007_199_254_740_993)),
        ("duration_us", Val::Int(4000)),
        ("maximum_us", Val::Int(3000)),
        ("minimum_us", Val::Int(1000)),
        ("worker_us", Val::Int(2000)),
        ("logical_reads", Val::Int(100)),
        ("physical_reads", Val::Int(3)),
        ("row_total", Val::Int(20)),
        ("plan_count", Val::Int(2)),
        ("first_seen", Val::Text("2020-01-01T06:00:00Z".into())),
        ("last_seen", Val::Text("2020-01-01T06:01:00Z".into())),
        ("age_seconds", Val::Int(-1)),
    ])
}
