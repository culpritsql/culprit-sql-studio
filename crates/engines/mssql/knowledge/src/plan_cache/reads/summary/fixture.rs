//! The plan cache's totals as the server answers them.
use crate::row::{NativeRow, Val};

pub fn row() -> NativeRow {
    NativeRow::of(&[
        ("visible_plans", Val::Int(5)),
        ("total_plans", Val::Int(3)),
        ("known_sizes", Val::Int(3)),
        ("total_bytes", Val::Int(9_007_199_254_740_993)),
        ("adhoc_lookup_one_entries", Val::Int(1)),
        ("prepared_lookup_one_entries", Val::Int(2)),
        ("adhoc_lookup_one_bytes", Val::Int(1024)),
        ("prepared_lookup_one_bytes", Val::Int(9_007_199_254_739_969)),
    ])
}
