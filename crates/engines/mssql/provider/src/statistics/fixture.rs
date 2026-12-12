//! Native catalog rows shared with the host capture fixture.
use crate::value::{Rec, Val};


pub(crate) fn row() -> Rec {
    Rec::of(&[
        ("database_id", Val::Int(5)),
        ("object_id", Val::Int(100)),
        ("created_without_offset", Val::Text("2026-11-10T07:00:00.123".into())),
        ("schema_name", Val::Text("dbo".into())),
        ("table_name", Val::Text("Child".into())),
        ("stats_id", Val::Int(3)),
        ("stats_name", Val::Text("owner_statistics".into())),
        ("auto_created", Val::Int(1)),
        ("user_created", Val::Int(0)),
        ("no_recompute", Val::Int(0)),
        ("is_memory_optimized", Val::Int(0)),
        ("properties_available", Val::Int(1)),
        ("last_updated_without_offset", Val::Text("2026-11-10T07:00:10.123".into())),
        ("display_updated_at", Val::Text("2026-11-10T05:00:10Z".into())),
        ("rows", Val::Int(9_007_199_254_740_993)),
        ("rows_sampled", Val::Int(2)),
        ("steps", Val::Int(2)),
        ("unfiltered_rows", Val::Int(9_007_199_254_740_993)),
        ("modification_counter", Val::Int(0)),
    ])
}
