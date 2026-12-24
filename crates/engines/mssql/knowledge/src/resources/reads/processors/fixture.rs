//! One server's processors, schedulers and process time, as the server answers them.
use crate::row::{NativeRow, Val};

pub fn row() -> NativeRow {
    NativeRow::of(&[
        ("host_processors", Val::Int(64)),
        ("online_schedulers", Val::Int(8)),
        ("numa_nodes", Val::Int(2)),
        ("edition", Val::Int(3)),
        ("major", Val::Text("16".into())),
        ("server_name", Val::Text("fixture-machine\\NATIVE".into())),
        ("machine_name", Val::Text("fixture-machine".into())),
        ("process_id", Val::Int(42)),
        ("observed_at", Val::Text("2020-01-01T06:00:00Z".into())),
        ("started_at_ticks", Val::Int(100)),
        ("ms_ticks", Val::Int(500)),
        ("process_user_time_ms", Val::Int(9_007_199_254_740_993)),
        ("process_kernel_time_ms", Val::Int(0)),
    ])
}
