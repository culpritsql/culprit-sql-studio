use crate::row::{NativeRow, Val, replace};
use std::collections::HashMap;

pub fn counters(ple: f64) -> HashMap<String, f64> {
    HashMap::from([
        ("Batch Requests/sec".to_string(), 7_200_000.0),
        ("SQL Compilations/sec".to_string(), 3_600_000.0),
        ("SQL Re-Compilations/sec".to_string(), 0.0),
        ("Page life expectancy".to_string(), ple),
    ])
}

pub fn native_counters(prefix: &str) -> Vec<NativeRow> {
    [
        ("SQL Statistics", "Batch Requests/sec", 2000, 272_696_576),
        ("SQL Statistics", "SQL Compilations/sec", 600, 272_696_576),
        ("SQL Statistics", "SQL Re-Compilations/sec", 100, 272_696_576),
        ("Buffer Manager", "Page life expectancy", 400, 65_792),
        ("General Statistics", "Logins/sec", 1000, 272_696_576),
        ("General Statistics", "Connection Reset/sec", 9000, 272_696_576),
    ]
    .into_iter()
    .map(|(family, name, value, native_type)| {
        replace(
            &crate::resources::reads::performance::fixture::performance_row(),
            &[
                ("native_object", Val::Text(format!("{prefix}:{family}"))),
                ("native_name", Val::Text(name.into())),
                ("native_type", Val::Int(native_type)),
                ("value", Val::Int(value)),
            ],
        )
    })
    .collect()
}
