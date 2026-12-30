use crate::row::{NativeRow, Val, replace};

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
    values.insert("rg_left_out".into(), Val::Int(0));
    NativeRow::of(&values.iter().map(|(key, value)| (key.as_str(), value.clone())).collect::<Vec<_>>())
}

/// The counters of the process that serves an elastic pool, with one workload group.
pub fn pool_rows(at: &str) -> Vec<NativeRow> {
    let server = replace(
        &instance_row(at),
        &[
            ("engine_edition", Val::Int(5)),
            ("database_edition", Val::Text("General Purpose".into())),
            ("edition", Val::Int(5)),
            ("process_id", Val::Int(11)),
            ("started_at_ticks", Val::Int(100)),
            ("ms_ticks", Val::Int(1000)),
        ],
    );
    let writable = ("updateability", Val::Text("READ_WRITE".into()));
    let first = NativeRow::new(server.columns().map(|(name, value)| (name, value.clone())).chain([writable]));
    let counter = |object: &str, name: &str, kind| {
        let named = [("native_object", object), ("native_name", name)].map(|(at, text)| (at, Val::Text(text.into())));
        replace(&replace(&first, &named), &[("native_type", Val::Int(kind))])
    };
    let group = [
        ("native_instance", Val::Text("native-user-workload".into())),
        ("rg_group_id", Val::Int(3)),
        ("rg_pool_id", Val::Int(2)),
        ("rg_name", Val::Text("native-user-workload".into())),
        ("rg_statistics_started_without_offset", Val::Text("2019-12-31T23:00:00.000".into())),
    ];
    vec![
        first.clone(),
        counter("SQLServer:General Statistics", "User Connections", 65_792),
        counter("SQLServer:Access Methods", "Page Splits/sec", 272_696_576),
        replace(&counter("SQLServer:Workload Group Stats", "Queued requests", 65_792), &group),
    ]
}
