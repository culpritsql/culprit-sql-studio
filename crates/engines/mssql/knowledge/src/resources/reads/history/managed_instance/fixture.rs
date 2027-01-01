use crate::resources::managed_instance::layout;
use crate::row::{NativeRow, Val, replace};

pub fn layout_rows() -> Vec<NativeRow> {
    layout::Field::ALL
        .into_iter()
        .map(|field| {
            let (kind, length, precision, scale) = match field {
                layout::Field::Start => (42, 8, 27, 7),
                layout::Field::End => (61, 8, 23, 3),
                layout::Field::Cpu => (106, 5, 5, 2),
                layout::Field::Used => (106, 9, 18, 2),
                layout::Field::Cores => (56, 4, 10, 0),
                layout::Field::Reserved | layout::Field::Requests | layout::Field::Read | layout::Field::Written => {
                    (127, 8, 19, 0)
                }
                _ => (231, 256, 0, 0),
            };
            NativeRow::of(&[
                ("server_state", Val::Int(1)),
                ("server_performance_state", Val::Int(1)),
                ("native_object_id", Val::Int(99)),
                ("native_column", Val::Text(field.name().into())),
                ("native_type", Val::Int(kind)),
                ("native_length", Val::Int(length)),
                ("native_precision", Val::Int(precision)),
                ("native_scale", Val::Int(scale)),
            ])
        })
        .collect()
}

/// The managed instance that answers, at this time.
pub fn metadata(at: &str) -> NativeRow {
    let instance = crate::instance::fixture::metadata();
    replace(&instance, &[("edition", Val::Int(8)), ("observed_at", Val::Text(at.into()))])
}

/// One interval, in a row that says again who answered.
pub fn frame(start: &str, end: &str) -> NativeRow {
    let interval = [
        ("started_at_ticks", Val::Int(100)),
        ("ms_ticks", Val::Int(600)),
        ("present", Val::Int(1)),
        ("start_time", Val::Text(start.into())),
        ("end_time", Val::Text(end.into())),
        ("avg_cpu_percent", Val::Text("12.34".into())),
        ("virtual_core_count", Val::Text("8".into())),
        ("reserved_storage_mb", Val::Text("1048576".into())),
        ("storage_space_used_mb", Val::Text("9007199254740992.25".into())),
        ("io_request", Val::Text("9007199254740993".into())),
        ("io_bytes_read", Val::Text("9223372036854775807".into())),
        ("io_bytes_written", Val::Text("0".into())),
        ("resource_type", Val::Text("managed_instance".into())),
        ("resource_name", Val::Text("native-private-name".into())),
        ("sku", Val::Text("General Purpose".into())),
        ("hardware_generation", Val::Null),
    ];
    let instance = metadata("2020-01-01T06:10:00Z");
    NativeRow::new(instance.columns().map(|(name, value)| (name, value.clone())).chain(interval))
}
