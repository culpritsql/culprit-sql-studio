//! The check of the load on a server whose numbers a test chose.
use super::admit_resources;
use crate::{
    row::{NativeRow, Val},
    session::scripted::FakeRead,
};
use culprit_model::error::PressureReading;
use culprit_protocol::{read_metrics::ReadLoads, recipes::WhenBusy};

/// An idle database whose server is as busy as `server`, sampled 12 seconds ago.
pub(super) fn idle_database(server: Val) -> NativeRow {
    let mut fields = vec![
        ("sample_at", Val::Text("2020-01-01T06:01:48Z".into())),
        ("observed_at", Val::Text("2020-01-01T06:02:00Z".into())),
        ("replica_role", Val::Int(0)),
    ];
    for metric in ["avg_cpu_percent", "avg_data_io_percent", "avg_log_write_percent", "max_worker_percent"] {
        fields.push((metric, Val::Float(0.5)));
    }
    for metric in ["avg_memory_usage_percent", "max_session_percent", "xtp_storage_percent"] {
        fields.push((metric, Val::Null));
    }
    for metric in ["avg_instance_memory_percent", "dtu_limit", "cpu_limit"] {
        fields.push((metric, Val::Null));
    }
    fields.push(("avg_instance_cpu_percent", server));
    NativeRow::of(&fields)
}

/// What the check says to a read of an idle database whose server uses so much of its processors: the loads that it
/// reports if the read goes on, or else the one that refused it.
pub async fn check_on_a_server_at(
    cpu_percent: f64,
    when_busy: WhenBusy,
) -> std::result::Result<ReadLoads, PressureReading> {
    let mut reader = FakeRead::new(vec![Ok(vec![idle_database(Val::Float(cpu_percent))])]);
    if when_busy == WhenBusy::GoesAnyway {
        reader = reader.going_anyway();
    }
    match admit_resources(&mut reader).await {
        Ok(()) => Ok(reader.measured_loads),
        Err(error) => Err(error.into_error().diagnostic().unwrap().pressure.clone().unwrap()),
    }
}
