use super::*;
use crate::resources::reads::history::fixture::latest_row;
use crate::row::{Val, replace};
use crate::session::ReadError;
use crate::session::scripted::FakeRead;
use culprit_protocol::CollectionStop;

#[tokio::test]
async fn database_cpu_saturation_refuses_new_source_work_even_when_host_cpu_is_low() {
    let row = replace(
        &latest_row("2020-01-01T06:01:59Z"),
        &[
            ("avg_cpu_percent", Val::Float(95.0)),
            ("avg_instance_cpu_percent", Val::Float(10.0)),
            ("max_worker_percent", Val::Float(0.0)),
            ("avg_data_io_percent", Val::Float(0.0)),
            ("avg_log_write_percent", Val::Float(0.0)),
        ],
    );
    let mut io = FakeRead::new(vec![Ok(vec![row])]);
    assert_eq!(admit_resources(&mut io).await.unwrap_err().stop(), Some(CollectionStop::Pressure));
    assert_eq!(io.calls.len(), 1, "one pressure observation, with no retry");
}

#[tokio::test]
async fn pressure_admission_uses_native_scope_and_rejects_missing_stale_invalid_or_future_samples() {
    let healthy = replace(
        &latest_row("2020-01-01T06:01:59Z"),
        &[
            ("avg_instance_cpu_percent", Val::Float(20.0)),
            ("max_worker_percent", Val::Float(0.0)),
            ("avg_data_io_percent", Val::Float(0.0)),
            ("avg_log_write_percent", Val::Float(0.0)),
        ],
    );
    let mut io = FakeRead::new(vec![Ok(vec![healthy.clone()])]);
    assert!(admit_resources(&mut io).await.is_ok());
    assert_eq!(io.calls.len(), 1);
    for rows in [
        vec![],
        vec![replace(&healthy, &[("sample_at", Val::Text("2020-01-01T06:00:59Z".into()))])],
        vec![replace(&healthy, &[("avg_instance_cpu_percent", Val::Null)])],
        vec![replace(&healthy, &[("avg_cpu_percent", Val::Null)])],
        vec![replace(&healthy, &[("avg_instance_cpu_percent", Val::Float(f64::NAN))])],
        vec![replace(&healthy, &[("sample_at", Val::Text("2020-01-01T06:02:00.0000001Z".into()))])],
    ] {
        let mut io = FakeRead::new(vec![Ok(rows)]);
        assert_eq!(admit_resources(&mut io).await.unwrap_err().stop(), Some(CollectionStop::PressureUnavailable));
    }
    let mut io = FakeRead::new(vec![Ok(vec![replace(
        &healthy,
        &[("avg_instance_cpu_percent", Val::Float(80.0)), ("avg_cpu_percent", Val::Float(0.0))],
    )])]);
    assert_eq!(admit_resources(&mut io).await.unwrap_err().stop(), Some(CollectionStop::Pressure));
    let mut io = FakeRead::new(vec![Err(ReadError::Stopped(CollectionStop::Cancelled))]);
    assert!(matches!(admit_resources(&mut io).await, Err(ReadError::Stopped(CollectionStop::Cancelled))));
}

/// It was put off for so long that the schedule sends it although nothing has changed.
#[tokio::test]
async fn a_read_that_goes_anyway_reports_what_is_too_high_and_ends_only_if_the_server_refuses_it() {
    let busy = replace(
        &latest_row("2020-01-01T06:01:59Z"),
        &[
            ("avg_cpu_percent", Val::Float(95.0)),
            ("avg_instance_cpu_percent", Val::Float(10.0)),
            ("max_worker_percent", Val::Float(0.0)),
            ("avg_data_io_percent", Val::Float(0.0)),
            ("avg_log_write_percent", Val::Float(0.0)),
        ],
    );
    let mut io = FakeRead::new(vec![Ok(vec![busy])]).going_anyway();
    assert!(admit_resources(&mut io).await.is_ok());
    let high = io.measured_loads.high.iter().filter_map(PressureReading::load).collect::<Vec<_>>();
    assert_eq!(high, [MeasuredLoad { scope: Database, resource: Cpu }]);
    assert_eq!(io.measured_loads.passed, [], "nothing had room for it");
    // Without a sample nobody knows the load. That holds the read up no longer either.
    let mut io = FakeRead::new(vec![Ok(vec![])]).going_anyway();
    assert!(admit_resources(&mut io).await.is_ok());
    let mut io = FakeRead::new(vec![Ok(vec![])]).going_anyway();
    assert!(admit_pool_resources(&mut io).await.is_ok());
    for stopped in [CollectionStop::Pressure, CollectionStop::Cancelled] {
        let mut io = FakeRead::new(vec![Err(ReadError::Stopped(stopped))]).going_anyway();
        assert_eq!(admit_resources(&mut io).await.unwrap_err().stop(), Some(stopped));
        let mut io = FakeRead::new(vec![Err(stopped.error().into())]).going_anyway();
        assert_eq!(admit_pool_resources(&mut io).await.unwrap_err().stop(), Some(stopped));
    }
}
