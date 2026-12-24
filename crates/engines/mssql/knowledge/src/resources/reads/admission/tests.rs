use super::*;
use crate::{
    row::{NativeRow, Val, replace},
    session::scripted::FakeRead,
};
use culprit_model::MeasurementScope::Server;

/// An idle database whose server is as busy as `server`, sampled 12 seconds ago.
fn idle_database(server: Val) -> NativeRow {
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

async fn refused(rows: Vec<NativeRow>) -> (CollectionStop, PressureReading) {
    let refused = admit_resources(&mut FakeRead::new(vec![Ok(rows)])).await.unwrap_err();
    let stop = refused.stop().unwrap();
    (stop, refused.into_error().diagnostic().unwrap().pressure.clone().unwrap())
}

#[tokio::test]
async fn a_busy_server_that_puts_off_an_idle_database_is_named_with_its_number() {
    admit_resources(&mut FakeRead::new(vec![Ok(vec![idle_database(Val::Float(69.9))])])).await.unwrap();
    let (stop, reading) = refused(vec![idle_database(Val::Float(78.0))]).await;
    assert_eq!(stop, CollectionStop::Pressure);
    let expected = PressureReading {
        scope: Server,
        metric: Some("avg_instance_cpu_percent".into()),
        value: Some(78.0),
        limit: Some(70.0),
        sample_age_seconds: Some(12),
    };
    assert_eq!(reading, expected);
}

#[tokio::test]
async fn a_missing_number_an_old_sample_and_no_sample_are_told_apart() {
    let old = [("sample_at", Val::Text("2020-01-01T06:00:45Z".into()))];
    for (rows, expected) in [
        (
            vec![idle_database(Val::Null)],
            PressureReading {
                scope: Server,
                metric: Some("avg_instance_cpu_percent".into()),
                value: None,
                limit: Some(70.0),
                sample_age_seconds: Some(12),
            },
        ),
        (vec![replace(&idle_database(Val::Float(1.0)), &old)], PressureReading::without_sample(Database, Some(75))),
        (vec![], PressureReading::without_sample(Database, None)),
    ] {
        assert_eq!(refused(rows).await, (CollectionStop::PressureUnavailable, expected));
    }
}
