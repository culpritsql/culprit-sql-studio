pub(crate) use culprit_mssql_knowledge::resources::reads::admission::*;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::read::ReadError;
    use crate::{resources::test_support::*, value::Val};
    use culprit_mssql_knowledge::resources::reads::history::fixture::latest_row;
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
        assert!(matches!(admit_resources(&mut io).await, Err(ReadError::Stopped(CollectionStop::Pressure))));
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
            assert!(matches!(
                admit_resources(&mut io).await,
                Err(ReadError::Stopped(CollectionStop::PressureUnavailable))
            ));
        }
        let mut io = FakeRead::new(vec![Ok(vec![replace(
            &healthy,
            &[("avg_instance_cpu_percent", Val::Float(80.0)), ("avg_cpu_percent", Val::Float(0.0))],
        )])]);
        assert!(matches!(admit_resources(&mut io).await, Err(ReadError::Stopped(CollectionStop::Pressure))));
        let mut io = FakeRead::new(vec![Err(ReadError::Stopped(CollectionStop::Cancelled))]);
        assert!(matches!(admit_resources(&mut io).await, Err(ReadError::Stopped(CollectionStop::Cancelled))));
    }
}
