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

/// Once the load is low enough again, only a read that measured it may say so.
#[tokio::test]
async fn a_check_names_the_loads_that_it_measured_only_if_all_of_them_have_room() {
    use crate::resources::reads::{
        history::{fixture::instance_pressure_row, pool::fixture::row as pool_row},
        instance_admission,
    };
    let distinct = |io: FakeRead| {
        let mut passed = io.passed_loads;
        passed.sort_by_key(|scope| format!("{scope:?}"));
        passed.dedup();
        passed
    };
    let mut idle = FakeRead::new(vec![Ok(vec![idle_database(Val::Float(10.0))])]);
    admit_resources(&mut idle).await.unwrap();
    assert_eq!(distinct(idle), [Database, Server]);
    let mut busy = FakeRead::new(vec![Ok(vec![idle_database(Val::Float(78.0))])]);
    assert!(admit_resources(&mut busy).await.is_err());
    assert_eq!(distinct(busy), [], "its database is idle, but the read didn't go on");

    for (server, expected) in [(10.0, vec![Pool, Server]), (78.0, vec![])] {
        let changes = [("avg_data_io_percent", Val::Float(0.0)), ("avg_instance_cpu_percent", Val::Float(server))];
        let row = replace(&pool_row("2020-01-01T06:01:48Z"), &changes);
        let observed = ("observed_at", Val::Text("2020-01-01T06:02:00Z".into()));
        let row = NativeRow::new(row.columns().map(|(name, value)| (name, value.clone())).chain([observed]));
        let mut pool = FakeRead::new(vec![Ok(vec![row])]);
        assert_eq!(admit_pool_resources(&mut pool).await.is_ok(), !expected.is_empty());
        assert_eq!(distinct(pool), expected);
    }

    let mut instance = FakeRead::new(vec![Ok(vec![instance_pressure_row()])]);
    instance_admission::admit_instance_resources(&mut instance).await.unwrap();
    assert_eq!(distinct(instance), [Server]);
    let mut report = FakeRead::new(vec![Ok(vec![instance_pressure_row()])]);
    instance_admission::read_instance_pressure(&mut report).await.unwrap();
    assert_eq!(distinct(report), [], "it reports the numbers, whatever they are");
}

const WRITES_NO_LOG: ReadUse = ReadUse { log: LogUse::WritesNone };

/// How the check ends for a read that says this about itself, and which loads it names as low enough.
async fn checked(uses: ReadUse, load: &[(&str, Val)]) -> (ReadResult<()>, Vec<MeasurementScope>) {
    let row = replace(&idle_database(Val::Float(0.5)), load);
    let mut reader = FakeRead::new(vec![Ok(vec![row])]).declaring(uses);
    let ended = admit_resources(&mut reader).await;
    let named = |scope: &MeasurementScope| reader.passed_loads.contains(scope);
    (ended, [Database, Server].into_iter().filter(named).collect())
}

fn reading(refused: ReadResult<()>) -> PressureReading {
    refused.unwrap_err().into_error().diagnostic().unwrap().pressure.clone().unwrap()
}

/// The others wait for the log, and only a read that found room there may end that. This one didn't find any.
#[tokio::test]
async fn a_read_that_writes_no_log_goes_on_while_the_log_is_full_and_doesnt_say_that_there_is_room() {
    const LOG: &str = "avg_log_write_percent";
    for (percent, room) in [(79.9, vec![Database, Server]), (80.0, vec![Server]), (100.0, vec![Server])] {
        let load = [(LOG, Val::Float(percent))];
        let (ended, passed) = checked(WRITES_NO_LOG, &load).await;
        ended.unwrap();
        assert_eq!(passed, room, "{percent}");

        let (ended, passed) = checked(ReadUse::UNDECLARED, &load).await;
        if percent < 80.0 {
            ended.unwrap();
            assert_eq!(passed, room);
        } else {
            let reading = reading(ended);
            assert_eq!((reading.metric.as_deref(), reading.value), (Some(LOG), Some(percent)));
            assert_eq!(passed, []);
        }
    }
    let (ended, passed) = checked(WRITES_NO_LOG, &[(LOG, Val::Null)]).await;
    assert_eq!(ended.unwrap_err().stop(), Some(CollectionStop::PressureUnavailable), "nobody knows how full it is");
    assert_eq!(passed, []);
}

#[tokio::test]
async fn a_read_that_writes_no_log_waits_for_every_other_load() {
    for (metric, limit) in [
        ("avg_cpu_percent", 70.0),
        ("avg_instance_cpu_percent", 70.0),
        ("max_worker_percent", 50.0),
        ("avg_data_io_percent", 80.0),
    ] {
        for log in [0.5, 100.0] {
            let load = [("avg_log_write_percent", Val::Float(log)), (metric, Val::Float(limit))];
            let (ended, passed) = checked(WRITES_NO_LOG, &load).await;
            let reading = reading(ended);
            assert_eq!((reading.metric.as_deref(), reading.value), (Some(metric), Some(limit)));
            assert_eq!(passed, []);
        }
    }
}
