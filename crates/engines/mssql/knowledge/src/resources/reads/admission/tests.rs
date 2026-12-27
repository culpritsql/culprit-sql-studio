use super::*;
use crate::{
    row::{NativeRow, Val, replace},
    session::scripted::FakeRead,
};
use culprit_model::{LimitedResource, MeasurementScope::Server};
use culprit_protocol::recipes::ReadUse;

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
        resource: Some(Cpu),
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
                resource: None,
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

/// What each check measures, by the owner of the load.
const OF_A_DATABASE: [(MeasurementScope, LimitedResource); 5] =
    [(Database, Cpu), (Server, Cpu), (Database, Workers), (Database, DataReads), (Database, LogWrites)];

fn loads(measured: impl IntoIterator<Item = (MeasurementScope, LimitedResource)>) -> Vec<MeasuredLoad> {
    measured.into_iter().map(|(scope, resource)| MeasuredLoad { scope, resource }).collect()
}

/// What the check of a database, of a pool and of a server of its own measures. All of them are idle.
pub(crate) async fn loads_of_each_check() -> [Vec<MeasuredLoad>; 3] {
    use crate::resources::reads::{history::fixture::instance_pressure_row, instance_admission};
    let mut database = FakeRead::new(vec![Ok(vec![idle_database(Val::Float(10.0))])]);
    admit_resources(&mut database).await.unwrap();
    let mut pool = FakeRead::new(vec![Ok(vec![pool_on(10.0)])]);
    admit_pool_resources(&mut pool).await.unwrap();
    let mut server = FakeRead::new(vec![Ok(vec![instance_pressure_row()])]);
    instance_admission::admit_instance_resources(&mut server).await.unwrap();
    [database.measured_loads.passed, pool.measured_loads.passed, server.measured_loads.passed]
}

/// An idle pool on a server that is so busy.
fn pool_on(server: f64) -> NativeRow {
    use crate::resources::reads::history::pool::fixture::row;
    let changes = [("avg_data_io_percent", Val::Float(0.0)), ("avg_instance_cpu_percent", Val::Float(server))];
    let row = replace(&row("2020-01-01T06:01:48Z"), &changes);
    let observed = ("observed_at", Val::Text("2020-01-01T06:02:00Z".into()));
    NativeRow::new(row.columns().map(|(name, value)| (name, value.clone())).chain([observed]))
}

/// Once the load is low enough again, only a read that measured it may say so.
#[tokio::test]
async fn a_check_names_the_loads_that_it_measured_only_if_the_read_goes_on() {
    use crate::resources::reads::{history::fixture::instance_pressure_row, instance_admission};
    use LimitedResource::{MemoryGrants, ServerMemory};
    let [database, pool, server] = loads_of_each_check().await;
    assert_eq!(database, loads(OF_A_DATABASE));
    assert_eq!(pool, loads([(Pool, Cpu), (Server, Cpu), (Pool, Workers), (Pool, DataReads), (Pool, LogWrites)]));
    let of_a_server = [Cpu, Workers, MemoryGrants, ServerMemory, DataReads, LogWrites];
    assert_eq!(server, loads(of_a_server.map(|resource| (Server, resource))));

    let mut busy = FakeRead::new(vec![Ok(vec![idle_database(Val::Float(78.0))])]);
    assert!(admit_resources(&mut busy).await.is_err());
    assert_eq!(busy.measured_loads.passed, [], "its database is idle, but the read didn't go on");
    let mut busy = FakeRead::new(vec![Ok(vec![pool_on(78.0)])]);
    assert!(admit_pool_resources(&mut busy).await.is_err());
    assert_eq!(busy.measured_loads.passed, []);
    let mut report = FakeRead::new(vec![Ok(vec![instance_pressure_row()])]);
    instance_admission::read_instance_pressure(&mut report).await.unwrap();
    assert_eq!(report.measured_loads.passed, [], "it reports the numbers, whatever they are");
}

const NOTHING: ReadUse =
    ReadUse { workers: false, data_reads: false, log_writes: false, memory_grants: false, may_run_at_high_cpu: false };

/// How the check ends for a read that uses this, and which loads it names as low enough.
async fn checked(uses: ReadUse, load: &[(&str, Val)]) -> (ReadResult<()>, Vec<MeasuredLoad>) {
    let row = replace(&idle_database(Val::Float(0.5)), load);
    let mut reader = FakeRead::new(vec![Ok(vec![row])]).declaring(uses);
    let ended = admit_resources(&mut reader).await;
    (ended, reader.measured_loads.passed)
}

fn reading(refused: ReadResult<()>) -> PressureReading {
    refused.unwrap_err().into_error().diagnostic().unwrap().pressure.clone().unwrap()
}

/// Each number of the check stops a read at its limit exactly if the read adds to what the number measures.
#[tokio::test]
async fn each_limit_stops_the_reads_that_add_to_what_it_measures_and_no_other() {
    for (metric, limit, load) in [
        ("avg_cpu_percent", 70.0, (Database, Cpu)),
        ("avg_instance_cpu_percent", 70.0, (Server, Cpu)),
        ("max_worker_percent", 50.0, (Database, Workers)),
        ("avg_data_io_percent", 80.0, (Database, DataReads)),
        ("avg_log_write_percent", 80.0, (Database, LogWrites)),
    ] {
        let room_without_it = loads(OF_A_DATABASE.into_iter().filter(|measured| *measured != load));
        for uses in [NOTHING, ReadUse::EVERYTHING] {
            let (ended, passed) = checked(uses, &[(metric, Val::Float(limit - 0.1))]).await;
            ended.unwrap();
            assert_eq!(passed, loads(OF_A_DATABASE), "{metric}");

            let (ended, passed) = checked(uses, &[(metric, Val::Float(limit))]).await;
            if uses.adds_to(load.1) {
                let reading = reading(ended);
                assert_eq!((reading.metric.as_deref(), reading.value), (Some(metric), Some(limit)));
                assert_eq!((reading.scope, reading.resource), (load.0, Some(load.1)));
                assert_eq!(passed, []);
            } else {
                ended.unwrap();
                assert_eq!(passed, room_without_it, "the others still wait for {metric}");
            }

            let (ended, passed) = checked(uses, &[(metric, Val::Null)]).await;
            assert_eq!(ended.unwrap_err().stop(), Some(CollectionStop::PressureUnavailable), "nobody knows {metric}");
            assert_eq!(passed, []);
        }
    }
}

#[tokio::test]
async fn a_read_that_passes_one_full_load_still_waits_for_the_next_one() {
    let writes_no_log = ReadUse { log_writes: false, ..ReadUse::EVERYTHING };
    let load = [("avg_log_write_percent", Val::Float(100.0)), ("max_worker_percent", Val::Float(50.0))];
    let (ended, passed) = checked(writes_no_log, &load).await;
    assert_eq!((reading(ended).resource, passed), (Some(Workers), vec![]));
}

#[tokio::test]
async fn one_pressure_read_records_multiple_shortages_even_for_an_exempt_client() {
    let busy = replace(
        &idle_database(Val::Float(5.0)),
        &[("avg_data_io_percent", Val::Float(99.0)), ("avg_log_write_percent", Val::Float(88.0))],
    );
    for uses in [ReadUse::EVERYTHING, NOTHING] {
        let mut reader = FakeRead::new(vec![Ok(vec![busy.clone()])]).declaring(uses);
        let admitted = admit_resources(&mut reader).await.is_ok();
        assert_eq!(admitted, !uses.data_reads);
        assert!(reader.measured_loads.is_valid());
        let high = reader.measured_loads.high;
        assert_eq!(high.len(), 2);
        assert_eq!(high[0].load(), Some(MeasuredLoad { scope: Database, resource: DataReads }));
        assert_eq!(high[1].load(), Some(MeasuredLoad { scope: Database, resource: LogWrites }));
        assert_eq!((high[0].value, high[1].value), (Some(99.0), Some(88.0)));
        assert_eq!(high[0].sample_age_seconds, Some(12));
        assert_eq!(reader.measured_loads.passed.is_empty(), !admitted);
        assert_eq!(reader.calls.len(), 1);
    }
}
