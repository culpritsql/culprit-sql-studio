use super::{WaitCounterEngine, answers_of, datasets, limitations};
use crate::{
    facts::{EngineFact, MssqlFact},
    telemetry::{NativeDataset, SnapshotDataset, WaitCounterSnapshot},
};
use culprit_model::{
    Counter, DatabaseIdentity, EngineId, MeasurementScope, ResetMarker, StateSourceCoverage, i18n::Message,
};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_portable_roster::engine_ids::{MSSQL, POSTGRES, SQLITE};
use culprit_protocol::{
    CollectionTarget, NativeReadContext, ObservationReadContext, SourcePartition,
    own_rows::{FactOwner, Lends, MemberReads},
    wait_semantics::{WaitCounterObservation, counters::WaitCounterRead, snapshot::OwnWaitCounters},
};

/// A made-up engine that takes only counters whose read has a scope.
struct Shop;

impl Lends<Shop> for EngineFact {
    fn lend(&self) -> Option<&Shop> {
        matches!(self, Self::Postgres(_)).then_some(&Shop)
    }
}

impl FactOwner for Shop {
    type Dataset = MssqlDataset;
    type Question = ();
    const MEMBER_READS: Option<MemberReads<MssqlDataset>> = None;
}

impl OwnWaitCounters for Shop {
    const DATASET: MssqlDataset = MssqlDataset::WaitCounters;

    fn proves(scope: Option<&Self>, _: &WaitCounterRead<'_>) -> bool {
        scope.is_some()
    }

    fn holds(scope: Option<&Self>, _: &CollectionTarget, wait: &WaitCounterObservation) -> bool {
        scope.is_some() && wait.wait_type == "till"
    }

    fn limitations(&self) -> Vec<Message> {
        vec!["Only while the shop is open.".into()]
    }
}

fn of_postgres() -> EngineFact {
    let data = serde_json::json!({"subject": "app", "age": 1000.0, "freeze_max_age": 400_000_000.0});
    let fact = serde_json::json!({"engine": "postgres", "fact": {"kind": "multixact-freeze-age", "data": data}});
    serde_json::from_value(fact).unwrap()
}

fn of_mssql() -> EngineFact {
    EngineFact::Mssql(MssqlFact::ReadableSecondaryRecoveryScope)
}

fn target(engine: EngineId) -> CollectionTarget {
    DatabaseIdentity::server(engine, "shop", "server.example", 1, None).into()
}

fn wait(wait_type: &str) -> WaitCounterObservation {
    WaitCounterObservation {
        mechanism: None,
        source: crate::source_id::WAITS.into(),
        wait_type: wait_type.into(),
        scope: MeasurementScope::Database,
        reset: ResetMarker::Unknown,
        waiting_tasks_count: Counter::new(1),
        wait_time_ms: Counter::new(5),
        signal_wait_time_ms: Counter::new(1),
        max_wait_time_ms: Counter::new(5),
    }
}

fn read(engine: Option<EngineId>, scope: Option<EngineFact>) -> WaitCounterSnapshot {
    let context = |engine| ObservationReadContext::Native {
        context: Box::new(NativeReadContext {
            target: target(engine),
            partition: SourcePartition::Target,
            observed_from: "2026-01-01T00:00:00Z".into(),
            observed_until: "2026-01-01T00:00:01Z".into(),
            database_writable: Some(true),
        }),
    };
    WaitCounterSnapshot {
        scope: scope.map(Box::new),
        context: engine.map(context),
        sources: vec![StateSourceCoverage::collected(crate::source_id::WAITS.into(), 1)],
        observations: vec![wait("WRITELOG")],
        read_complete: true,
    }
}

#[test]
fn an_engine_is_asked_with_its_own_scope_and_refuses_that_of_another() {
    let shop = answers_of::<Shop>(SQLITE, |_| of_postgres());
    let (own, foreign) = (of_postgres(), of_mssql());
    let (till, door) = (wait("till"), wait("door"));
    let holds = |scope, wait| (shop.holds)(scope, &target(SQLITE), wait);
    assert!(holds(Some(&own), &till));
    assert!(!holds(Some(&own), &door));
    assert!(!holds(None, &till));
    assert!(!holds(Some(&foreign), &till));
    let read = read(None, None);
    let counters = WaitCounterRead::checked(None, &read.sources, &read.observations, true).unwrap();
    assert!((shop.proves)(Some(&own), &counters));
    assert!(!(shop.proves)(None, &counters));
    assert!(!(shop.proves)(Some(&foreign), &counters));
    assert_eq!((shop.limitations)(&own).len(), 1);
    assert!((shop.limitations)(&foreign).is_empty());
}

#[test]
fn only_an_engine_that_saves_such_counters_can_explain_a_scope() {
    assert_eq!(datasets(), [SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::WaitCounters))]);
    assert_eq!(WaitCounterEngine::of(&MSSQL).unwrap().dataset, datasets()[0]);
    assert!(WaitCounterEngine::of(&POSTGRES).is_none());
    assert!(limitations(&of_postgres()).is_empty());
    for engine in [None, Some(POSTGRES), Some(MSSQL)] {
        assert!(read(engine.clone(), None).is_valid(), "{engine:?}");
        for scope in [of_postgres(), of_mssql()] {
            assert!(!read(engine.clone(), Some(scope)).is_valid(), "{engine:?}");
        }
    }
}
