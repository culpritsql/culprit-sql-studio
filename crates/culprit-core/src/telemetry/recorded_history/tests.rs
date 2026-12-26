use super::{
    CollectedQueryPopulation, CollectionDescription, Observation, ObservationBody, SnapshotDataset, SourcePartition,
    TelemetryRecord, UtcInstant,
};
use crate::telemetry::{SourceObservation, StateSnapshotDescription};
use culprit_model::{DatabaseIdentity, NativeIdentity, SourceContinuity};
use culprit_protocol::StatementPopulation;

/// A read of a server's counters between these two times.
fn counters(address: &str, system: &str, epoch: &str, [from, until]: [&str; 2]) -> CollectionDescription {
    let member = culprit_postgres_knowledge::instance::endpoint(address, "5432", system).unwrap();
    let engine = member.engine.clone();
    CollectionDescription {
        target: DatabaseIdentity::server(engine, "shop", "fixture.invalid", 5432, None).into(),
        partition: SourcePartition::InstanceLocal { member: Some(member), epoch: Some(epoch.into()) },
        source: culprit_postgres_knowledge::paged_capture::POSTGRES_STATEMENT_COUNTERS_SOURCE.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset: SnapshotDataset::StatementCounters,
            observed_from: from.into(),
            observed_until: until.into(),
            records: 0,
            sources: vec![],
        }),
    }
}

fn read() -> CollectionDescription {
    counters("10.0.0.1", "42", "first start", ["2030-05-06T10:02:00Z", "2030-05-06T10:02:01Z"])
}

fn time(minutes: &str) -> UtcInstant {
    UtcInstant::parse(&format!("2030-05-06T{minutes}Z")).unwrap()
}

#[test]
fn the_history_of_counters_is_the_server_that_counts() {
    let history = |source: &CollectionDescription| source.counted_history().unwrap();
    let own = history(&read());
    assert_eq!(own.query_ids.id(), Some("42"));
    assert_eq!(history(&counters("10.0.0.1", "42", "second start", ["", ""])), own, "a restart changes nothing");
    let standby = history(&counters("10.0.0.2", "42", "first start", ["", ""]));
    assert_ne!(standby.population, own.population);
    let new_cluster = history(&counters("10.0.0.1", "43", "first start", ["", ""]));
    assert_eq!(new_cluster.population, own.population);
    assert_ne!(new_cluster.query_ids, own.query_ids);

    assert!(read().recorded_in(&own.population).is_some());
    let other = CollectedQueryPopulation::Population { identity: NativeIdentity::new("10.0.0.2") };
    assert!(read().recorded_in(&other).is_none());
    let unnamed = CollectionDescription {
        partition: SourcePartition::InstanceLocal { member: None, epoch: Some("first start".into()) },
        ..read()
    };
    assert_eq!(unnamed.counted_history(), None);
}

#[test]
fn an_incident_of_counters_goes_on_after_a_restart_and_ends_with_the_cluster() {
    let scope = |system: &str, epoch: &str| {
        let source = counters("10.0.0.1", system, epoch, ["2030-05-06T10:02:00Z", "2030-05-06T10:02:01Z"]);
        source.history_scope(source.counted_history().unwrap().population).unwrap()
    };
    let own = scope("42", "first start");
    assert!(own.same_scope(&scope("42", "second start")));
    assert_eq!(own.partition, SourcePartition::Target);
    let new_cluster = scope("43", "first start");
    assert!(new_cluster.replaces(&own) && !new_cluster.same_scope(&own));
    let unknown = CollectedQueryPopulation::Population { identity: NativeIdentity::new("10.0.0.2") };
    assert!(read().history_scope(unknown).is_err());
}

#[test]
fn a_read_can_only_have_reached_its_own_time_or_the_end_of_the_hour_before() {
    let source = read();
    for (at, expected) in
        [("10:02:00", true), ("10:02:01", true), ("10:00:00", true), ("10:01:00", false), ("10:03:00", false)]
    {
        assert_eq!(source.read_hour_until(&time(at)), expected, "{at}");
    }
    assert!(!source.read_hour_until(&time("09:00:00")));
    assert!(source.read_past(&time("10:00:00")) && !source.read_past(&time("10:03:00")));
}

#[test]
fn the_read_before_says_since_when_the_statements_are_counted() {
    let since = |from: Option<&str>| {
        let mut all: StatementPopulation = StatementPopulation {
            scope: culprit_model::MeasurementScope::Database,
            observed_at: time("10:02:00"),
            reset: culprit_model::ResetMarker::Unknown,
            removals: None,
            statements: 0,
            totals: vec![],
            since: None,
        };
        all.since = from.map(|from| culprit_protocol::StatementsSince {
            observed_at: time(from),
            removals: None,
            totals: vec![],
            unchanged: 0,
            unlisted: culprit_protocol::UnlistedStatements::none(),
            nested: culprit_protocol::UnlistedStatements::none(),
        });
        let body = ObservationBody::StatementPopulation(Box::new(all));
        TelemetryRecord::Operational(Observation::sample("pg_stat_statements", StatementPopulation::KEY, body))
    };
    assert_eq!(read().recorded_from(&[since(Some("09:57:00"))]), Some(time("09:57:00")));
    assert_eq!(read().recorded_from(&[since(None)]), None);
    assert_eq!(read().recorded_from(&[]), None);
}
