use super::*;
use crate::evidence::ClickHouseIncident;
use crate::test_capture::{Row, failed_insert, family, row, saved};
use culprit_protocol::own_rows::test_support::SavedRead;
use std::convert::Infallible;

type Source = SavedRead<Infallible>;
const OPERATIONAL: ClickhouseConditionFamily = ClickhouseConditionFamily::Operational;

fn plain(source: &Source) -> IncidentRead<'_, ClickhouseFact, Source> {
    IncidentRead { source, dataset: DatasetFields::Operational, recorded: Recorded::Nothing }
}

#[test]
fn a_new_incident_must_start_from_an_operational_read_of_our_own_tables() {
    let source = saved(&[row(failed_insert())]);
    let family_of = <ClickhouseFact as OwnConditions<Source, Row>>::family;
    assert_eq!(family_of(&plain(&source)), Some(OPERATIONAL));
    assert_eq!(family_of(&IncidentRead { recorded: Recorded::Acquisition, ..plain(&source) }), None);
    assert_eq!(family_of(&IncidentRead { dataset: DatasetFields::Settings, ..plain(&source) }), None);
    let other = Source { source: "other".into(), ..source };
    assert_eq!(family_of(&plain(&other)), None);
}

#[test]
fn a_failed_insert_names_its_own_family_as_context_and_only_a_healthy_row_clears_a_condition() {
    let rows = [row(family("7", "INSERT INTO events SELECT 1")), row(failed_insert()), row(family("8", "SELECT 42"))];
    let source = saved(&rows);
    let read = plain(&source);
    let views = rows.each_ref().map(|row| Some(RowView { own: Some(&row.fact), row }));
    let meaning = ClickhouseFact::meaning(OPERATIONAL, &read, &views, 1).unwrap().unwrap();
    assert_eq!(meaning.beside.iter().map(|(position, _)| *position).collect::<Vec<_>>(), [0]);
    assert!(ClickhouseFact::meaning(OPERATIONAL, &read, &views, 0).is_err());
    let cleared = |position: usize| ClickhouseFact::is_over(OPERATIONAL, &read, views[position].as_ref().unwrap());
    assert!(cleared(0));
    assert!(!cleared(1));
}

#[test]
fn every_incident_keeps_its_saved_form() {
    let kinds = [
        "async-insert-failure",
        "concurrency-limit",
        "cpu-slot-wait",
        "deadlock-avoided",
        "disk-space",
        "distributed-query-regression",
        "distributed-send-blocked",
        "external-aggregation",
        "external-distinct",
        "external-join",
        "external-set",
        "external-sort",
        "global-worker-queue-delay",
        "growing-merge-queue",
        "keeper",
        "low-memory-headroom",
        "materialized-view-failure",
        "memory-limit",
        "memory-overcommit-wait",
        "mutation-failure",
        "network-failure",
        "packed-part-writer-spill",
        "parts-limit",
        "query-limit",
        "read-only-write",
        "read-write-lock-wait",
        "rejected-query",
        "replica-delay",
        "replica-read-only",
        "replica-session-expired",
        "replica-unavailable",
        "replication-retry",
        "slow-materialized-view",
        "sustained-cpu",
        "task-scheduling-failure",
        "thread-pool-lock-wait",
        "timeout",
        "worker-queue-wait",
    ];
    for kind in kinds {
        let line = format!(r#"{{"kind":"click-house","incident":"{kind}","subject":"{}"}}"#, "a".repeat(64));
        let saved: ClickhouseCondition = serde_json::from_str(&line).unwrap();
        assert_eq!(serde_json::to_string(&saved).unwrap(), line);
        assert!(saved.is_valid());
    }
    assert_eq!(kinds.len(), ClickHouseIncident::ASKS.len(), "a new kind needs its saved name here");
}
