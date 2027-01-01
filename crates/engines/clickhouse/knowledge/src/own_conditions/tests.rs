use super::*;
use crate::evidence::ClickHouseIncident;
use crate::reads::{DeclaredRead, replication_queue::ReplicationQueue};
use crate::test_capture::{Row, failed_insert, family, node_statement, row, saved, sending_stop, task_of, writer};
use culprit_check_kit::test_support::saved_conditions;
use culprit_model::{StateSourceCoverage, finding::QueryPart, i18n::Message};
use culprit_protocol::{
    CollectionStop,
    derived_diagnosis::responsibility::{StatementEvidence, Suspect},
    own_rows::test_support::SavedRead,
};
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

/// The delay is in another table, so the incident opens all the same.
#[test]
fn a_late_replica_says_that_its_queue_was_too_long_to_name_the_source() {
    let late = |delay: u64| -> ClickHouseObservation {
        serde_json::from_value(serde_json::json!({ "kind": "replica", "observation": {
            "node": "node", "database": "demo", "table": "events", "replica_name": "r1", "is_readonly": 0,
            "is_session_expired": 0, "queue_size": 40, "oldest_seconds": 100, "absolute_delay": delay,
            "read_seconds": 500,
        } }))
        .unwrap()
    };
    let said = |of: ClickHouseObservation, stop: Option<CollectionStop>| {
        let rows = [row(of)];
        let mut source = saved(&rows);
        let queue = |stop: CollectionStop| {
            StateSourceCoverage::unavailable(ReplicationQueue::READ.source.name.into(), stop.error().code, Some(stop))
        };
        source.snapshot.sources.extend(stop.map(queue));
        let views = rows.each_ref().map(|row| Some(RowView { own: Some(&row.fact), row }));
        let meaning = ClickhouseFact::meaning(OPERATIONAL, &plain(&source), &views, 0).unwrap().unwrap();
        meaning.limitations.iter().map(Message::render).collect::<Vec<_>>()
    };
    let too_long = "The replication queue was too long to name the replica that the oldest task comes from. It has more than \
                    this read may go over.";
    assert_eq!(said(late(400), Some(CollectionStop::RowLimit)), [too_long]);
    assert_eq!(said(late(400), Some(CollectionStop::ByteLimit)), [too_long]);
    assert_eq!(said(late(400), Some(CollectionStop::TimedOut)), [CollectionStop::TimedOut.message().render()]);
    assert!(said(late(400), None).is_empty());
    assert!(said(failed_insert(), Some(CollectionStop::RowLimit)).is_empty(), "the queue has nothing to say about it");
}

#[test]
fn a_case_is_called_what_went_wrong_and_not_what_to_do_about_it() {
    let condition = ClickHouseOriginalCondition::from_observation(&failed_insert()).unwrap();
    let words = &condition.incident.declared().words;
    let called = ClickhouseCondition::Recorded(condition.clone()).title();
    assert_eq!(called.render(), (words.title)().render());
    assert_ne!(called.render(), (words.next_step)().render());
}

#[test]
fn every_incident_keeps_its_saved_form_and_opens_from_its_limit_on() {
    let others = [
        task_of(1, Some("r1")),
        writer("5", "demo.events", 800),
        node_statement(1, "etl", [9, 9], [9, 9]),
        sending_stop("events", "ops"),
    ];
    let shown_by = |_: Option<()>, row: &ClickHouseObservation| {
        let condition = ClickHouseOriginalCondition::from_observation(row)?;
        let names = named_by(condition.incident.declared().names, row);
        let at_work = recorded_meaning(row, others.iter().enumerate())?.at_work.into_iter();
        let beside = at_work.filter_map(|run| match run.statement.part {
            QueryPart::DidTheWork { .. } => Some(Suspect::Statement(StatementEvidence::MeasuredWork)),
            QueryPart::AskedForIt => Some(Suspect::Statement(StatementEvidence::AskedForIt)),
            QueryPart::HadTheTrouble => None,
        });
        Some((ClickhouseCondition::Recorded(condition), row.incident_extent(), names, beside.collect()))
    };
    saved_conditions(ClickHouseIncident::CASES, include_str!("saved.jsonl"), shown_by, &[]);
}
