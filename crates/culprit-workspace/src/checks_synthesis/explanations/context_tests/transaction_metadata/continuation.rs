//! Authenticated warehouse handles feed the unchanged pure owner; second points never replace first actor context.

use culprit_postgres_knowledge::source_question::PostgresAnswer;
use culprit_postgres_knowledge::transaction_metadata::TransactionMetadataWait;

use super::*;
use crate::capture_fixtures::transaction_metadata::continuation::{
    TransactionMetadataContinuationCase as Continued, TransactionMetadataObservation as Observation,
};
use culprit_core::evidence::EvidenceCapture;
use culprit_model::{coverage::StateSourceCoverage, derived_diagnosis::DerivedAttributionStatus};
use culprit_postgres_portable::capture::PostgresQuestion;
use culprit_protocol::{
    DiagnosticLifecycle, collector_fleet::ActivityPolicy, derived_diagnosis::participants::MAX_PARTICIPANTS,
};
struct Captures {
    basis: EvidenceCapture,
    first: EvidenceCapture,
    fresh: EvidenceCapture,
    second: EvidenceCapture,
    revision: DiagnosticRevision,
    /// What the poll leaves that saw the wait last.
    seen: DiagnosticCheckpoint,
}
impl Captures {
    fn originals<'a>(&'a self, history: &'a EvidenceCapture) -> Vec<&'a EvidenceCapture> {
        vec![history, &self.basis, &self.first, &self.fresh, &self.second]
    }
}
async fn captures(case: Continued, sequence: u64) -> Captures {
    let initial = if case == Continued::MultiXact { Case::MultiXact } else { Case::Overflow };
    let (basis, first, episode, _) = scenario_point(initial, sequence, InitialPoint::Continuation(case)).await;
    let mechanism = if case == Continued::MultiXact {
        TransactionMetadataWait::MultiXact
    } else {
        TransactionMetadataWait::Subtransaction
    };
    let next = crate::capture_fixtures::transaction_metadata::transaction_metadata_original_at(
        mechanism,
        "2020-01-01T12:01:10Z",
        "2020-01-01T12:01:11Z",
    );
    let fresh = retained(next.source, vec![next.original.record], sequence + 2).await;
    let native = fresh.verified_original().unwrap();
    let reference = native.reference(0).unwrap();
    let TelemetryRecord::Activity(actor) = &fresh.records()[0].row().record else { panic!() };
    let previous = DiagnosticCheckpoint { episodes: vec![episode.clone()], ..begun(&basis) };
    let update = observe_diagnostic_activity(
        fresh.source(),
        native.original(),
        &[DiagnosticActivityRow { reference: &reference, observation: actor }],
        Some(&previous),
        &ActivityPolicy::default(),
        "2020-01-01T12:01:11Z",
    )
    .unwrap();
    let seen = update.checkpoint;
    let before = seen.episodes.iter().find(|next| next.id == episode.id).unwrap().clone();
    let focus = SourceReadFocus::from_followup_input(
        SourceReadQuestion::Postgres(PostgresQuestion::TransactionMetadata),
        &before,
        fresh.source(),
        &reference,
        fresh.records()[0].row(),
    )
    .unwrap()
    .unwrap();
    let execution =
        SourceReadExecutionScope::from_context(focus.question, &fresh.source().activity_read_context().unwrap())
            .unwrap();
    let (source, records) =
        crate::capture_fixtures::transaction_metadata::continuation::transaction_metadata_continuation_result(
            &focus,
            &execution,
            case,
            Observation::Continued,
        );
    let second = retained(source, records, sequence + 3).await;
    let current = second.verified_original().unwrap();
    let references =
        (0..second.records().len()).map(|position| current.reference(position).unwrap()).collect::<Vec<_>>();
    let rows =
        references.iter().zip(second.records()).map(|(reference, row)| (reference, row.row())).collect::<Vec<_>>();
    let answer = focus
        .answer_from_originals(fresh.source(), fresh.records()[0].row(), second.source(), current.original(), &rows)
        .unwrap();
    assert!(matches!(answer, SourceReadAnswer::Postgres(PostgresAnswer::TransactionMetadata(_))));
    let pending = before.enroll_source_read(focus.clone()).unwrap();
    let pending = DiagnosticRevision::between(Some(&before), pending, "2020-01-01T12:01:11Z").unwrap().unwrap().episode;
    let collecting = pending.transition_source_read(&focus, SourceReadStageState::Collecting).unwrap();
    let collecting =
        DiagnosticRevision::between(Some(&pending), collecting, "2020-01-01T12:01:12Z").unwrap().unwrap().episode;
    let answered =
        collecting.transition_source_read(&focus, SourceReadStageState::Answered { answer: Box::new(answer) }).unwrap();
    let revision = DiagnosticRevision::between(Some(&collecting), answered, "2020-01-01T12:02:00Z").unwrap().unwrap();
    assert_eq!(revision.previous_revision.as_ref(), Some(&collecting.revision));
    assert_eq!(revision.episode.first, before.first);
    assert_eq!(revision.episode.source_reads.iter().count(), 2);
    Captures { basis, first, fresh, second, revision, seen }
}
fn assert_first_context(fixture: &Captures, incident: &DerivedIncident, expected_overflows: usize) {
    let first = fixture.first.verified_original().unwrap().reference(0).unwrap();
    assert_eq!(incident.with(Role::Affected).len(), 1);
    let overflowed = incident.with(Role::Contributor);
    assert_eq!((overflowed.len(), incident.others().len()), (expected_overflows, expected_overflows));
    assert!(incident.blames_no_statement());
    assert_eq!(incident.case.status, DerivedAttributionStatus::ActorOnly);
    assert!(overflowed.iter().all(|backend| backend.receipts().all(|cited| *cited == first)));
    assert!(incident.entry.evidence.iter().any(|evidence| evidence.reference.as_ref() == Some(&first)));
    assert!(incident.entry.reasons.iter().any(|reason| reason.contains("1234")));
    assert!(!incident.entry.reasons.iter().any(|reason| reason.contains("9999")));
    assert!(incident.case.participants.entries.len() <= MAX_PARTICIPANTS);
}
#[tokio::test]
async fn same_incident_counter_continuation_preserves_who_overflowed_first_and_xmin_without_a_second_roster() {
    for (index, case) in [Continued::Continued, Continued::MultiXact, Continued::OtherActors, Continued::WideRoster]
        .into_iter()
        .enumerate()
    {
        let sequence = 915_000 + index as u64 * 10;
        let fixture = captures(case, sequence).await;
        let revision = history_revision(fixture.revision.clone(), sequence + 4).await;
        let output = project_at(&fixture.originals(&revision), vec![], "2020-01-01T12:04:00Z").unwrap();
        let incident = &output.incidents[0];
        assert_first_context(&fixture, incident, if case == Continued::WideRoster { 31 } else { 1 });
        let second = fixture.second.verified_original().unwrap().reference(0).unwrap();
        assert!(incident.entry.evidence.iter().any(|evidence| evidence.reference.as_ref() == Some(&second)));
        assert!(
            incident
                .entry
                .reasons
                .iter()
                .any(|reason| reason.contains("2020-01-01T12:00:03Z") && reason.contains("2020-01-01T12:01:13Z"))
        );
        assert!(
            output.findings.is_empty(),
            "cluster-shared deltas and overflowed backends establish no exclusive cause"
        );
    }
}
#[tokio::test]
async fn a_missing_named_counter_followup_cannot_borrow_an_identical_ambient_original() {
    let fixture = captures(Continued::Continued, 915_100).await;
    let revision = history_revision(fixture.revision.clone(), 915_104).await;
    let ambient = retained(
        fixture.second.source().clone(),
        fixture.second.records().iter().map(|row| row.row().record.clone()).collect(),
        915_105,
    )
    .await;
    let second = fixture.second.verified_original().unwrap().reference(0).unwrap();
    let foreign = ambient.verified_original().unwrap().reference(0).unwrap();
    assert_ne!(second.capture, foreign.capture);
    assert_eq!(second.native_key, foreign.native_key);
    let output = project_at(
        &[&revision, &fixture.basis, &fixture.first, &fixture.fresh, &ambient],
        vec![],
        "2020-01-01T12:04:00Z",
    )
    .unwrap();
    let incident = &output.incidents[0];
    assert_first_context(&fixture, incident, 1);
    assert!(incident.entry.evidence.iter().all(|row| row.reference.as_ref() != Some(&foreign)));
    assert!(
        incident
            .entry
            .reasons
            .iter()
            .any(|text| text.as_str() == culprit_model::t!("view.transaction_metadata.limit.counters"))
    );
}

#[tokio::test]
async fn empty_ended_partial_unknown_changed_reset_or_missing_counter_never_erases_the_first_observation() {
    for (index, case) in [
        Continued::Partial,
        Continued::ChangedRequest,
        Continued::Empty,
        Continued::Unavailable,
        Continued::UnknownReset,
        Continued::ChangedReset,
        Continued::MissingCounter,
    ]
    .into_iter()
    .enumerate()
    {
        let sequence = 916_000 + index as u64 * 10;
        let fixture = captures(case, sequence).await;
        let revision = history_revision(fixture.revision.clone(), sequence + 4).await;
        let output = project_at(&fixture.originals(&revision), vec![], "2020-01-01T12:04:00Z").unwrap();
        let incident = &output.incidents[0];
        assert_first_context(&fixture, incident, 1);
        assert!(!incident.entry.reasons.is_empty());
        if matches!(case, Continued::Empty | Continued::Unavailable) {
            assert!(
                incident.entry.reasons.iter().any(|reason| reason.contains("no authenticated native counter body"))
            );
            assert!(fixture.second.records().is_empty());
        }
    }
}
#[tokio::test]
async fn independently_proved_recovery_keeps_the_first_point_and_unavailable_second_in_latest_gold_history() {
    let sequence = 917_000;
    let fixture = captures(Continued::Empty, sequence).await;
    let mut state = DiagnosticCheckpoint { episodes: vec![fixture.revision.episode.clone()], ..fixture.seen.clone() };
    let mut last = None;
    // Other requests can wait for the same in a moment. So the incident ends when the polls saw nobody wait for 15 minutes.
    for minute in (3..=17).step_by(2) {
        let at = format!("2020-01-01T12:{minute:02}:00Z");
        let mut source = fixture.fresh.source().clone();
        let SourceObservation::Activity { snapshot: frame, header: None, scope: None } = &mut source.observation else {
            panic!()
        };
        (frame.at, frame.observed_from, frame.observed_until) = (at.clone(), at.clone(), at.clone());
        frame.native_rows = 0;
        frame.observations = 0;
        frame.coverage = StateSourceCoverage::collected(source.source.clone(), 0);
        let empty = retained(source, vec![], sequence + 10 + minute).await;
        let original = empty.verified_original().unwrap();
        let update = observe_diagnostic_activity(
            empty.source(),
            original.original(),
            &[],
            Some(&state),
            &ActivityPolicy::default(),
            &at,
        )
        .unwrap();
        assert_eq!(update.checkpoint.episodes.is_empty(), minute == 17, "{at}");
        let ended = update.revisions.into_iter().find(|revision| revision.episode.id == fixture.revision.episode.id);
        assert_eq!(ended.is_some(), minute == 17, "{at}");
        state = update.checkpoint;
        last = ended.map(|ended| (empty, ended));
    }
    let (empty, recovered) = last.unwrap();
    assert_eq!(recovered.episode.lifecycle, DiagnosticLifecycle::Resolved);
    assert!(recovered.episode.recovery.is_some());
    assert_eq!(recovered.episode.source_reads, fixture.revision.episode.source_reads);
    let revision = history_revision(recovered, sequence + 40).await;
    let mut originals = fixture.originals(&revision);
    originals.push(&empty);
    let output = project_at(&originals, vec![], "2020-01-01T12:18:00Z").unwrap();
    assert_eq!(output.incidents[0].entry.lifecycle, DiagnosticLifecycle::Resolved);
    assert_first_context(&fixture, &output.incidents[0], 1);
}
