//! The existing neutral EOF/proof reader authenticates all inputs before shared source-free synthesis.

use super::*;
use crate::capture_fixtures::current_execution_profile::{
    ExecutionProfileCase, ExecutionProfileFixture, current_execution_profile_fixture, current_execution_profile_result,
    same_plan::session_with_plan,
};
use crate::capture_fixtures::mssql_test_ext::{MssqlAnswer, MssqlPrerequisite};
use culprit_core::telemetry::DiagnosticOriginalRow;
use culprit_model::{StateSourceCoverage, t};
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_protocol::{DiagnosticAnalysisStatus, collector_fleet::DiagnosticAnalysisIssue};
async fn captures(
    case: ExecutionProfileCase,
    sequence: u64,
) -> (EvidenceCapture, EvidenceCapture, EvidenceCapture, EvidenceCapture) {
    captures_with_context(case, sequence, false).await
}
pub(super) async fn captures_with_input_context(
    case: ExecutionProfileCase,
    sequence: u64,
) -> (EvidenceCapture, EvidenceCapture, EvidenceCapture, EvidenceCapture) {
    captures_with_context(case, sequence, true).await
}
async fn captures_with_context(
    case: ExecutionProfileCase,
    sequence: u64,
    include_context: bool,
) -> (EvidenceCapture, EvidenceCapture, EvidenceCapture, EvidenceCapture) {
    captures_from_fixture(
        current_execution_profile_fixture(ExecutionProfileCase::Observed),
        sequence,
        include_context,
        |focus, execution| {
            if include_context {
                crate::capture_fixtures::current_execution_profile::relational_inputs::current_execution_profile_result_with_input_context(focus, execution, case)
            } else {
                current_execution_profile_result(focus, execution, case)
            }
        },
    )
    .await
}

/// The incident of one request with its counters, and the question about its plan, which nobody has asked yet.
struct Slow {
    basis: EvidenceCapture,
    work: EvidenceCapture,
    episode: DiagnosticEpisode,
    focus: SourceReadFocus,
}

async fn slow_request(fixture: ExecutionProfileFixture, sequence: u64) -> Slow {
    slow_request_beside(vec![], fixture, sequence).await
}

/// The poll also saw these sessions.
async fn slow_request_beside(others: Vec<TelemetryRecord>, fixture: ExecutionProfileFixture, sequence: u64) -> Slow {
    let mut source = fixture.basis_source;
    let SourceObservation::Activity { snapshot, .. } = &mut source.observation else { panic!() };
    snapshot.observations += others.len() as u32;
    snapshot.native_rows = snapshot.observations;
    snapshot.coverage = StateSourceCoverage::collected(snapshot.coverage.source.clone(), snapshot.observations);
    let rows = std::iter::once(fixture.basis.record).chain(others).collect();
    let basis = retained(source, rows, sequence).await;
    let original = basis.verified_original().unwrap();
    let first = original.reference(0).unwrap();
    let mut work_source = fixture.work_source;
    let SourceObservation::Snapshot { header: Some(SnapshotCaptureHeader::FocusedRequest { result }), .. } =
        &mut work_source.observation
    else {
        panic!()
    };
    result.focus.as_mut().unwrap().parent = first.clone();
    let work = retained(work_source, vec![fixture.work.record], sequence + 1).await;
    let detail = work.verified_original().unwrap();
    let work_ref = detail.reference(0).unwrap();
    let original_episode = fixture.episode.into_history();
    let mut episode = DiagnosticEpisode::start(
        original.source().diagnostic_scope().unwrap(),
        original_episode.signal,
        original_episode.first_seen_at,
        first,
    )
    .unwrap();
    episode.analysis = DiagnosticAnalysisStatus::Analyzed;
    episode.report = Some(DiagnosticReport::CurrentRequestWork { observation: work_ref.clone() });
    let focus = SourceReadFocus::from_followup_input(
        SourceReadQuestion::Mssql(MssqlQuestion::CurrentExecutionProfile),
        &episode,
        detail.source(),
        &work_ref,
        detail.records()[0].row(),
    )
    .unwrap()
    .unwrap();
    drop(original);
    drop(detail);
    Slow { basis, work, episode, focus }
}

async fn captures_from_fixture(
    fixture: ExecutionProfileFixture,
    sequence: u64,
    include_context: bool,
    build_result: impl FnOnce(&SourceReadFocus, &SourceReadExecutionScope) -> (CollectionDescription, Vec<TelemetryRecord>),
) -> (EvidenceCapture, EvidenceCapture, EvidenceCapture, EvidenceCapture) {
    answered(slow_request(fixture, sequence).await, sequence, include_context, build_result).await
}

async fn answered(
    slow: Slow,
    sequence: u64,
    include_context: bool,
    build_result: impl FnOnce(&SourceReadFocus, &SourceReadExecutionScope) -> (CollectionDescription, Vec<TelemetryRecord>),
) -> (EvidenceCapture, EvidenceCapture, EvidenceCapture, EvidenceCapture) {
    let Slow { basis, work, mut episode, focus } = slow;
    let original = basis.verified_original().unwrap();
    let detail = work.verified_original().unwrap();
    let work_ref = detail.reference(0).unwrap();
    if include_context {
        let retained = SourceReadFocus::from_followup_input(
            SourceReadQuestion::Mssql(MssqlQuestion::RelationalInputContext),
            &episode,
            detail.source(),
            &work_ref,
            detail.records()[0].row(),
        )
        .unwrap()
        .unwrap();
        episode = episode
            .enroll_source_read(retained.clone())
            .unwrap()
            .transition_source_read(
                &retained,
                SourceReadStageState::Deferred { issue: DiagnosticAnalysisIssue::EvidenceUnavailable },
            )
            .unwrap();
    }
    let execution =
        SourceReadExecutionScope::from_context(focus.question, &original.source().source_read_context().unwrap())
            .unwrap();
    let (source, rows) = build_result(&focus, &execution);
    let captured = retained(source, rows, sequence + 2).await;
    let output = captured.verified_original().unwrap();
    let selected = output.reference(0).unwrap();
    let answer = focus
        .answer_from_originals(
            original.source(),
            original.records()[0].row(),
            output.source(),
            output.original(),
            &[(&selected, output.records()[0].row())],
        )
        .unwrap();
    assert!(matches!(answer, SourceReadAnswer::Mssql(MssqlAnswer::CurrentExecutionProfile(_))));
    let episode = episode
        .enroll_source_read(focus.clone())
        .unwrap()
        .transition_source_read(&focus, SourceReadStageState::Collecting)
        .unwrap()
        .transition_source_read(&focus, SourceReadStageState::Answered { answer: Box::new(answer) })
        .unwrap();
    drop(original);
    drop(detail);
    drop(output);
    let recorded = history(episode, sequence + 3).await;
    (basis, work, captured, recorded)
}
/// The request that was slow, with its client and SQL, seen first in the activity and then in its profile.
fn is_the_profiled_request(incident: &DerivedIncident, basis: &EvidenceCapture, profile: &EvidenceCapture) {
    let request = incident.only(Role::Affected);
    assert!(request.client.is_some() && request.statements.iter().any(|known| known.statement().sql.is_available()));
    assert!(request.sightings.iter().any(|seen| seen.evidence.capture == *basis.capture()));
    assert!(request.receipts().any(|receipt| receipt.capture == *profile.capture()));
}
#[tokio::test]
async fn canonical_profile_uses_one_pure_gold_owner_and_adds_its_text_and_row_to_the_affected_request() {
    let (basis, work, profile, history) = captures(ExecutionProfileCase::Observed, 890_001).await;
    let diagnosis = project(&[&history, &basis, &work, &profile], vec![]).unwrap();
    diagnosis.validate().unwrap();
    let incident = &diagnosis.incidents[0];
    is_the_profiled_request(incident, &basis, &profile);
    assert!(
        incident.others().is_empty() && incident.blames_no_statement(),
        "a profiled victim/task wait or uneven row count does not identify harmful SQL or a blocker generation"
    );
    assert!(incident.claimed().contains("9007199254740993"));
    assert!(incident.claimed().contains("PAGEIOLATCH_SH"));
    assert!(!incident.developer_action.is_empty() && !incident.verification.is_empty());
    assert!(incident.entry.reasons.iter().any(|text| text.as_str() == t!("view.execution_profile.population")));
    let read: DerivedDiagnosis = serde_json::from_slice(&serde_json::to_vec(&diagnosis).unwrap()).unwrap();
    assert_eq!(read, diagnosis);
}
#[tokio::test]
async fn missing_profile_body_changed_actor_and_unavailable_profiling_cannot_blame_anyone_or_silently_become_complete()
{
    for case in [
        ExecutionProfileCase::ChangedRequest,
        ExecutionProfileCase::Unavailable,
        ExecutionProfileCase::Empty,
        ExecutionProfileCase::UnknownWorker,
    ] {
        let (basis, work, profile, history) = captures(case, 890_011).await;
        let diagnosis = project(&[&history, &basis, &work, &profile], vec![]).unwrap();
        diagnosis.validate().unwrap();
        assert!(diagnosis.incidents[0].others().is_empty());
        if matches!(
            case,
            ExecutionProfileCase::ChangedRequest | ExecutionProfileCase::Unavailable | ExecutionProfileCase::Empty
        ) {
            assert!(
                diagnosis.incidents[0]
                    .entry
                    .reasons
                    .iter()
                    .any(|reason| reason == &t!("view.execution_profile.unavailable")
                        || reason == &t!("view.execution_profile.not_observed"))
            );
        }
        let missing = project(&[&history, &basis, &work], vec![]).unwrap();
        assert!(missing.incidents[0].others().is_empty());
        assert!(
            !missing.incidents[0].claimed().contains("9007199254740993"),
            "serialized answer counts cannot replace a missing original profile"
        );
    }
}
#[tokio::test]
async fn tampered_answer_ranges_cannot_override_authenticated_operator_rows() {
    let (basis, work, profile, history) = captures(ExecutionProfileCase::Observed, 890_021).await;
    let mut episode = revision(&history);
    assert_reopened_task_limit(&episode, &profile, MssqlQuestion::CurrentExecutionProfile);
    let mut stages = episode.source_reads.iter().cloned().collect::<Vec<_>>();
    let stage = stages
        .iter_mut()
        .find(|stage| stage.focus.question == SourceReadQuestion::Mssql(MssqlQuestion::CurrentExecutionProfile))
        .unwrap();
    let SourceReadStageState::Answered { answer } = &mut stage.state else { panic!() };
    let SourceReadAnswer::Mssql(MssqlAnswer::CurrentExecutionProfile(answer)) = answer.as_mut() else { panic!() };
    answer.evidence.nodes[0].rows_returned.maximum = Some(culprit_model::Counter::new(9_007_199_254_740_992));
    let originals = [
        basis.verified_original().unwrap(),
        work.verified_original().unwrap(),
        profile.verified_original().unwrap(),
        history.verified_original().unwrap(),
    ];
    let refs = originals.iter().collect::<Vec<_>>();
    if let Ok(stages) = SourceReadStages::from_stages(stages) {
        episode.source_reads = stages;
        assert!(
            IncidentExplanations::new(&refs)
                .for_episode_in(&episode, crate::fixture_admission::fixture_roster())
                .is_err()
        );
    }
}

fn revision(history: &EvidenceCapture) -> DiagnosticEpisode {
    let recorded = history.verified_original().unwrap();
    let TelemetryRecord::Operational(culprit_core::Observation {
        body: culprit_core::ObservationBody::DiagnosticRevision(revision),
        ..
    }) = &recorded.records()[0].row().record
    else {
        panic!()
    };
    revision.episode.clone()
}

/// The answer rests on the counters of the request that was asked about, and that one has an incident of its own.
#[tokio::test]
async fn an_incident_that_takes_over_the_live_plan_of_another_request_shows_its_numbers() {
    const PLAN: &str = "00000000000000AB";
    let observed = |focus: &SourceReadFocus, execution: &SourceReadExecutionScope| {
        current_execution_profile_result(focus, execution, ExecutionProfileCase::Observed)
    };
    let asked = session_with_plan("42", PLAN);
    let (basis, work, profile, history_of_asked) = captures_from_fixture(asked, 890_031, false, observed).await;
    let asked = revision(&history_of_asked);
    let own = slow_request(session_with_plan("43", PLAN), 890_041).await;
    let waits = own.episode.enroll_source_read(own.focus.clone()).unwrap();
    let taken = waits.answered_by(&asked).unwrap().expect("both do the same work");
    let recorded = history(taken, 890_045).await;

    let diagnosis = project(&[&recorded, &own.basis, &own.work, &basis, &work, &profile], vec![]).unwrap();
    diagnosis.validate().unwrap();
    let [incident] = diagnosis.incidents.as_slice() else { panic!("one incident") };
    assert!(incident.claimed().contains("9007199254740993"));
    let whose = t!("view.incident_history.shared_answer", session = "42");
    assert!(incident.entry.reasons.iter().any(|reason| reason == &whose), "{:?}", incident.entry.reasons);
    let sessions = incident.case.participants.entries.iter().map(|entry| entry.id()).collect::<Vec<_>>();
    assert_eq!(sessions, ["43"], "the other request isn't part of this incident");

    // Both run the same statement with the same plan, so only the request itself tells them apart.
    let (focus, _) = asked.source_reads.answers().next().unwrap();
    let (theirs, ours) = (work.verified_original().unwrap(), own.work.verified_original().unwrap());
    let (at, not_at) = (theirs.reference(0).unwrap(), ours.reference(0).unwrap());
    let [their_row, our_row] = [(&at, &theirs), (&not_at, &ours)]
        .map(|(reference, work)| DiagnosticOriginalRow { reference, record: &work.records()[0].row().record });
    assert!(focus.is_nominated_by(theirs.source(), &their_row));
    let mut moved = focus.clone();
    let SourceReadPrerequisite::Mssql(MssqlPrerequisite::ObservedCurrentExecutionRequest(proof)) =
        &mut moved.prerequisite
    else {
        panic!()
    };
    *proof.observation = not_at.clone();
    assert!(!moved.is_nominated_by(ours.source(), &our_row));
}

/// One incident of a poll refers to the counters of another request. That costs only the part that rests on them, and the
/// other incident keeps its whole answer.
#[tokio::test]
async fn an_incident_with_the_evidence_of_another_one_costs_only_itself() {
    let observed = |focus: &SourceReadFocus, execution: &SourceReadExecutionScope| {
        current_execution_profile_result(focus, execution, ExecutionProfileCase::Observed)
    };
    let fixture = session_with_plan("42", "00000000000000AB");
    let (basis, work, profile, asked) = captures_from_fixture(fixture, 890_051, false, observed).await;
    let own = slow_request(session_with_plan("43", "00000000000000AB"), 890_061).await;
    let theirs = work.verified_original().unwrap().reference(0).unwrap();
    let mut wrong_report = own.episode.clone();
    wrong_report.report = Some(DiagnosticReport::CurrentRequestWork { observation: theirs.clone() });
    let mut wrong_history = own.episode.clone();
    wrong_history.query_history = Some(theirs.capture_ref());

    for (index, (wrong, part)) in
        [(wrong_report, CasePart::Report), (wrong_history, CasePart::QueryHistory)].into_iter().enumerate()
    {
        let revisions = [revision(&asked), wrong.clone()]
            .map(|episode| DiagnosticRevision::between(None, episode, "2020-01-01T12:00:20Z").unwrap().unwrap());
        let recorded = history_revisions(revisions.into(), 890_065 + index as u64).await;
        let captures = [&recorded, &basis, &work, &profile, &own.basis, &own.work];
        let diagnosis = project(&captures, vec![]).unwrap();
        diagnosis.validate().unwrap();
        let of = |id: &str| diagnosis.incidents.iter().find(|incident| incident.entry.episode_id == id).unwrap();
        let (whole, wrong) = (of(&revision(&asked).id), of(&wrong.id));
        assert_eq!(diagnosis.incidents.len(), 2);
        is_the_profiled_request(whole, &basis, &profile);
        assert!(whole.claimed().contains("9007199254740993") && !goes_without(whole, part), "{part:?}");

        assert!(goes_without(wrong, part), "{part:?}: {:?}", wrong.entry.reasons);
        let sessions = wrong.case.participants.entries.iter().map(|entry| entry.id()).collect::<Vec<_>>();
        assert_eq!(sessions, ["43"], "it shows what the poll saw, and never the other request");
        assert!(wrong.case.captures().all(|capture| capture.capture != *work.capture()), "{part:?}");
    }
}

mod relational_inputs;

mod operator_context;
