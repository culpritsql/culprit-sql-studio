use super::*;
use crate::capture_fixtures::output_blocking::{OutputBlockingCaseFixture as Case, output_blocking_fixture};
use culprit_core::blocking::OutputBlockingDependency;
use culprit_model::blocking::OutputBlockingStatus;
use culprit_model::{coverage::StateSourceCoverage, t};
use culprit_protocol::{DiagnosticLifecycle, collector_fleet::ActivityPolicy};
async fn scenario(case: Case, sequence: u64) -> (EvidenceCapture, EvidenceCapture, DiagnosticRevision) {
    let fixture = output_blocking_fixture(case);
    let basis = retained(fixture.original_source, vec![fixture.original.record], sequence).await;
    let original = basis.verified_original().unwrap();
    let reference = original.reference(0).unwrap();
    let TelemetryRecord::Activity(victim) = &original.records()[0].row().record else { panic!() };
    let update = observe_diagnostic_activity(
        original.source(),
        original.original(),
        &[DiagnosticActivityRow { reference: &reference, observation: victim }],
        None,
        &ActivityPolicy::default(),
        "2020-01-01T12:00:00.5Z",
    )
    .unwrap();
    let episode = update
        .checkpoint
        .episodes
        .into_iter()
        .find(|episode| matches!(episode.signal, DiagnosticSignal::LockWait { .. }))
        .unwrap();
    let DiagnosticFocusPlan::Ready(focus) = episode.plan_focus(original.source(), victim, &reference).unwrap() else {
        panic!()
    };
    let DiagnosticFocus::Blocking { focus, .. } = *focus else { panic!() };
    let mut source = fixture.source;
    let SourceObservation::Activity { header: Some(ActivityCaptureHeader::FocusedBlocking { result }), .. } =
        &mut source.observation
    else {
        panic!()
    };
    result.focus = *focus;
    drop(original);
    let captured = retained(source, fixture.records, sequence + 1).await;
    let output = captured.verified_original().unwrap();
    let references =
        (0..output.records().len()).map(|position| output.reference(position).unwrap()).collect::<Vec<_>>();
    let rows = references
        .iter()
        .zip(output.records())
        .map(|(reference, row)| {
            let TelemetryRecord::Activity(observation) = &row.row().record else { panic!() };
            DiagnosticActivityRow { reference, observation }
        })
        .collect::<Vec<_>>();
    let checkpoint = DiagnosticCheckpoint {
        controller_version: DIAGNOSTIC_CONTROLLER_VERSION,
        target: basis.source().target.clone(),
        input: basis.verified_original().unwrap().original().clone(),
        watch: None,
        episodes: vec![episode],
    };
    let answered = analyze_diagnostic_blocking(
        output.source(),
        output.original(),
        &rows,
        &checkpoint,
        "2020-01-01T12:00:10Z",
        None,
    )
    .unwrap()
    .revisions
    .into_iter()
    .find(|revision| matches!(revision.episode.signal, DiagnosticSignal::LockWait { .. }))
    .unwrap();
    drop(output);
    (basis, captured, answered)
}
#[tokio::test]
async fn canonical_output_blocking_keeps_native_session_culprits_and_contextual_sql_separate_for_both_native_contracts()
{
    for (index, case) in [Case::Mssql, Case::MissingSql, Case::PgRelation, Case::PgSessionOnly].into_iter().enumerate()
    {
        let (basis, result, revision) = scenario(case, 950_000 + index as u64 * 10).await;
        let rows = result
            .records()
            .iter()
            .map(|row| {
                let TelemetryRecord::Activity(observation) = &row.row().record else { panic!() };
                ActivityFrameRow { observation, reference: None }
            })
            .collect::<Vec<_>>();
        let report = culprit_core::analysis::focused_blocking::explain_in_roster(
            result.source(),
            &rows,
            true,
            &culprit_portable_roster::builtin_roster(),
        )
        .unwrap();
        assert_eq!(report.output_retention.evidence.status, OutputBlockingStatus::Observed);
        let [proof] = report.output_retention.evidence.cases.as_slice() else { panic!() };
        assert_eq!(
            matches!(proof.dependency, OutputBlockingDependency::GrantedRelation { .. }),
            case == Case::PgRelation
        );
        assert_eq!(proof.owner.current_requests, Some(culprit_model::Counter::new(1)));
        if matches!(case, Case::PgRelation | Case::PgSessionOnly) {
            assert!(proof.owner.wait_ms.is_none());
        }
        let history = history_revision(revision, 950_002 + index as u64 * 10).await;
        let diagnosis = project(&[&history, &basis, &result], vec![]).unwrap();
        diagnosis.validate().unwrap();
        let [incident] = diagnosis.incidents.as_slice() else { panic!() };
        assert_eq!(incident.affected_queries.len(), 1);
        assert!(
            incident
                .culprit_queries
                .iter()
                .any(|query| query.identity == Some(DerivedQueryIdentity::NativeWaitOwner(proof.owner.owner.clone())))
        );
        assert!(incident.culprit_queries.iter().all(|query| !query.sql.is_available()));
        assert!(incident.culprit_queries.iter().any(|query| {
            query
                .caller
                .as_ref()
                .and_then(|caller| caller.client.as_ref())
                .and_then(|client| client.application.as_deref())
                == Some("db-reported-output-owner")
        }));
        if case == Case::MissingSql {
            assert!(incident.candidate_queries.is_empty());
        }
        assert!(incident.mechanism.is_some());
        assert!(!incident.developer_action.is_empty() && !incident.verification.is_empty());
        assert!(!serde_json::to_string(&diagnosis).unwrap().contains("output-lock-private-canary"));
        assert!(incident.entry.reasons.iter().any(|text| text.as_str() == t!("view.output_blocking.limit.cause")));
    }
}
#[test]
fn an_idle_session_cannot_confirm_the_output_request_named_by_the_waiter() {
    use crate::capture_fixtures::blocking::{BlockingCase, blocking_evidence};
    use culprit_model::blocking::OutputBlockingIssue;

    let fixture = output_blocking_fixture(Case::PgRelation);
    let (_, idle) = blocking_evidence(BlockingCase::IdleOwner);
    let (TelemetryRecord::Activity(waiter), TelemetryRecord::Activity(active), TelemetryRecord::Activity(owner)) =
        (&fixture.records[0], &fixture.records[1], &idle[1])
    else {
        panic!()
    };
    assert_eq!(owner.key.session, active.key.session);
    assert!(active.key.request.is_some() && owner.key.request.is_none() && owner.idle);
    let rows = [
        ActivityFrameRow { observation: waiter, reference: None },
        ActivityFrameRow { observation: owner, reference: None },
    ];
    let report = culprit_core::analysis::focused_blocking::explain_in_roster(
        &fixture.source,
        &rows,
        true,
        &culprit_portable_roster::builtin_roster(),
    )
    .unwrap();
    assert!(
        report
            .relationships
            .iter()
            .any(|edge| edge.owner_observed && edge.owner.session().as_ref() == Some(&owner.key.session))
    );
    let proof = &report.output_retention.evidence;
    assert_eq!(proof.status, OutputBlockingStatus::Unavailable);
    assert!(proof.issues.contains(&OutputBlockingIssue::PointChanged));
    assert!(proof.cases.is_empty());
}

#[test]
fn mars_unknown_rosters_unrelated_output_ended_partial_parallel_and_missing_proofs_never_become_output_retention() {
    for case in [
        Case::OtherWait,
        Case::UnrelatedOutput,
        Case::Mars,
        Case::UnknownRoster,
        Case::MissingStatement,
        Case::ChangedOwner,
        Case::Ended,
        Case::Partial,
        Case::Parallel,
        Case::LockPrefix,
        Case::MissingDetails,
    ] {
        let fixture = output_blocking_fixture(case);
        let rows = fixture
            .records
            .iter()
            .map(|row| {
                let TelemetryRecord::Activity(observation) = row else { panic!() };
                ActivityFrameRow { observation, reference: None }
            })
            .collect::<Vec<_>>();
        if let Ok(report) = culprit_core::analysis::focused_blocking::explain_in_roster(
            &fixture.source,
            &rows,
            true,
            &culprit_portable_roster::builtin_roster(),
        ) {
            assert_ne!(report.output_retention.evidence.status, OutputBlockingStatus::Observed, "{case:?}");
            assert!(report.output_retention.evidence.cases.is_empty(), "{case:?}");
            assert!(
                report
                    .output_retention
                    .limitations
                    .iter()
                    .any(|text| text.as_str() == t!("view.output_blocking.limit.absence"))
            );
        }
    }
    let fixture = output_blocking_fixture(Case::Mssql);
    let rows = fixture
        .records
        .iter()
        .map(|row| {
            let TelemetryRecord::Activity(observation) = row else { panic!() };
            ActivityFrameRow { observation, reference: None }
        })
        .collect::<Vec<_>>();
    let report = culprit_core::analysis::focused_blocking::explain_in_roster(
        &fixture.source,
        &rows,
        false,
        &culprit_portable_roster::builtin_roster(),
    )
    .unwrap();
    assert_ne!(report.output_retention.evidence.status, OutputBlockingStatus::Observed);
}
#[tokio::test]
async fn resolution_retires_work_but_preserves_the_exact_historical_output_dependency_and_never_authorizes_a_new_action()
 {
    let (basis, result, revision) = scenario(Case::Mssql, 951_000).await;
    let episode = revision.episode.clone();
    let answered = history_revision(revision, 951_002).await;
    let mut source = basis.source().clone();
    let SourceObservation::Activity { snapshot: frame, header: None, scope: None } = &mut source.observation else {
        panic!()
    };
    frame.at = "2020-01-01T12:00:12Z".into();
    frame.observed_from = frame.at.clone();
    frame.observed_until = frame.at.clone();
    frame.observations = 0;
    frame.native_rows = 0;
    frame.coverage = StateSourceCoverage::collected(source.source.clone(), 0);
    let empty = retained(source, vec![], 951_003).await;
    let original = empty.verified_original().unwrap();
    let previous = DiagnosticCheckpoint {
        controller_version: DIAGNOSTIC_CONTROLLER_VERSION,
        target: basis.source().target.clone(),
        input: episode.latest.capture_ref(),
        watch: None,
        episodes: vec![episode.clone()],
    };
    let update = observe_diagnostic_activity(
        original.source(),
        original.original(),
        &[],
        Some(&previous),
        &ActivityPolicy::default(),
        "2020-01-01T12:00:13Z",
    )
    .unwrap();
    let resolved = update
        .revisions
        .into_iter()
        .find(|revision| {
            revision.episode.id == episode.id && revision.episode.lifecycle == DiagnosticLifecycle::Resolved
        })
        .unwrap();
    assert!(resolved.episode.report.is_some());
    assert!(update.checkpoint.episodes.is_empty());
    let history = history_revision(resolved, 951_004).await;
    let diagnosis = project(&[&history, &answered, &basis, &result, &empty], vec![]).unwrap();
    let current =
        diagnosis.incidents.iter().find(|incident| incident.entry.lifecycle == DiagnosticLifecycle::Resolved).unwrap();
    assert!(current.mechanism.is_some());
    assert!(!current.culprit_queries.is_empty());
    assert!(current.entry.reasons.iter().any(|text| text.as_str() == t!("view.output_blocking.limit.point")));
}

#[tokio::test]
async fn output_blocking_never_infers_http_loops_network_faults_or_sustained_duration() {
    for (idx, case) in [Case::Mssql, Case::PgRelation].into_iter().enumerate() {
        let (basis, result, revision) = scenario(case, 952_000 + (idx as u64) * 10).await;
        let hist = history_revision(revision, 952_002 + (idx as u64) * 10).await;
        let diagnosis = project(&[&hist, &basis, &result], vec![]).unwrap();
        let [incident] = diagnosis.incidents.as_slice() else { panic!() };
        let combined = format!(
            "{}\n{}\n{}",
            incident.mechanism.as_deref().unwrap_or_default(),
            incident.developer_action,
            incident.verification
        )
        .to_ascii_lowercase();
        for forbidden in ["http", "microservice", "packet loss", "nic ", "buffer every"] {
            assert!(
                !combined.contains(forbidden),
                "{case:?} contained forbidden client/network inference: {forbidden}"
            );
        }
        assert!(incident.entry.reasons.iter().any(|text| text.as_str() == t!("view.output_blocking.limit.point")));
        assert!(incident.entry.reasons.iter().any(|text| text.as_str() == t!("view.output_blocking.limit.cause")));
    }
}
