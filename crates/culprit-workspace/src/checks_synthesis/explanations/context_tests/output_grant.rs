use super::*;
use crate::capture_fixtures::mssql_test_ext::{MssqlAnswer, MssqlPrerequisite};
use crate::capture_fixtures::output_grant::OutputGrantCase as Case;
use crate::capture_fixtures::output_grant::output_grant_original;
use crate::capture_fixtures::output_grant::output_grant_result;
use culprit_model::Counter;
use culprit_model::plan::digest;
use culprit_model::{
    CaptureIdentity, CaptureRevision, coverage::StateSourceCoverage, derived_diagnosis::DerivedAttributionStatus,
    identity::NativeIdentity, t,
};
use culprit_mssql::{request_work::memory, source_read::output_grant::OutputGrantRetentionAnswer};
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_mssql_portable::reports::memory::OutputGrantRetentionStatus;
use culprit_protocol::{
    ActivityCondition, CollectionTarget, DiagnosticCaptureRef, DiagnosticLifecycle, SourcePartition, SourceReadHeader,
    collector_fleet::{ActivityPolicy, DiagnosticAnalysisIssue},
    derived_diagnosis::participants::MAX_PARTICIPANTS,
};
fn grant_focus(episode: &DiagnosticEpisode) -> SourceReadFocus {
    episode.source_read_focus(SourceReadQuestion::Mssql(MssqlQuestion::OutputGrantRetention)).unwrap().unwrap()
}

/// Reopen the standalone memory report so its reservation details can be compared with the incident.
pub(super) fn standalone(
    focus: &SourceReadFocus,
    answer: &OutputGrantRetentionAnswer,
    read: &culprit_core::telemetry::CapturedOperationalRead,
) -> Result<culprit_mssql_portable::reports::memory::OutputGrantRetentionReport> {
    let invalid = || DeliveryProblem::Integrity.error();
    let request = focus.output_request().ok_or_else(invalid)?;
    if read.origin.capture != answer.result
        || SourceObservation::response_scope(&read.description, focus, &answer.result_context, answer.source_state)?
            .is_none()
    {
        return Err(invalid());
    }
    let coverage = read.source_coverage(&read.description.source).ok_or_else(invalid)?;
    let entries = read.captured_references()?.into_iter().zip(&read.observations).collect::<Vec<_>>();
    let grants = memory::receipts::recorded_grants(&entries)?;
    let roster = culprit_portable_roster::builtin_roster();
    let owner = roster.require(&culprit_portable_roster::engine_ids::MSSQL)?;
    answer.explain(request, coverage, read.read_complete, &grants, culprit_model::EngineAccess::admitted(owner))
}

async fn scenario(
    case: Case,
    sequence: u64,
) -> (EvidenceCapture, EvidenceCapture, DiagnosticEpisode, OutputGrantRetentionAnswer) {
    scenario_with_peer_count(case, sequence, usize::from(case == Case::Peer)).await
}
async fn scenario_with_peer_count(
    case: Case,
    sequence: u64,
    peer_count: usize,
) -> (EvidenceCapture, EvidenceCapture, DiagnosticEpisode, OutputGrantRetentionAnswer) {
    let (basis, result, episode, answer, _) = scenario_with_grants(case, sequence, peer_count, |_| {}).await;
    (basis, result, episode, answer)
}

async fn scenario_with_grants(
    case: Case,
    sequence: u64,
    peer_count: usize,
    prepare: impl FnOnce(&mut [TelemetryRecord]),
) -> (EvidenceCapture, EvidenceCapture, DiagnosticEpisode, OutputGrantRetentionAnswer, Fixture) {
    let input = output_grant_original();
    let basis = retained(input.source, vec![input.original.record], sequence).await;
    let original = basis.verified_original().unwrap();
    let reference = original.reference(0).unwrap();
    let TelemetryRecord::Activity(actor) = &basis.records()[0].row().record else { panic!() };
    let update = observe_diagnostic_activity(
        basis.source(),
        original.original(),
        &[DiagnosticActivityRow { reference: &reference, observation: actor }],
        None,
        &ActivityPolicy::default(),
        "2020-01-01T12:00:01Z",
    )
    .unwrap();
    let episode = update
        .checkpoint
        .episodes
        .iter()
        .find(|episode| matches!(episode.signal, DiagnosticSignal::ClientResultOutput { .. }))
        .unwrap()
        .clone();
    let focus = SourceReadFocus::from_followup_input(
        SourceReadQuestion::Mssql(MssqlQuestion::OutputGrantRetention),
        &episode,
        basis.source(),
        &reference,
        basis.records()[0].row(),
    )
    .unwrap()
    .unwrap();
    let execution =
        SourceReadExecutionScope::from_context(focus.question, &basis.source().source_read_context().unwrap()).unwrap();
    let (mut source, mut rows) = output_grant_result(&focus, &execution, case);
    assert!(peer_count == 0 || case == Case::Peer);
    if peer_count > 1 {
        let template = rows[1].clone();
        for index in 1..peer_count {
            let TelemetryRecord::Operational(mut row) = template.clone() else { panic!() };
            let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                crate::capture_fixtures::MssqlFact::ExecutionGrant(grant),
            )) = &mut row.body
            else {
                panic!()
            };
            grant.identity = NativeIdentity::new(format!("native-concurrent-reservation-{index}"));
            let actor = grant.request.as_mut().unwrap();
            actor.key.session.id = (77 + index).to_string();
            if let Some(session) = grant.native_properties.get_mut("session_id") {
                *session = actor.key.session.id.clone().into();
            }
            row.key = grant.key().unwrap();
            assert!(row.is_valid());
            rows.push(TelemetryRecord::Operational(row));
        }
        let SourceObservation::Snapshot {
            snapshot,
            header: Some(SnapshotCaptureHeader::SourceRead(SourceReadHeader { .. })),
            scope: Some(_),
        } = &mut source.observation
        else {
            panic!()
        };
        snapshot.records = rows.len() as u32;
        snapshot.sources[0] =
            StateSourceCoverage::observed(snapshot.sources[0].source.clone(), rows.len() as u32, true);
    }
    prepare(&mut rows);
    let fixture = Fixture::with_sequence(source, rows, sequence + 1).await;
    let result = fixture
        .read_families_with_recovery(&[EvidenceFamily::OperationalSamples], RecoveryPayloadBudget::default())
        .await;
    let captured = result.verified_original().unwrap();
    let references =
        (0..result.records().len()).map(|position| captured.reference(position).unwrap()).collect::<Vec<_>>();
    let pairs =
        references.iter().zip(result.records()).map(|(reference, row)| (reference, row.row())).collect::<Vec<_>>();
    let SourceReadAnswer::Mssql(MssqlAnswer::OutputGrantRetention(answer)) = focus
        .answer_from_originals(basis.source(), basis.records()[0].row(), result.source(), captured.original(), &pairs)
        .unwrap()
    else {
        panic!("expected OutputGrantRetention")
    };
    let answer = *answer;
    let episode = episode
        .enroll_source_read(focus.clone())
        .unwrap()
        .transition_source_read(&focus, SourceReadStageState::Collecting)
        .unwrap()
        .transition_source_read(
            &focus,
            SourceReadStageState::Answered {
                answer: Box::new(SourceReadAnswer::Mssql(MssqlAnswer::OutputGrantRetention(Box::new(answer.clone())))),
            },
        )
        .unwrap();
    (basis, result, episode, answer, fixture)
}
#[tokio::test]
async fn canonical_output_wait_plus_same_request_positive_reservation_reuses_the_memory_mechanism_without_client_or_network_blame()
 {
    for (index, case) in
        [Case::Held, Case::Peer, Case::Partial, Case::RestrictedSql, Case::UnknownDuration].into_iter().enumerate()
    {
        let (basis, result, episode, answer) = scenario(case, 920_000 + index as u64 * 10).await;
        let focus = grant_focus(&episode);
        let revisions = history(episode, 920_002 + index as u64 * 10).await;
        let output = project(&[&revisions, &basis, &result], vec![]).unwrap();
        let [incident] = output.incidents.as_slice() else { panic!() };
        let read = operational_original(&result).unwrap();
        let report = standalone(&focus, &answer, &read).unwrap();
        assert_eq!(report.status, OutputGrantRetentionStatus::Observed);
        assert!(report.memory.entries.iter().any(|entry| entry.mechanism
            == Some(culprit_model::reports::memory_participants::MemoryParticipantMechanism::ReservationDuringClientOutputWait)));
        assert!(incident.only(Role::Affected).client.is_some());
        assert!(incident.blames_no_statement());
        assert_eq!(incident.others().len(), usize::from(case == Case::Peer));
        assert_eq!(incident.with(Role::Context).len(), usize::from(case == Case::Peer));
        assert!(!serde_json::to_string(&output).unwrap().contains("output-private-canary"));
        assert!(!incident.claimed().is_empty());
        assert!(!incident.developer_action.is_empty());
        assert!(!incident.verification.is_empty());
        assert!(
            incident.entry.reasons.iter().any(|reason| reason.contains("locks") && reason.contains("not examined"))
        );
        assert_eq!(answer.original_wait_ms, Some(Counter::new(1_000)));
        assert_eq!(
            answer.observed_output_wait_ms,
            (case != Case::UnknownDuration).then_some(culprit_model::Counter::new(31))
        );
        assert!(output.findings.is_empty(), "a point observation cannot become a network-health finding");
    }
}
#[tokio::test]
async fn an_output_wait_peer_needs_a_measured_reservation_and_is_not_blamed_for_it() {
    use culprit_mssql_portable::reports::admission::GrantStatementRelationship::{
        ObservedCurrentStatement, Unresolved,
    };

    for (index, (relationship, granted, expected)) in [
        (ObservedCurrentStatement, Some("1024"), true),
        (Unresolved, Some("1024"), true),
        (ObservedCurrentStatement, Some("0"), false),
        (ObservedCurrentStatement, None, false),
    ]
    .into_iter()
    .enumerate()
    {
        let sequence = 927_000 + 10 * index as u64;
        let (basis, result, episode, answer, _) = scenario_with_grants(Case::Peer, sequence, 1, |rows| {
            let TelemetryRecord::Operational(row) = &mut rows[1] else { panic!("grant peer") };
            let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                crate::capture_fixtures::MssqlFact::ExecutionGrant(grant),
            )) = &mut row.body
            else {
                panic!("execution grant")
            };
            assert!(grant.request.as_ref().unwrap().statement.is_available());
            grant.statement_relationship = relationship;
            grant.granted_kibibytes = granted.and_then(Counter::from_native_decimal);
            if granted.is_none() {
                grant.native_null_columns.push("granted_memory_kb".into());
            }
            assert!(row.is_valid());
        })
        .await;
        let receipt = result.verified_original().unwrap().reference(1).unwrap();
        assert_eq!(answer.peers.as_slice(), std::slice::from_ref(&receipt));
        let revisions = history(episode, sequence + 2).await;
        let output = project(&[&revisions, &basis, &result], vec![]).unwrap();
        output.validate().unwrap();
        let [incident] = output.incidents.as_slice() else { panic!("output wait incident") };
        assert!(!incident.claimed().is_empty());
        assert_eq!(incident.with(Role::Affected).len(), 1);
        assert!(incident.blames_no_statement());
        assert_eq!(incident.others().len(), usize::from(expected), "{relationship:?} {granted:?}");
        if expected {
            assert!(incident.only(Role::Context).receipts().all(|cited| *cited == receipt));
        }
    }
}

#[tokio::test]
async fn changed_wait_zero_null_or_missing_reservation_retains_the_original_symptom_without_healthy_or_culprit_inference()
 {
    for (index, case) in [Case::OtherWait, Case::Zero, Case::Null, Case::Missing].into_iter().enumerate() {
        let (basis, result, episode, answer) = scenario(case, 921_000 + index as u64 * 10).await;
        let read = operational_original(&result).unwrap();
        let report = standalone(&grant_focus(&episode), &answer, &read).unwrap();
        assert_ne!(report.status, OutputGrantRetentionStatus::Observed);
        let revisions = history(episode, 921_002 + index as u64 * 10).await;
        let output = project(&[&revisions, &basis, &result], vec![]).unwrap();
        let incident = &output.incidents[0];
        assert_eq!(incident.with(Role::Affected).len(), 1);
        assert!(incident.others().is_empty());
        assert!(
            incident
                .entry
                .reasons
                .iter()
                .any(|reason| reason.contains("not a healthy") || reason.contains("not establish"))
        );
        if case == Case::Missing {
            assert!(result.records().is_empty());
            assert!(answer.subject.is_none());
        }
    }
}
#[tokio::test]
async fn scalar_long_running_changed_generation_foreign_scope_or_tampered_native_answer_cannot_authorize_the_output_question()
 {
    let input = output_grant_original();
    let reference = input.focus.basis.as_ref();
    let TelemetryRecord::Activity(actor) = &input.original.record else { panic!() };
    let scalar = DiagnosticEpisode::start(
        input.episode.scope.clone(),
        DiagnosticSignal::Activity {
            key: actor.key.clone(),
            condition: ActivityCondition::LongRunning,
            policy: ActivityPolicy::default(),
        },
        input.episode.first_seen_at.clone(),
        input.episode.first.clone(),
    )
    .unwrap();
    assert!(
        SourceReadFocus::from_followup_input(
            SourceReadQuestion::Mssql(MssqlQuestion::OutputGrantRetention),
            &scalar,
            &input.source,
            reference,
            &input.original
        )
        .unwrap()
        .is_none()
    );
    let (_, result, episode, answer) = scenario(Case::Held, 922_000).await;
    let mut read = operational_original(&result).unwrap();
    let mut changed_original_role = answer.clone();
    changed_original_role.basis_context.database_writable = Some(false);
    let matched_focus = grant_focus(&episode);
    let request = matched_focus.output_request().unwrap();
    assert!(answer.matches_request(request));
    assert!(!changed_original_role.matches_request(request));
    let mut edited_duration = answer.clone();
    edited_duration.observed_output_wait_ms = Some(Counter::new(32));
    assert!(standalone(&matched_focus, &edited_duration, &read).is_err());
    let mut edited = answer.clone();
    edited.result_context.partition = SourcePartition::Target;
    assert!(standalone(&matched_focus, &edited, &read).is_err());
    read.description.target = CollectionTarget::Database(culprit_model::identity::DatabaseIdentity::server(
        culprit_portable_roster::engine_ids::MSSQL,
        "foreign",
        "elsewhere.invalid",
        1,
        None,
    ));
    assert!(standalone(&matched_focus, &answer, &read).is_err());
    let mut bad = input.focus.clone();
    let SourceReadPrerequisite::Mssql(MssqlPrerequisite::ObservedClientOutputWait { request }) = &mut bad.prerequisite
    else {
        panic!()
    };
    request.original.key.request.as_mut().unwrap().generation = "another-request".into();
    assert!(!bad.matches_original(&input.source, &input.original));
}
#[tokio::test]
async fn native_memory_acquisition_context_remains_distinct_from_logical_snapshot_namespace_and_unadmitted_questions_retire_only_with_proved_recovery()
 {
    let (basis, result, episode, answer) = scenario(Case::Held, 923_000).await;
    assert_eq!(result.source().partition, SourcePartition::Target);
    assert_eq!(memory::recorded_context(result.source()).unwrap(), answer.result_context);
    assert_eq!(
        result.source().snapshot_read_context().unwrap().partition,
        SourcePartition::Target,
        "logical snapshot semantics remain unchanged"
    );
    let input = output_grant_original();
    let focus = input.focus.clone();
    let deferred = input
        .episode
        .enroll_source_read(focus.clone())
        .unwrap()
        .transition_source_read(
            &focus,
            SourceReadStageState::Deferred { issue: DiagnosticAnalysisIssue::CostUnqualified },
        )
        .unwrap();
    assert!(deferred.has_owed_question());
    let mut empty = basis.source().clone();
    let SourceObservation::Activity { snapshot: frame, header: None, scope: None } = &mut empty.observation else {
        panic!()
    };
    frame.at = "2020-01-01T12:00:10Z".into();
    frame.observed_from = frame.at.clone();
    frame.observed_until = frame.at.clone();
    frame.native_rows = 0;
    frame.observations = 0;
    frame.coverage = StateSourceCoverage::observed(empty.source.clone(), 0, true);
    let capture = DiagnosticCaptureRef {
        capture: CaptureIdentity {
            observation_id: "proved-output-actor-gone".into(),
            revision: Some(CaptureRevision {
                outbox_id: digest(b"output-empty"),
                owner_epoch: "1".into(),
                sequence: "1".into(),
            }),
        },
        manifest_sha256: digest(b"proved-empty-manifest").into(),
        source_scope_id: empty.captured_range().unwrap().scope_id,
    };
    let previous = DiagnosticCheckpoint {
        controller_version: DIAGNOSTIC_CONTROLLER_VERSION,
        target: input.source.target.clone(),
        input: input.focus.basis.capture_ref(),
        watches: after_quiet_minutes(&deferred).into(),
        ended: vec![],
        recorded: vec![],
        episodes: vec![deferred],
    };
    let observe = |previous: &DiagnosticCheckpoint| {
        let (policy, at) = (ActivityPolicy::default(), "2020-01-01T12:00:11Z");
        observe_diagnostic_activity(&empty, &capture, &[], Some(previous), &policy, at).unwrap()
    };
    let just_seen = DiagnosticCheckpoint { watches: Default::default(), ..previous.clone() };
    assert!(observe(&just_seen).revisions.is_empty(), "the client can take its next rows in a moment");
    let update = observe(&previous);
    assert!(update.revisions.iter().any(|revision| {
        revision.episode.lifecycle == DiagnosticLifecycle::Resolved
            && matches!(
                revision
                    .episode
                    .source_reads
                    .get(SourceReadQuestion::Mssql(MssqlQuestion::OutputGrantRetention))
                    .unwrap()
                    .state,
                SourceReadStageState::Recovered
            )
    }));
    assert!(
        episode
            .source_reads
            .get(SourceReadQuestion::Mssql(MssqlQuestion::OutputGrantRetention))
            .unwrap()
            .result()
            .is_some(),
        "a terminal sibling answer remains original history"
    );
}

#[tokio::test]
async fn a_complete_large_native_reservation_roster_publishes_a_bounded_incident_without_changing_its_evidence_or_cause()
 {
    let peers = MAX_PARTICIPANTS + 8;
    let (basis, result, episode, answer) = scenario_with_peer_count(Case::Peer, 924_000, peers).await;
    assert!(result.is_read_complete());
    assert_eq!(result.records().len(), peers + 1);
    assert_eq!(answer.peers.len(), peers);
    let native_read = operational_original(&result).unwrap();
    let full_report = standalone(&grant_focus(&episode), &answer, &native_read).unwrap();
    assert_eq!(full_report.memory.entries.len(), peers + 1);
    let original_body = serde_json::to_vec(&result.source()).unwrap();
    let revisions = history(episode, 924_002).await;
    let output = project(&[&revisions, &basis, &result], vec![]).unwrap();
    output.validate().unwrap();
    let [incident] = output.incidents.as_slice() else { panic!() };
    assert_eq!(incident.with(Role::Affected).len(), 1);
    assert_eq!(incident.with(Role::Context).len(), MAX_PARTICIPANTS - 1);
    assert_eq!(incident.case.participants.omitted_entries, 9);
    assert_eq!(incident.case.status, DerivedAttributionStatus::Unestablished);
    // The report interprets the whole roster, before anybody selects whom to show. The poll already had the cause, and then
    // it says how often it saw it.
    let at_its_client = "The server had more rows for it, and they were taken slowly or not at all. So the cause isn't in \
                         the server. It is the application, its host or the network between them.";
    let how_often = "The activity poll saw this wait in 1 of 1 samples. \
                     The largest number of requests that waited for it at the same moment was 1.";
    assert_eq!(incident.claimed(), [full_report.summary.as_str(), at_its_client, how_often].join("\n\n"));
    assert!(
        incident.entry.reasons.iter().any(|reason| reason
            == &t!("view.synthesis.limit.participants", participants = "9", waits = "0", resources = "0"))
    );
    let original = result.verified_original().unwrap();
    assert!(output.description.contains_capture_for(&original.reference(peers).unwrap()));
    assert!(
        answer.peers.contains(&original.reference(peers).unwrap()),
        "the recorded answer retains the omitted peer's exact original row reference"
    );
    assert!(
        incident
            .entry
            .evidence
            .iter()
            .any(|evidence| evidence.reference.is_none() && evidence.capture == answer.result),
        "the shared history contract retains the whole follow-up capture without copying every peer link"
    );
    assert!(incident.entry.evidence.len() < peers, "history links stay independent of the peer roster size");
    assert!(incident.blames_no_statement());
    assert_eq!(serde_json::to_vec(&result.source()).unwrap(), original_body);
    assert_eq!(
        serde_json::to_vec(&project(&[&revisions, &basis, &result], vec![]).unwrap()).unwrap(),
        serde_json::to_vec(&output).unwrap()
    );
}

#[tokio::test]
async fn a_reservation_roster_at_the_combined_gold_boundary_keeps_all_details_without_claiming_omission() {
    let peers = MAX_PARTICIPANTS - 1;
    let (basis, result, episode, _) = scenario_with_peer_count(Case::Peer, 924_010, peers).await;
    let revisions = history(episode, 924_012).await;
    let output = project(&[&revisions, &basis, &result], vec![]).unwrap();
    output.validate().unwrap();
    let incident = &output.incidents[0];
    assert_eq!(incident.case.participants.entries.len(), MAX_PARTICIPANTS);
    assert_eq!(incident.with(Role::Context).len(), peers);
    let omitted = t!("view.synthesis.limit.participants", participants = "0", waits = "0", resources = "0");
    assert!(!incident.entry.reasons.iter().any(|text| text.as_str() == omitted));
}

#[tokio::test]
async fn drain_resolution_cancelled_followup_and_zero_client_inference_hold_in_gold() {
    // 1. Answered output-grant episode that subsequently drains and resolves preserves historical grant retention
    // mechanism, affected request, and its client while marking lifecycle Resolved.
    let (basis, result, answered_ep, _) = scenario(Case::Held, 925_000).await;
    let answered_hist = history(answered_ep.clone(), 925_002).await;
    let mut empty_src = basis.source().clone();
    {
        let SourceObservation::Activity { snapshot: frame, header: None, scope: None } = &mut empty_src.observation
        else {
            panic!()
        };
        frame.at = "2020-01-01T12:00:15Z".into();
        frame.observed_from = frame.at.clone();
        frame.observed_until = frame.at.clone();
        frame.native_rows = 0;
        frame.observations = 0;
        frame.coverage = StateSourceCoverage::collected(empty_src.source.clone(), 0);
    }
    let empty_cap = retained(empty_src, vec![], 925_003).await;
    let empty_orig = empty_cap.verified_original().unwrap();
    let prev = DiagnosticCheckpoint {
        controller_version: DIAGNOSTIC_CONTROLLER_VERSION,
        target: basis.source().target.clone(),
        input: answered_ep.latest.capture_ref(),
        watches: after_quiet_minutes(&answered_ep).into(),
        ended: vec![],
        recorded: vec![],
        episodes: vec![answered_ep.clone()],
    };
    let update = observe_diagnostic_activity(
        empty_orig.source(),
        empty_orig.original(),
        &[],
        Some(&prev),
        &ActivityPolicy::default(),
        "2020-01-01T12:00:16Z",
    )
    .unwrap();
    let resolved_rev = update
        .revisions
        .into_iter()
        .find(|r| r.episode.id == answered_ep.id && r.episode.lifecycle == DiagnosticLifecycle::Resolved)
        .unwrap();
    let resolved_hist = history_revision(resolved_rev, 925_004).await;
    let resolved_out = project(&[&resolved_hist, &answered_hist, &basis, &result, &empty_cap], vec![]).unwrap();
    resolved_out.validate().unwrap();
    let resolved_inc =
        resolved_out.incidents.iter().find(|i| i.entry.lifecycle == DiagnosticLifecycle::Resolved).unwrap();
    assert_eq!(resolved_inc.with(Role::Affected).len(), 1);
    assert!(resolved_inc.blames_no_statement());
    assert!(!resolved_inc.claimed().is_empty());
    let prose = format!("{}\n{}\n{}", resolved_inc.claimed(), resolved_inc.developer_action, resolved_inc.verification)
        .to_ascii_lowercase();
    for forbidden in ["http", "microservice", "packet loss", "nic ", "buffer every"] {
        assert!(!prose.contains(forbidden), "forbidden client/network inference: {forbidden}");
    }

    // 2. Cancelled / failed follow-up stage retains the active symptom without manufacturing healthy absence or recovery.
    let input = output_grant_original();
    let failed_basis = retained(input.source, vec![input.original.record], 925_020).await;
    let failed_orig = failed_basis.verified_original().unwrap();
    let failed_ref = failed_orig.reference(0).unwrap();
    let TelemetryRecord::Activity(failed_actor) = &failed_basis.records()[0].row().record else { panic!() };
    let failed_update = observe_diagnostic_activity(
        failed_basis.source(),
        failed_orig.original(),
        &[DiagnosticActivityRow { reference: &failed_ref, observation: failed_actor }],
        None,
        &ActivityPolicy::default(),
        "2020-01-01T12:00:01Z",
    )
    .unwrap();
    let base_ep = failed_update
        .checkpoint
        .episodes
        .into_iter()
        .find(|ep| matches!(ep.signal, DiagnosticSignal::ClientResultOutput { .. }))
        .unwrap();
    let failed_focus = SourceReadFocus::from_followup_input(
        SourceReadQuestion::Mssql(MssqlQuestion::OutputGrantRetention),
        &base_ep,
        failed_basis.source(),
        &failed_ref,
        failed_basis.records()[0].row(),
    )
    .unwrap()
    .unwrap();
    let failed_ep = base_ep
        .enroll_source_read(failed_focus.clone())
        .unwrap()
        .transition_source_read(&failed_focus, SourceReadStageState::Collecting)
        .unwrap()
        .transition_source_read(
            &failed_focus,
            SourceReadStageState::Stopped { issue: DiagnosticAnalysisIssue::EvidenceUnavailable },
        )
        .unwrap();
    let failed_hist = history(failed_ep, 925_022).await;
    let failed_out = project(&[&failed_hist, &failed_basis], vec![]).unwrap();
    failed_out.validate().unwrap();
    let [failed_inc] = failed_out.incidents.as_slice() else { panic!() };
    assert_ne!(failed_inc.entry.lifecycle, DiagnosticLifecycle::Resolved);
    assert_eq!(failed_inc.with(Role::Affected).len(), 1);
    assert!(failed_inc.blames_no_statement());
}

#[tokio::test]
async fn detached_output_grant_answers_require_the_native_read_owner() {
    let (_, _, _, answer) = scenario(Case::Held, 922_990).await;
    let mut detached: OutputGrantRetentionAnswer =
        serde_json::from_value(serde_json::to_value(&answer).unwrap()).unwrap();
    assert!(detached.is_valid());
    for context in [&mut detached.basis_context, &mut detached.result_context] {
        let CollectionTarget::Database(target) = &mut context.target else { panic!() };
        let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut context.partition else { panic!() };
        target.engine = culprit_portable_roster::engine_ids::POSTGRES;
        member.engine = target.engine.clone();
    }
    let scope = culprit_protocol::LocalResourceReadScope::from_context(&detached.result_context).unwrap();
    assert!(scope.matches_original_context(&detached.basis_context));
    assert!(!detached.is_valid());
}

#[tokio::test]
async fn a_reopened_reservation_cannot_exchange_subject_and_peer_when_the_trigger_is_missing() {
    let (_, result, mut episode, _) = scenario(Case::Peer, 922_970).await;
    let original = result.verified_original().unwrap();
    let replay = |episode: &DiagnosticEpisode| {
        IncidentExplanations::new(&[&original]).for_episode_in(episode, crate::fixture_admission::fixture_roster())
    };
    replay(&episode).unwrap();
    exchange_reservation_roles(&mut episode);
    assert!(replay(&episode).is_err(), "a peer's genuine receipt is not the original request's reservation");
}

fn exchange_reservation_roles(episode: &mut DiagnosticEpisode) {
    let mut stages = episode.source_reads.iter().cloned().collect::<Vec<_>>();
    let [stage] = stages.as_mut_slice() else { panic!() };
    let SourceReadStageState::Answered { answer } = &mut stage.state else { panic!() };
    let SourceReadAnswer::Mssql(MssqlAnswer::OutputGrantRetention(answer)) = answer.as_mut() else { panic!() };
    exchange_answer_roles(answer);
    episode.source_reads = SourceReadStages::from_stages(stages).unwrap();
}

fn exchange_answer_roles(answer: &mut OutputGrantRetentionAnswer) {
    std::mem::swap(answer.subject.as_mut().unwrap(), &mut answer.peers[0]);
    answer.observed_output_wait_ms = None;
    assert!(answer.is_valid());
}

#[tokio::test]
async fn standalone_output_reports_require_the_original_reservation_subject_even_with_genuine_receipts() {
    let (_, result, episode, mut answer) = scenario(Case::Peer, 922_972).await;
    let focus = grant_focus(&episode);
    let read = operational_original(&result).unwrap();
    assert_eq!(standalone(&focus, &answer, &read).unwrap().status, OutputGrantRetentionStatus::Observed);
    let mut other_request = focus.clone();
    let SourceReadPrerequisite::Mssql(MssqlPrerequisite::ObservedClientOutputWait { request }) =
        &mut other_request.prerequisite
    else {
        panic!()
    };
    request.original.key.request.as_mut().unwrap().generation = "another-request".into();
    assert!(standalone(&other_request, &answer, &read).is_err());
    exchange_answer_roles(&mut answer);
    assert!(standalone(&focus, &answer, &read).is_err(), "a genuine peer receipt was accepted as the subject");
}

#[tokio::test]
async fn a_missing_grant_neither_proves_nor_suppresses_the_roles_of_reopened_reservations() {
    for (offset, absent) in [0, 1, 2].into_iter().enumerate() {
        let (basis, _, mut episode, _, fixture) =
            scenario_with_grants(Case::Peer, 922_960 + offset as u64 * 2, 2, |_| {}).await;
        fixture.remove_row(TelemetryStream::OperationalSamples, absent);
        let sparse = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
        let result = sparse.verified_original().unwrap();
        assert!(!result.is_read_complete());
        assert_eq!(result.records().len(), 2);
        let basis = basis.verified_original().unwrap();
        let replay = |episode: &DiagnosticEpisode| {
            IncidentExplanations::new(&[&basis, &result])
                .for_episode_in(episode, crate::fixture_admission::fixture_roster())
        };
        replay(&episode).unwrap();
        exchange_reservation_roles(&mut episode);
        assert!(replay(&episode).is_err(), "a gap at {absent} cannot reassign another reservation");
    }
}

#[tokio::test]
async fn detached_output_grants_preserve_the_native_roster_and_peer_order() {
    let (_, _, _, answer) = scenario_with_peer_count(Case::Peer, 922_980, 2).await;
    assert!(answer.is_valid());
    assert_eq!(answer.peers.len(), 2);

    let mut foreign = answer.clone();
    let culprit_protocol::NativeRecordIdentity::Operational { source, .. } = &mut foreign.peers[0].native_key else {
        panic!()
    };
    *source = culprit_mssql::read_sources::activity::TASK_SPACE.id.into();
    assert!(foreign.peers[0].is_valid());
    assert!(!foreign.is_valid());

    let mut duplicate = answer.clone();
    duplicate.peers[0].native_key = answer.subject.as_ref().unwrap().native_key.clone();
    assert!(duplicate.peers[0].is_valid());
    assert!(!duplicate.is_valid());

    let mut reordered = answer;
    reordered.peers.swap(0, 1);
    assert!(!reordered.is_valid());
}
