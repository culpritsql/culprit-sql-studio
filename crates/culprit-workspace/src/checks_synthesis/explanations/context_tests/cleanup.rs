use super::*;
use crate::capture_fixtures::cleanup::CleanupCase;
use culprit_core::evidence::EvidenceCapture;
use culprit_core::source_id;
use culprit_model::{
    UnplacedAnswer,
    coverage::{HiddenStart, SourceState, StateSourceCoverage},
    derived_diagnosis::{DerivedAttributionStatus, DerivedContextIssue},
    t,
};
use culprit_protocol::DiagnosticLifecycle;

fn local_resource(
    (mut source, records): (CollectionDescription, Vec<TelemetryRecord>),
) -> (CollectionDescription, Vec<TelemetryRecord>) {
    source.observation = SourceObservation::Snapshot {
        snapshot: source.observation.snapshot().unwrap().clone(),
        header: Some(SnapshotCaptureHeader::LocalResource { database_writable: true, shared_with: None }),
        scope: None,
    };
    assert!(source.partition_is_consistent());
    (source, records)
}

fn observe_episode(capture: &EvidenceCapture, at: &str) -> DiagnosticEpisode {
    let original = capture.verified_original().unwrap();
    let references =
        (0..original.records().len()).map(|position| original.reference(position).unwrap()).collect::<Vec<_>>();
    let rows = original
        .records()
        .iter()
        .zip(&references)
        .map(|(row, reference)| DiagnosticOriginalRow { reference, record: &row.row().record })
        .collect::<Vec<_>>();
    observe_diagnostic_original(original.source(), original.original(), &rows, None, &[], at)
        .unwrap()
        .checkpoint
        .episodes
        .into_iter()
        .next()
        .unwrap()
        .finish_original_observation_planning()
        .unwrap()
}

fn hyperscale_cleanup() -> (CollectionDescription, Vec<TelemetryRecord>) {
    use crate::capture_fixtures::replication::{ReplicationCase, replication_evidence};

    let (replica, _) = replication_evidence(ReplicationCase::MssqlHyperscale);
    let (mut original, records) = crate::capture_fixtures::cleanup::cleanup_evidence(CleanupCase::LocalLoggedGenerator);
    original.target = replica.target;
    original.partition = replica.partition;
    local_resource((original, records))
}

#[tokio::test]
async fn hyperscale_cleanup_replays_under_the_observed_logical_database_and_replica() {
    let (source, records) = hyperscale_cleanup();
    let basis = retained(source.clone(), records, 920_011).await;
    let report = crate::collected_resources::cleanup(&basis).unwrap().report;
    let horizon = report.entries.iter().find(|row| row.reference.source == source_id::OPEN_TRANSACTIONS).unwrap();
    let episode = observe_episode(&basis, "2020-01-01T12:00:02Z");
    assert_eq!(episode.scope.target, source.target);
    assert_eq!(episode.scope.partition, source.partition);
    assert_eq!(episode.scope.native_epoch.as_deref(), source.partition.native_epoch());
    let revisions = history(episode, 920_012).await;
    let output = project(&[&revisions, &basis], vec![]).unwrap();
    output.validate().unwrap();
    assert_eq!(output.incidents.len(), 1);
    assert_eq!(output.incidents[0].claimed(), horizon.explanation.as_str());
}

#[tokio::test]
async fn hyperscale_cleanup_rejects_mismatched_namespaces_incomplete_replica_identity_and_unexplained_missing_epochs() {
    let (original, records) = hyperscale_cleanup();
    let corruptions: [fn(&mut culprit_model::SharedResourceIdentity); 5] = [
        |member| member.namespace.id = "unrelated-database".into(),
        |member| member.namespace.qualifiers.clear(),
        |member| member.native.qualifiers.clear(),
        |member| member.native.id = "unverified-node".into(),
        |member| member.native.id = "00000000-0000-0000-0000-000000000000".into(),
    ];
    for corrupt in corruptions {
        let mut source = original.clone();
        let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut source.partition else { unreachable!() };
        corrupt(member);
        assert!(source.partition_is_consistent());
        assert!(matches!(
            diagnostic_original_input_qualification(Some(&source)),
            DiagnosticInputQualification::Ineligible { .. }
        ));
        let basis = retained(source, records.clone(), 920_013).await;
        assert!(crate::collected_resources::cleanup(&basis).is_err());
    }
    let mut missing_epoch = original;
    let SourcePartition::InstanceLocal { epoch, .. } = &mut missing_epoch.partition else { unreachable!() };
    *epoch = None;
    assert!(matches!(
        diagnostic_original_input_qualification(Some(&missing_epoch)),
        DiagnosticInputQualification::Ineligible { .. }
    ));
    let mut hidden_epoch = missing_epoch;
    let answer = UnplacedAnswer::new("sqlserver_start_time", None).needs("##MS_ServerStateReader##");
    let SourceObservation::Snapshot { snapshot, .. } = &mut hidden_epoch.observation else { unreachable!() };
    for source in &mut snapshot.sources {
        *source = source.clone().with_hidden_start(Some(HiddenStart { answer: answer.clone(), ran_since: None }));
    }
    assert!(matches!(
        diagnostic_original_input_qualification(Some(&hidden_epoch)),
        DiagnosticInputQualification::Qualified { .. }
    ));
}

#[tokio::test]
async fn cleanup_originals_project_shared_cleanup_report_to_gold_without_inventing_allocating_sql() {
    for (case, expected_context, expected_action) in [
        (
            CleanupCase::LocalLoggedGenerator,
            t!("view.cleanup.transaction.context.logged_versioning"),
            t!("view.cleanup.transaction.investigate_logged"),
        ),
        (
            CleanupCase::LocalSnapshotProtector,
            t!("view.cleanup.transaction.context.snapshot_zero_log"),
            t!("view.cleanup.transaction.investigate_snapshot"),
        ),
        (
            CleanupCase::LocalSnapshotZeroVersions,
            t!("view.cleanup.transaction.context.snapshot_zero_log"),
            t!("view.cleanup.transaction.investigate_snapshot"),
        ),
        (
            CleanupCase::LocalSnapshotUnknownVersions,
            t!("view.cleanup.transaction.context.snapshot_zero_log"),
            t!("view.cleanup.transaction.investigate_snapshot"),
        ),
    ] {
        let (source, records) = local_resource(crate::capture_fixtures::cleanup::cleanup_evidence(case));
        let basis = retained(source, records, 920_001).await;
        let expected_report = crate::collected_resources::cleanup(&basis).unwrap().report;
        let expected_entry = expected_report
            .entries
            .iter()
            .find(|entry| entry.reference.source == source_id::OPEN_TRANSACTIONS)
            .unwrap();
        let episode = observe_episode(&basis, "2020-01-01T12:00:02Z");
        let revisions = history(episode, 920_002).await;
        let output = project(&[&revisions, &basis], vec![]).unwrap();
        output.validate().unwrap();
        assert_eq!(output.incidents.len(), 1);
        let incident = &output.incidents[0];
        assert_eq!(incident.claimed(), expected_entry.explanation.as_str());
        assert!(incident.claimed().contains(&expected_context), "{case:?}");
        assert_eq!(incident.developer_action, expected_entry.investigation.as_str());
        assert!(incident.developer_action.contains(&expected_action), "{case:?}");
        assert_eq!(incident.verification, expected_entry.verify.as_str());
        only_the_retainer(incident);
        for limitation in &expected_report.limitations {
            assert!(incident.entry.reasons.contains(limitation), "{case:?}: missing limitation {limitation}");
        }
    }
}

#[tokio::test]
async fn cleanup_original_retains_sibling_pvs_skip_mechanisms_and_resolved_history_across_recovery() {
    let (mut source, mut records) =
        local_resource(crate::capture_fixtures::cleanup::cleanup_evidence(CleanupCase::LocalSnapshotProtector));
    let (_, mut pvs_records) = crate::capture_fixtures::cleanup::cleanup_evidence(CleanupCase::PersistentVersions);
    let pvs_row = pvs_records
        .drain(..)
        .find(|row| {
            matches!(
                row,
                TelemetryRecord::Operational(culprit_core::Observation {
                    body: culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                        crate::capture_fixtures::MssqlFact::MssqlPersistentVersionStore(_)
                    )),
                    ..
                })
            )
        })
        .unwrap();
    records.push(pvs_row);
    let SourceObservation::Snapshot {
        snapshot,
        header: Some(SnapshotCaptureHeader::LocalResource { .. }),
        scope: None,
    } = &mut source.observation
    else {
        panic!()
    };
    snapshot.records = records.len() as u32;
    *snapshot
        .sources
        .iter_mut()
        .find(|coverage| coverage.source == culprit_mssql::read_sources::resources::PERSISTENT_VERSION_STORE.id)
        .unwrap() =
        StateSourceCoverage::collected(culprit_mssql::read_sources::resources::PERSISTENT_VERSION_STORE.id.into(), 1);

    let basis = retained(source, records, 921_001).await;
    let basis_original = basis.verified_original().unwrap();
    let pvs_position = basis_original
        .records()
        .iter()
        .position(|row| {
            matches!(
                &row.row().record,
                TelemetryRecord::Operational(culprit_core::Observation {
                    body: culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                        crate::capture_fixtures::MssqlFact::MssqlPersistentVersionStore(_)
                    )),
                    ..
                })
            )
        })
        .unwrap();
    let pvs_reference = basis_original.reference(pvs_position).unwrap();
    let horizon_position = basis_original
        .records()
        .iter()
        .position(|record| {
            matches!(&record.row().record,
            TelemetryRecord::Operational(row) if row.source == source_id::OPEN_TRANSACTIONS)
        })
        .unwrap();
    let roster = crate::fixture_admission::fixture_roster();
    let answer = original_observation_in(&basis_original, horizon_position, roster).unwrap();
    assert_eq!(answer.context_evidence.len(), 1);
    assert_eq!(answer.context_evidence[0].reference.as_ref(), Some(&pvs_reference));
    assert!(original_observation_in(&basis_original, pvs_position, roster).is_err());
    let active_episode = observe_episode(&basis, "2020-01-01T12:00:02Z");
    let checkpoint = DiagnosticCheckpoint {
        controller_version: DIAGNOSTIC_CONTROLLER_VERSION,
        target: basis.source().target.clone(),
        input: basis_original.original().clone(),
        watches: Default::default(),
        ended: vec![],
        recorded: vec![],
        episodes: vec![active_episode.clone()],
    };

    let (mut recovered_source, recovered_records) =
        local_resource(crate::capture_fixtures::cleanup::cleanup_evidence(CleanupCase::LocalRecoveredHorizon));
    let SourceObservation::Snapshot {
        snapshot,
        header: Some(SnapshotCaptureHeader::LocalResource { .. }),
        scope: None,
    } = &mut recovered_source.observation
    else {
        panic!()
    };
    snapshot.observed_from = "2020-01-01T12:00:05Z".into();
    snapshot.observed_until = "2020-01-01T12:00:06Z".into();
    let recovered = retained(recovered_source, recovered_records, 921_002).await;
    let recovered_original = recovered.verified_original().unwrap();
    let recovered_refs = (0..recovered_original.records().len())
        .map(|position| recovered_original.reference(position).unwrap())
        .collect::<Vec<_>>();
    let recovered_rows = recovered_original
        .records()
        .iter()
        .zip(&recovered_refs)
        .map(|(row, reference)| DiagnosticOriginalRow { reference, record: &row.row().record })
        .collect::<Vec<_>>();
    let resolved_update = observe_diagnostic_original(
        recovered_original.source(),
        recovered_original.original(),
        &recovered_rows,
        Some(&checkpoint),
        &[],
        "2020-01-01T12:00:07Z",
    )
    .unwrap();
    assert_eq!(resolved_update.revisions.len(), 1);
    let resolved_revision = resolved_update.revisions.into_iter().next().unwrap();
    assert_eq!(resolved_revision.episode.lifecycle, DiagnosticLifecycle::Resolved);
    let revisions = history_revision(resolved_revision, 921_003).await;

    let output = project(&[&revisions, &basis, &recovered], vec![]).unwrap();
    output.validate().unwrap();
    let incident = &output.incidents[0];
    assert_eq!(incident.entry.lifecycle, DiagnosticLifecycle::Resolved);
    let mechanism = incident.claimed();
    assert!(mechanism.contains(&t!("view.cleanup.transaction.context.snapshot_zero_log")));
    assert!(mechanism.contains(&t!("view.cleanup.pvs.off_row")));
    assert!(incident.developer_action.contains(&t!("view.cleanup.transaction.investigate_snapshot")));
    assert!(incident.verification.contains(&t!("view.cleanup.transaction.verify")));
    assert!(incident.verification.contains(&t!("view.cleanup.pvs.verify")));
    assert!(incident.entry.evidence.iter().any(|evidence| evidence.reference.as_ref() == Some(&pvs_reference)));
    only_the_retainer(incident);

    let missing = project(&[&revisions], vec![DerivedContextIssue::MissingOriginal]).unwrap();
    assert_eq!(missing.incidents[0].entry.lifecycle, DiagnosticLifecycle::Resolved);
    assert!(missing.incidents[0].claimed().is_empty());
    assert!(missing.incidents[0].entry.reasons.contains(&DerivedContextIssue::MissingOriginal.message().into()));
}

#[tokio::test]
async fn cleanup_original_combined_with_task_space_followup_retains_cleanup_mechanism_and_task_candidates() {
    let (basis, result, episode, answer) = temporary(SourceState::Collected).await;
    let revisions = history(answered(episode, answer), 922_001).await;
    let output = project(&[&revisions, &basis, &result], vec![]).unwrap();
    output.validate().unwrap();
    let incident = &output.incidents[0];
    assert!(incident.claimed().contains(&t!("view.cleanup.transaction.context.snapshot_zero_log")));
    assert!(incident.developer_action.contains(&t!("view.cleanup.transaction.investigate_snapshot")));
    assert_eq!(incident.verification, t!("view.cleanup.transaction.verify"));
    assert_eq!(incident.others().len(), 2, "the session that keeps the old rows, and one request for both tasks");
    assert!(incident.only(Role::Contributor).is_supported());
    assert!(incident.only(Role::Retainer).session_id().is_some());
    assert!(!incident.case.participants.entries.iter().any(Ran::is_responsible));
    assert!(incident.with(Role::Affected).is_empty());
    assert_eq!(incident.case.status, DerivedAttributionStatus::CandidatesOnly);
    assert!(incident.entry.reasons.iter().any(|text| text.as_str() == t!("view.cleanup.limit.ownership")));
}

#[tokio::test]
async fn cleanup_original_observation_refuses_non_horizon_record_positions_and_unqualified_local_owners() {
    let (source, records) =
        local_resource(crate::capture_fixtures::cleanup::cleanup_evidence(CleanupCase::LocalLoggedGenerator));
    let basis = retained(source.clone(), records.clone(), 923_001).await;
    let view = basis.verified_original().unwrap();
    let version_store_position = view
        .records()
        .iter()
        .position(|row| {
            matches!(&row.row().record, TelemetryRecord::Operational(point) if point.source == culprit_mssql::read_sources::resources::VERSION_STORE.id)
        })
        .unwrap();
    assert!(
        original_observation_in(&view, version_store_position, crate::fixture_admission::fixture_roster()).is_err()
    );
    assert!(original_observation_in(&view, view.records().len(), crate::fixture_admission::fixture_roster()).is_err());
}
