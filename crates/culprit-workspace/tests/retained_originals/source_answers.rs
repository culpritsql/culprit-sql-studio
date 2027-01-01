use crate::capture_fixtures::mssql_test_ext::{MssqlAnswer, MssqlPrerequisite};
use culprit_core::evidence::NativeProjection;
use culprit_core::retained_synthesis::checks_synthesis::explanations::IncidentExplanations;
use culprit_core::telemetry::{
    CollectionDescription, DiagnosticEpisode, SnapshotCaptureHeader, SourceObservation, SourceReadAnswer,
    SourceReadFocus, SourceReadPrerequisite, SourceReadStageState, TelemetryRecord,
};
use culprit_model::{
    derived_diagnosis::{DerivedClaimKind, DerivedParticipantRole},
    error_detail::DeliveryProblem,
};
use culprit_mssql::source_read::output_grant::OutputGrantRetentionAnswer;
use culprit_mysql_knowledge::source_question::{MysqlAnswer, MysqlPrerequisite};
use culprit_postgres_knowledge::source_question::PostgresAnswer;
use culprit_postgres_knowledge::transaction_metadata::TransactionMetadataWait;
use culprit_protocol::{derived_diagnosis::participants::DerivedParticipants, diagnostic_revision::Recurrence};

use culprit_core::evidence::EvidenceCapture;
use culprit_core::evidence::ObjectRecoveryReader;

use crate::capture_fixtures::ReadOnlyFixture;
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_evidence::analytical::evidence::EvidenceReadBudget;
use culprit_evidence::analytical::evidence::EvidenceReader;
use culprit_evidence::analytical::evidence::RecoveryPayloadBudget;
use culprit_evidence::analytical::indexes::ProjectionIndexes;
use culprit_evidence::delivery::recovery::reopen;
use std::sync::Arc;

async fn retained(
    source: CollectionDescription,
    rows: Vec<TelemetryRecord>,
    sequence: u64,
    family: EvidenceFamily,
) -> EvidenceCapture {
    let archive =
        ReadOnlyFixture::capture_at(source, rows, sequence, "2020-01-01T12:00:00Z", "2020-01-01T12:00:04Z").await;
    let recovery = ObjectRecoveryReader::open(archive.transport(), archive.contract.clone()).await.unwrap();
    let range = reopen(&recovery, &archive.manifest.range_id).await.unwrap();
    let budget = EvidenceReadBudget { recovery_payloads: Some(RecoveryPayloadBudget::default()), ..Default::default() };
    EvidenceReader::new(archive.store.clone(), Arc::new(ProjectionIndexes::new(archive.transport())))
        .read_capture(&range, &[family], budget, Some(&recovery))
        .await
        .unwrap()
}

fn answered(episode: &DiagnosticEpisode, focus: &SourceReadFocus, answer: SourceReadAnswer) -> DiagnosticEpisode {
    let episode = DiagnosticEpisode::start(
        episode.scope.clone(),
        episode.signal.clone(),
        episode.first_seen_at.clone(),
        focus.basis.as_ref().clone(),
    )
    .unwrap();
    episode
        .enroll_source_read(focus.clone())
        .unwrap()
        .transition_source_read(focus, SourceReadStageState::Collecting)
        .unwrap()
        .transition_source_read(focus, SourceReadStageState::Answered { answer: Box::new(answer) })
        .unwrap()
}

#[tokio::test]
async fn retained_output_grant_requires_the_exact_original_wait() {
    use culprit_model::error::ErrorDetail;
    for is_output in [true, false] {
        let fixture = crate::capture_fixtures::output_grant::output_grant_original();
        let (mut source, rows) = crate::capture_fixtures::output_grant::output_grant_result(
            &fixture.focus,
            &fixture.execution,
            crate::capture_fixtures::output_grant::OutputGrantCase::Held,
        );
        let mut original_record = fixture.original.record;
        if !is_output {
            let TelemetryRecord::Activity(observation) = &mut original_record else { unreachable!() };
            observation.wait.as_mut().unwrap().native_type = Some("WRITELOG".into());
        }
        let original =
            retained(fixture.source, vec![original_record], 771_001, EvidenceFamily::ActivityObservations).await;
        let original = original.verified_original().unwrap();
        let original_row = original.records()[0].row();
        let reference = original.reference(0).unwrap();
        let TelemetryRecord::Activity(actor) = &original_row.record else { unreachable!() };
        let mut focus = fixture.focus;
        *focus.basis = reference.clone();
        let SourceReadPrerequisite::Mssql(MssqlPrerequisite::ObservedClientOutputWait { request }) =
            &mut focus.prerequisite
        else {
            unreachable!()
        };
        request.parent = reference.clone();
        request.original = actor.as_ref().clone();
        let SourceObservation::Snapshot { header: Some(SnapshotCaptureHeader::SourceRead(header)), .. } =
            &mut source.observation
        else {
            unreachable!()
        };
        header.focus_key = focus.key().unwrap();
        let later = retained(source, rows, 771_002, EvidenceFamily::OperationalSamples).await;
        let later = later.verified_original().unwrap();
        let later_ref = later.reference(0).unwrap();
        let answer = OutputGrantRetentionAnswer {
            basis: reference,
            basis_context: original.source().source_read_context().unwrap(),
            result: later.original().clone(),
            result_context: later.source().observation.execution_context().unwrap().clone(),
            source_state: culprit_model::coverage::SourceState::Collected,
            subject: Some(later_ref.clone()),
            peers: vec![],
            original_wait_ms: Some(culprit_model::Counter::new(1_000)),
            observed_output_wait_ms: Some(culprit_model::Counter::new(31)),
        };
        assert!(answer.is_valid());
        assert!(focus.matches_original_structure(original.source(), original_row));
        if is_output {
            let SourceReadAnswer::Mssql(MssqlAnswer::OutputGrantRetention(native)) = focus
                .answer_from_originals(
                    original.source(),
                    original_row,
                    later.source(),
                    later.original(),
                    &[(&later_ref, later.records()[0].row())],
                )
                .unwrap()
            else {
                panic!("expected OutputGrantRetention")
            };
            let native = *native;
            assert_eq!(native, answer);
        }
        let episode = answered(
            &fixture.episode,
            &focus,
            SourceReadAnswer::Mssql(MssqlAnswer::OutputGrantRetention(Box::new(answer))),
        );
        for roster in [
            culprit_portable_roster::builtin_roster(),
            culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap(),
        ] {
            let without_basis = IncidentExplanations::new(&[&later]).for_episode_in(&episode, &roster).unwrap();
            let without_basis = without_basis.explanation;
            assert!(without_basis.claims.is_empty());
            assert!(without_basis.context_evidence.is_empty());
            let result = IncidentExplanations::new(&[&original, &later]).for_episode_in(&episode, &roster);
            if is_output {
                let explained = result.unwrap().explanation;
                assert!(!explained.claims.is_empty() && explained.action.is_some() && explained.verify.is_some());
            } else {
                assert_eq!(result.err().unwrap().detail, Some(ErrorDetail::Delivery(DeliveryProblem::Integrity)));
            }
        }
    }
}

#[tokio::test]
async fn retained_metadata_lock_answer_uses_the_admitted_presenter() {
    let fixture = crate::capture_fixtures::mysql_metadata_context::metadata_lock_original();
    let original =
        retained(fixture.source, vec![fixture.original.record], 771_003, EvidenceFamily::ActivityObservations).await;
    let original = original.verified_original().unwrap();
    let reference = original.reference(0).unwrap();
    let mut focus = fixture.focus;
    *focus.basis = reference.clone();
    let SourceReadPrerequisite::Mysql(MysqlPrerequisite::ObservedMetadataLockWait { request }) =
        &mut focus.prerequisite
    else {
        unreachable!()
    };
    request.parent = reference;
    let (source, rows) = crate::capture_fixtures::mysql_metadata_context::metadata_lock_context_result(
        &focus,
        &fixture.execution,
        crate::capture_fixtures::mysql_metadata_context::MetadataLockContextCase::Mysql,
    );
    let result = retained(source, rows, 771_004, EvidenceFamily::ActivityObservations).await;
    let result = result.verified_original().unwrap();
    let references = (0..result.records().len()).map(|index| result.reference(index).unwrap()).collect::<Vec<_>>();
    let rows = references.iter().zip(result.records().iter().map(|record| record.row())).collect::<Vec<_>>();
    let answer = focus
        .answer_from_originals(
            original.source(),
            original.records()[0].row(),
            result.source(),
            result.original(),
            &rows,
        )
        .unwrap();
    assert!(matches!(answer, SourceReadAnswer::Mysql(MysqlAnswer::MetadataLockContext(_))));
    let episode = answered(&fixture.episode, &focus, answer);
    let originals: [&NativeProjection<'_>; 2] = [&original, &result];
    let explanations = IncidentExplanations::new(&originals);
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MYSQL]).unwrap();
    let output = explanations.for_episode_in(&episode, &roster).unwrap().explanation;
    assert!(!output.claims.is_empty() && output.action.is_some() && output.verify.is_some());
    let has_ticket_holders = |participants: &DerivedParticipants| {
        participants.entries.iter().any(|session| session.is(DerivedParticipantRole::Context))
    };
    assert!(has_ticket_holders(&output.participants));
    let without_result = IncidentExplanations::new(&[&original]).for_episode_in(&episode, &roster).unwrap();
    let without_result = without_result.explanation;
    assert!(
        without_result
            .limitations
            .contains(&culprit_mysql_knowledge::incident_history::missing_metadata_lock_context())
    );
    assert!(!has_ticket_holders(&without_result.participants));
    assert!(
        explanations
            .for_episode_in(
                &episode,
                &culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap()
            )
            .is_err()
    );
}

#[tokio::test]
async fn a_retained_answer_without_its_original_does_not_supply_native_wording() {
    let fixture = crate::capture_fixtures::transaction_metadata::transaction_metadata_original(
        TransactionMetadataWait::Subtransaction,
    );
    let (source, rows) = crate::capture_fixtures::transaction_metadata::transaction_metadata_result(
        &fixture.focus,
        &fixture.execution,
        crate::capture_fixtures::transaction_metadata::TransactionMetadataCase::Empty,
    );
    let archived = ReadOnlyFixture::capture(source, rows).await;
    let recovery = ObjectRecoveryReader::open(archived.transport(), archived.contract.clone()).await.unwrap();
    let range = reopen(&recovery, &archived.manifest.range_id).await.unwrap();
    let captured = EvidenceReader::new(archived.store.clone(), Arc::new(ProjectionIndexes::new(archived.transport())))
        .read_capture(&range, &[EvidenceFamily::OperationalSamples], EvidenceReadBudget::default(), Some(&recovery))
        .await
        .unwrap();
    let original = captured.verified_original().unwrap();
    let SourceReadAnswer::Postgres(PostgresAnswer::TransactionMetadata(answer)) = fixture
        .focus
        .answer_from_originals(&fixture.source, &fixture.original, original.source(), original.original(), &[])
        .unwrap()
    else {
        panic!("expected TransactionMetadata")
    };
    let answer = *answer;
    assert!(answer.observation.is_none());
    let episode = fixture
        .episode
        .enroll_source_read(fixture.focus.clone())
        .unwrap()
        .transition_source_read(&fixture.focus, SourceReadStageState::Collecting)
        .unwrap()
        .transition_source_read(
            &fixture.focus,
            SourceReadStageState::Answered {
                answer: Box::new(SourceReadAnswer::Postgres(PostgresAnswer::TransactionMetadata(Box::new(answer)))),
            },
        )
        .unwrap();
    let explanations = IncidentExplanations::new(&[]);
    let saved = explanations.for_episode_in(&episode, &culprit_portable_roster::builtin_roster()).unwrap().explanation;
    // The polls counted the wait. Only the original says what it was for.
    let Some(Recurrence::Wait(polled)) = &episode.recurrence else { panic!("two polls saw the wait") };
    let counted = culprit_checks::blocking::how_often(polled).into_iter();
    let counted = counted.map(|said| (DerivedClaimKind::Observed, said)).collect::<Vec<_>>();
    assert_eq!(saved.claims, counted);
    assert!(saved.action.is_none() && saved.verify.is_none());
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap();
    let explained = explanations.for_episode_in(&episode, &roster).unwrap().explanation;
    assert_eq!(explained.claims, counted);
    assert!(explained.context_evidence.is_empty());

    let originals: [&NativeProjection<'_>; 1] = [&original];
    let explanations = IncidentExplanations::new(&originals);
    let saved = explanations.for_episode_in(&episode, &culprit_portable_roster::builtin_roster()).unwrap().explanation;
    let admitted = explanations
        .for_episode_in(
            &episode,
            &culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap(),
        )
        .unwrap()
        .explanation;
    assert!(saved.claims.len() > counted.len());
    assert_eq!((admitted.claims, admitted.action, admitted.verify), (saved.claims, saved.action, saved.verify));
}
