//! Native answers select already verified context for an incident explanation.
use super::{
    DiagnosticEpisode, Explanation, IncidentExplanations, OriginalProjection, Result, Roster, TelemetryRecord, invalid,
    locate_error, resolve,
};
use crate::SourceState;
use crate::evidence::EvidenceCapture;
use crate::evidence::NativeProjection;
use crate::telemetry::{
    CollectionDescription, DeliveryProblem, MssqlAnswer, MssqlPrerequisite, MysqlAnswer, MysqlPrerequisite,
    OutputGrantRetentionAnswer, PostgresAnswer, SnapshotCaptureHeader, SourceObservation, SourceReadAnswer,
    SourceReadExecutionScope, SourceReadFocus, SourceReadPrerequisite, SourceReadStageState, TransactionMetadataAnswer,
    TransactionMetadataWait, reopen_mysql_metadata_lock_answer,
};
use std::sync::Arc;
mod metadata_locks;
mod mssql;
mod postgres;
mod readable_secondary_recovery;

struct AnswerOriginals<'a> {
    result: &'a dyn OriginalProjection<NativeProjection>,
    basis: Option<(&'a dyn OriginalProjection<NativeProjection>, usize)>,
}

pub(in crate::retained_synthesis::checks_synthesis) fn selected(
    episode: &DiagnosticEpisode,
) -> impl Iterator<Item = (&SourceReadFocus, &SourceReadAnswer)> {
    episode.source_reads.iter().filter_map(|stage| match &stage.state {
        SourceReadStageState::Answered { answer } if episode.source_reads.get(stage.focus.question) == Some(stage) => {
            Some((&stage.focus, answer.as_ref()))
        }
        _ => None,
    })
}

pub(in crate::retained_synthesis::checks_synthesis) fn answered_stages(
    episode: &DiagnosticEpisode,
) -> impl Iterator<Item = (&SourceReadFocus, &SourceReadAnswer)> {
    episode.source_reads.iter().filter_map(|stage| match &stage.state {
        SourceReadStageState::Answered { answer } => Some((&stage.focus, answer.as_ref())),
        _ => None,
    })
}

pub fn append(
    originals: &[&dyn OriginalProjection<NativeProjection>],
    episode: &DiagnosticEpisode,
    roster: &Roster,
    explanation: &mut Explanation,
) -> Result<()> {
    for (focus, answer) in selected(episode) {
        let Some(selected) = select_originals(originals, focus, answer)? else {
            if matches!(answer, SourceReadAnswer::Mysql(_)) {
                explanation
                    .limitations
                    .push(culprit_mysql_knowledge::incident_history::missing_metadata_lock_context());
            }
            continue;
        };
        roster.admit_value(answer)?;
        if focus.output_request().is_some() {
            let Some((basis, position)) = selected.basis else { continue };
            let source = basis.source();
            let id = source.target.engine();
            let owner = roster.require(&id)?;
            if !focus.matches_original_in(source, basis.records()[position].row(), owner) {
                return Err(locate_error!(invalid()));
            }
        }
        let mut followup = Explanation::default();
        match answer {
            SourceReadAnswer::Mssql(value) => value.append_retained(originals, roster, &mut followup),
            SourceReadAnswer::Mysql(value) => {
                followup.append_metadata_lock_context(selected.result, value.metadata_lock(), roster)
            }
            SourceReadAnswer::Postgres(value) => value.append_retained(originals, episode, &mut followup),
            SourceReadAnswer::ReadableSecondaryRecovery(value) => {
                readable_secondary_recovery::append(originals, value, &mut followup)
            }
        }?;
        explanation.merge_followup(followup);
    }
    Ok(())
}

pub(in crate::retained_synthesis::checks_synthesis) fn has_original(
    originals: &[&dyn OriginalProjection<NativeProjection>],
    focus: &SourceReadFocus,
    answer: &SourceReadAnswer,
) -> Result<bool> {
    Ok(select_originals(originals, focus, answer)?.is_some())
}

fn select_originals<'a>(
    originals: &[&'a dyn OriginalProjection<NativeProjection>],
    focus: &SourceReadFocus,
    answer: &SourceReadAnswer,
) -> Result<Option<AnswerOriginals<'a>>> {
    let mut matching = originals.iter().copied().filter(|original| original.capture() == &answer.result().capture);
    let Some(original) = matching.next() else {
        return Ok(None);
    };
    let source = original.source();
    if matching.next().is_some() || original.original() != answer.result() || !matches_result(focus, answer, source)? {
        return Err(locate_error!(invalid()));
    }
    let context = source.observation.execution_context().ok_or_else(|| locate_error!(invalid()))?;
    let execution =
        SourceReadExecutionScope::from_context(focus.question, context).map_err(|_| locate_error!(invalid()))?;
    let basis = resolve(originals, answer.basis())?;
    if let Some((basis, at)) = basis
        && !focus.matches_basis_structure(basis.source(), basis.records()[at].row(), &execution)
    {
        return Err(locate_error!(invalid()));
    }
    for reference in answer.references().filter(|reference| reference.capture == answer.result().capture) {
        // A selected original can still have a missing row. Individual answers decide whether
        // other independently authenticated rows are sufficient for their contribution.
        resolve(originals, reference)?;
    }
    Ok(Some(AnswerOriginals { result: original, basis }))
}

pub(in crate::retained_synthesis::checks_synthesis) fn matches_result(
    focus: &SourceReadFocus,
    answer: &SourceReadAnswer,
    source: &CollectionDescription,
) -> Result<bool> {
    let Some(header) = source.observation.source_read_header() else { return Ok(false) };
    if !answer.matches_focus(focus)
        || header.focus_key != focus.key()?
        || source.observation.source_read_question() != Some(focus.question)
        || !source.observation.covers_request()
        || !SourceReadExecutionScope::from_context(focus.question, &header.execution)
            .is_ok_and(|execution| execution.matches_target(&focus.target))
    {
        return Ok(false);
    }
    if let SourceReadAnswer::Postgres(value) = answer {
        return Ok(value.matches_retained_result(source, &header.execution));
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::{
        AnswerOriginals, CollectionDescription, DeliveryProblem, DiagnosticEpisode, Explanation, IncidentExplanations,
        MssqlAnswer, MssqlPrerequisite, MysqlAnswer, MysqlPrerequisite, NativeProjection, OriginalProjection,
        OutputGrantRetentionAnswer, PostgresAnswer, Result, Roster, SnapshotCaptureHeader, SourceObservation,
        SourceReadAnswer, SourceReadExecutionScope, SourceReadFocus, SourceReadPrerequisite, SourceReadStageState,
        SourceState, TelemetryRecord, TransactionMetadataAnswer, TransactionMetadataWait, invalid, locate_error,
        matches_result, readable_secondary_recovery, reopen_mysql_metadata_lock_answer, resolve, select_originals,
        selected,
    };
    use crate::retained_synthesis::checks_synthesis::explanations;

    use crate::evidence::EvidenceCapture;
    use crate::evidence::ObjectRecoveryReader;
    use crate::evidence::test_support;
    use crate::evidence::test_support::ReadOnlyFixture;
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
        let budget =
            EvidenceReadBudget { recovery_payloads: Some(RecoveryPayloadBudget::default()), ..Default::default() };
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
        use crate::ErrorDetail;
        for is_output in [true, false] {
            let fixture = test_support::output_grant_original();
            let (mut source, rows) = test_support::output_grant_result(
                &fixture.focus,
                &fixture.execution,
                test_support::OutputGrantCase::Held,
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
                basis_context: focus.original_context(original.source()).unwrap(),
                result: later.original().clone(),
                result_context: later.source().observation.execution_context().unwrap().clone(),
                source_state: crate::SourceState::Collected,
                subject: Some(later_ref.clone()),
                peers: vec![],
                original_wait_ms: Some("27".into()),
                observed_output_wait_ms: Some("31".into()),
            };
            assert!(answer.is_valid());
            assert!(focus.matches_original_structure(original.source(), original_row));
            if is_output {
                let native = OutputGrantRetentionAnswer::from_originals(
                    &focus,
                    original.source(),
                    original_row,
                    later.source(),
                    later.original(),
                    &[(&later_ref, later.records()[0].row())],
                )
                .unwrap();
                assert_eq!(native, answer);
            }
            let episode = answered(
                &fixture.episode,
                &focus,
                SourceReadAnswer::Mssql(MssqlAnswer::OutputGrantRetention(Box::new(answer))),
            );
            for roster in [
                culprit_portable_roster::builtin_roster(),
                culprit_portable_roster::builtin_subset(&[crate::engine_ids::MSSQL]).unwrap(),
            ] {
                let without_basis = IncidentExplanations::new(&[&later]).for_episode_in(&episode, &roster).unwrap();
                assert!(without_basis.mechanism.is_none());
                assert!(without_basis.context_evidence.is_empty());
                let result = IncidentExplanations::new(&[&original, &later]).for_episode_in(&episode, &roster);
                if is_output {
                    let explained = result.unwrap();
                    assert!(explained.mechanism.is_some() && explained.action.is_some() && explained.verify.is_some());
                } else {
                    assert_eq!(result.err().unwrap().detail, Some(ErrorDetail::Delivery(DeliveryProblem::Integrity)));
                }
            }
        }
    }

    #[tokio::test]
    async fn retained_metadata_lock_answer_uses_the_admitted_presenter() {
        let fixture = test_support::metadata_lock_original();
        let original =
            retained(fixture.source, vec![fixture.original.record], 771_003, EvidenceFamily::ActivityObservations)
                .await;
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
        let (source, rows) = test_support::metadata_lock_context_result(
            &focus,
            &fixture.execution,
            test_support::MetadataLockContextCase::Mysql,
        );
        let result = retained(source, rows, 771_004, EvidenceFamily::ActivityObservations).await;
        let result = result.verified_original().unwrap();
        let references = (0..result.records().len()).map(|index| result.reference(index).unwrap()).collect::<Vec<_>>();
        let rows = references.iter().zip(result.records().iter().map(|record| record.row())).collect::<Vec<_>>();
        let answer = crate::telemetry::reopen_mysql_metadata_lock_answer(
            &focus,
            original.source(),
            original.records()[0].row(),
            result.source(),
            result.original(),
            &rows,
        )
        .unwrap();
        let episode = answered(
            &fixture.episode,
            &focus,
            SourceReadAnswer::Mysql(MysqlAnswer::MetadataLockContext(Box::new(answer))),
        );
        let originals: [&dyn OriginalProjection<NativeProjection>; 2] = [&original, &result];
        let explanations = IncidentExplanations::new(&originals);
        let roster = culprit_portable_roster::builtin_subset(&[crate::engine_ids::MYSQL]).unwrap();
        let output = explanations.for_episode_in(&episode, &roster).unwrap();
        assert!(output.mechanism.is_some() && output.action.is_some() && output.verify.is_some());
        assert!(!output.candidates.is_empty());
        let without_result = IncidentExplanations::new(&[&original]).for_episode_in(&episode, &roster).unwrap();
        assert!(
            without_result
                .limitations
                .contains(&culprit_mysql_knowledge::incident_history::missing_metadata_lock_context())
        );
        assert!(without_result.candidates.is_empty());
        assert!(
            explanations
                .for_episode_in(
                    &episode,
                    &culprit_portable_roster::builtin_subset(&[crate::engine_ids::SQLITE]).unwrap()
                )
                .is_err()
        );
    }

    #[tokio::test]
    async fn a_retained_answer_without_its_original_does_not_supply_native_wording() {
        let fixture = test_support::transaction_metadata_original(TransactionMetadataWait::Subtransaction);
        let (source, rows) = test_support::transaction_metadata_result(
            &fixture.focus,
            &fixture.execution,
            test_support::TransactionMetadataCase::Empty,
        );
        let archived = ReadOnlyFixture::capture(source, rows).await;
        let recovery = ObjectRecoveryReader::open(archived.transport(), archived.contract.clone()).await.unwrap();
        let range = reopen(&recovery, &archived.manifest.range_id).await.unwrap();
        let captured =
            EvidenceReader::new(archived.store.clone(), Arc::new(ProjectionIndexes::new(archived.transport())))
                .read_capture(
                    &range,
                    &[EvidenceFamily::OperationalSamples],
                    EvidenceReadBudget::default(),
                    Some(&recovery),
                )
                .await
                .unwrap();
        let original = captured.verified_original().unwrap();
        let answer = TransactionMetadataAnswer::from_originals(
            &fixture.focus,
            &fixture.source,
            &fixture.original,
            original.source(),
            original.original(),
            &[],
        )
        .unwrap();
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
        let saved = explanations.for_episode(&episode).unwrap();
        assert!(saved.mechanism.is_none() && saved.action.is_none() && saved.verify.is_none());
        let roster = culprit_portable_roster::builtin_subset(&[crate::engine_ids::SQLITE]).unwrap();
        let explained = explanations.for_episode_in(&episode, &roster).unwrap();
        assert!(explained.mechanism.is_none());
        assert!(explained.context_evidence.is_empty());

        let originals: [&dyn OriginalProjection<NativeProjection>; 1] = [&original];
        let explanations = IncidentExplanations::new(&originals);
        let saved = explanations.for_episode(&episode).unwrap();
        let admitted = explanations
            .for_episode_in(&episode, &culprit_portable_roster::builtin_subset(&[crate::engine_ids::POSTGRES]).unwrap())
            .unwrap();
        assert!(saved.mechanism.is_some());
        assert_eq!(
            (admitted.mechanism, admitted.action, admitted.verify),
            (saved.mechanism, saved.action, saved.verify)
        );
    }
}
