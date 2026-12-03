//! Native answers select already verified context for an incident explanation.
use super::*;
mod mssql;
mod mysql;
mod postgres;
mod readable_secondary_recovery;

pub(in crate::checks_synthesis) fn selected(
    episode: &DiagnosticEpisode,
) -> impl Iterator<Item = (&SourceReadFocus, &SourceReadAnswer)> {
    episode.source_reads.iter().filter_map(|stage| match &stage.state {
        SourceReadStageState::Answered { answer } if episode.source_reads.get(stage.focus.question) == Some(stage) => {
            Some((&stage.focus, answer.as_ref()))
        }
        _ => None,
    })
}

pub fn append(
    originals: &[&dyn OriginalProjection],
    episode: &DiagnosticEpisode,
    roster: Option<&Roster>,
    explanation: &mut Explanation,
) -> Result<()> {
    for (focus, answer) in selected(episode) {
        if !has_original(originals, focus, answer)? {
            if let SourceReadAnswer::Mysql(value) = answer {
                mysql::note_missing_answer(value, explanation);
            }
            continue;
        }
        if let Some(roster) = roster {
            roster.admit_value(answer)?;
        }
        let mut followup = Explanation::default();
        match answer {
            SourceReadAnswer::Mssql(value) => mssql::append(originals, value, roster, &mut followup),
            SourceReadAnswer::Mysql(value) => mysql::append(originals, value, roster, &mut followup),
            SourceReadAnswer::Postgres(value) => postgres::append(originals, episode, value, &mut followup),
            SourceReadAnswer::ReadableSecondaryRecovery(value) => {
                readable_secondary_recovery::append(originals, value, &mut followup)
            }
        }?;
        explanation.merge_followup(followup);
    }
    Ok(())
}

pub(in crate::checks_synthesis) fn has_original(
    originals: &[&dyn OriginalProjection],
    focus: &SourceReadFocus,
    answer: &SourceReadAnswer,
) -> Result<bool> {
    let Some(original) = originals.iter().find(|original| original.capture() == &answer.result().capture) else {
        return Ok(false);
    };
    let source = original.source();
    if original.original() != answer.result() || !matches_result(focus, answer, source)? {
        return Err(locate_error!(invalid()));
    }
    let context = source.observation.execution_context().ok_or_else(|| locate_error!(invalid()))?;
    let execution =
        SourceReadExecutionScope::from_context(focus.question, context).map_err(|_| locate_error!(invalid()))?;
    if let Some((basis, at)) = resolve(originals, answer.basis())?
        && !focus.matches_basis(basis.source(), basis.records()[at].row(), &execution)
    {
        return Err(locate_error!(invalid()));
    }
    for reference in answer.references().filter(|reference| reference.capture == answer.result().capture) {
        // A selected original can still have a missing row. Individual answers decide whether
        // other independently authenticated rows are sufficient for their contribution.
        resolve(originals, reference)?;
    }
    Ok(true)
}

pub(in crate::checks_synthesis) fn matches_result(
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
        return Ok(postgres::matches_result(value, source, &header.execution));
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_core::Engine;
    use culprit_evidence::{
        analytical::{
            evidence::{EvidenceFamily, EvidenceReadBudget, EvidenceReader},
            indexes::ProjectionIndexes,
            test_support::{self, ReadOnlyFixture},
        },
        delivery::{object_store::ObjectRecoveryReader, recovery::reopen},
    };
    use std::sync::Arc;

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
        let roster = Roster::new([Engine::Sqlite]).unwrap();
        let explained = explanations.for_episode_in(&episode, &roster).unwrap();
        assert!(explained.mechanism.is_none());
        assert!(explained.context_evidence.is_empty());

        let originals: [&dyn OriginalProjection; 1] = [&original];
        let explanations = IncidentExplanations::new(&originals);
        let saved = explanations.for_episode(&episode).unwrap();
        let admitted = explanations.for_episode_in(&episode, &Roster::new([Engine::Postgres]).unwrap()).unwrap();
        assert!(saved.mechanism.is_some());
        assert_eq!(
            (admitted.mechanism, admitted.action, admitted.verify),
            (saved.mechanism, saved.action, saved.verify)
        );
    }
}
