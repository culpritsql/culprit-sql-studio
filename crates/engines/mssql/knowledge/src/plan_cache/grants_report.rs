//! Keep each retained cache read separate. Matching identities do not make overlapping reads additive.

use culprit_model::{Error, Result, SourceOutcome, i18n::MessageValue, locate_error, message, t};
use culprit_mssql_portable::reports::statements::{
    StatementGrantExplanation, StatementGrantRead, StatementGrantReport,
};
use culprit_protocol::CollectionBudget;

use super::{
    grants::{GrantEntry, StatementGrantSnapshot, snapshot::retained_reads},
    runtime::read::StatementSource,
};
use crate::memory_grant::{grant_words, limitations, usage};

/// Decode availability qualifies the derived explanation, never the original native source descriptor.
pub fn explain<Source: StatementSource>(
    snapshots: &[StatementGrantSnapshot<Source>],
    sources: &[SourceOutcome],
    read_complete: bool,
) -> Result<StatementGrantReport> {
    let mut entries = Vec::new();
    let mut reads = Vec::new();
    let mut states = sources.iter().map(|source| source.state).collect::<Vec<_>>();
    let mut qualified = true;
    for snapshot in retained_reads(snapshots) {
        let snapshot = snapshot.map_err(|_| locate_error!(invalid()))?;
        if entries.len().saturating_add(snapshot.observations.len())
            > CollectionBudget::upper_limits().max_snapshot_rows as usize
        {
            return Err(locate_error!(invalid()));
        }
        let grants = snapshot.entries(read_complete).map_err(|_| locate_error!(invalid()))?;
        qualified &= snapshot.qualified;
        states.push(snapshot.coverage.state);
        entries.extend(grants.into_iter().map(|grant| render(&snapshot.snapshot_key, grant)));
        reads.push(StatementGrantRead {
            snapshot_key: snapshot.snapshot_key,
            source_scope_id: snapshot.source_scope_id,
            coverage: vec![snapshot.coverage.clone()],
            read_complete,
        });
    }
    entries.sort_by(|left, right| {
        (&left.snapshot_key, &left.observation_key).cmp(&(&right.snapshot_key, &right.observation_key))
    });
    reads.sort_by(|left, right| left.snapshot_key.cmp(&right.snapshot_key));
    let mut limitations = limitations(qualified, !sources.is_empty(), &states);
    if !read_complete {
        limitations.push(message!("view.statement_grants.limit.read"));
    }
    Ok(StatementGrantReport {
        sources: sources.to_vec(),
        reads,
        title: message!("view.statement_grants.title"),
        summary: if entries.is_empty() {
            message!("view.statement_grants.summary.empty")
        } else {
            message!(
                "view.statement_grants.summary.entries",
                n = entries.len(),
                count = MessageValue::Digits(entries.len().to_string())
            )
        },
        limitations,
        entries,
    })
}

fn render(snapshot_key: &str, grant: GrantEntry<'_>) -> StatementGrantExplanation {
    let presentation = grant_words(grant.row, usage(grant.row));
    StatementGrantExplanation {
        snapshot_key: snapshot_key.to_owned(),
        observation_key: grant.name.into_text(),
        identity: grant.row.context.identity.clone(),
        title: presentation.title,
        explanation: presentation.explanation,
        metrics: presentation.metrics,
        investigation: presentation.investigation,
        verify: presentation.verify,
    }
}

fn invalid() -> Error {
    Error::invalid(t!("view.statement_grants.invalid"))
}

pub fn explain_captured<Source: crate::facts::snapshot::OwnSource + StatementSource + Clone>(
    capture: &culprit_model::CaptureIdentity,
    description: &Source,
    rows: &[&Source::Row],
    outcome: SourceOutcome,
    read_complete: bool,
) -> Result<StatementGrantReport> {
    use crate::facts::{MssqlFact, snapshot::SnapshotSample as _};
    let observations = rows
        .iter()
        .map(|row| match row.native_fact() {
            Some(MssqlFact::MssqlStatementGrants(grant)) => Ok(grant.as_ref().clone()),
            _ => Err(locate_error!(culprit_model::error_detail::DeliveryProblem::Integrity.error())),
        })
        .collect::<Result<Vec<_>>>()?;
    let snapshot = StatementGrantSnapshot { capture: capture.clone(), description: description.clone(), observations };
    explain(&[snapshot], &[outcome], read_complete)
}
