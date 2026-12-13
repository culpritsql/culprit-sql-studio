//! Original cache-entry grant counters describe retained use, not the cause or owner of current memory pressure.
use crate::telemetry::{SourceObservation, StatementGrantSnapshot};
use culprit_model::{Error, Result, locate_error, message, t};
use culprit_model::{
    coverage::SourceOutcome,
    i18n::{Message, MessageValue},
};
use culprit_mssql_portable::reports::statements::{
    StatementGrantExplanation, StatementGrantRead, StatementGrantReport,
};
use culprit_protocol::CollectionBudget;
use std::collections::BTreeSet;

mod classify;
use classify::GrantCase;
pub(crate) use classify::read_cases;

pub fn explain(snapshots: &[StatementGrantSnapshot], sources: &[SourceOutcome]) -> Result<StatementGrantReport> {
    explain_read(snapshots, sources, true)
}

/// Decode availability qualifies the derived explanation, never the original native source descriptor.
pub fn explain_read(
    snapshots: &[StatementGrantSnapshot],
    sources: &[SourceOutcome],
    read_complete: bool,
) -> Result<StatementGrantReport> {
    let mut keys = BTreeSet::new();
    let mut entries = Vec::new();
    let mut reads = Vec::new();
    for snapshot in snapshots {
        let cases = read_cases(snapshot, read_complete)?;
        let snapshot_key = snapshot.key()?;
        if !keys.insert(snapshot_key.clone())
            || entries.len().saturating_add(cases.len()) > CollectionBudget::upper_limits().max_snapshot_rows as usize
        {
            return Err(locate_error!(invalid()));
        }
        let SourceObservation::Snapshot { snapshot: description, header: None, scope: None } =
            &snapshot.description.observation
        else {
            return Err(locate_error!(invalid()));
        };
        reads.push(StatementGrantRead {
            snapshot_key,
            source_scope_id: snapshot.description.captured_range()?.scope_id,
            coverage: description.sources.clone(),
            read_complete,
        });
        entries.extend(cases.into_iter().map(render));
    }
    entries.sort_by(|left, right| {
        (&left.snapshot_key, &left.observation_key).cmp(&(&right.snapshot_key, &right.observation_key))
    });
    reads.sort_by(|left, right| left.snapshot_key.cmp(&right.snapshot_key));
    let mut limitations = limitations(snapshots, sources);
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

pub(crate) fn limitations(snapshots: &[StatementGrantSnapshot], sources: &[SourceOutcome]) -> Vec<Message> {
    let states = sources
        .iter()
        .map(|source| source.state)
        .chain(
            snapshots
                .iter()
                .filter_map(|snapshot| match &snapshot.description.observation {
                    SourceObservation::Snapshot { snapshot: description, header: None, scope: None } => {
                        Some(description)
                    }
                    _ => None,
                })
                .flat_map(|description| &description.sources)
                .map(|source| source.state),
        )
        .collect::<Vec<_>>();
    culprit_mssql::memory_grant::limitations(
        snapshots.iter().all(|snapshot| snapshot.description.is_partition_qualified()),
        !sources.is_empty(),
        &states,
    )
}

pub(crate) fn render(case: GrantCase<'_>) -> StatementGrantExplanation {
    let presentation = culprit_mssql::memory_grant::grant_words(
        &culprit_mssql::memory_grant::grant_counters(case.row),
        &case.row.statement,
        case.usage,
    );
    StatementGrantExplanation {
        snapshot_key: case.snapshot_key,
        observation_key: case.observation_key,
        identity: case.row.context.identity.clone(),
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

#[cfg(test)]
mod tests;
