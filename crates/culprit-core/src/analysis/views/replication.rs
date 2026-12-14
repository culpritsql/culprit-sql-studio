//! Native replication states are interpreted once, without inventing application ownership or catch-up time.

use crate::telemetry::{
    CollectionDescription, ReplicationFact, ReplicationObservation, ReplicationReadContext, ReplicationSnapshot,
};
use culprit_check_kit::replication::{Details, NativeSample};
use culprit_checks::views::replication as portable;
use culprit_model::Result;
use culprit_model::replication::{NativeReplicationSample, ReplicationCondition};
use culprit_mysql_knowledge::replica_view as channel;
use culprit_postgres_knowledge::family::replica_view as streaming;
use culprit_protocol::reports::replication_report::ReplicationReport;

pub fn explain(snapshot: &ReplicationSnapshot, read_complete: bool) -> Result<ReplicationReport> {
    explain_bounded(snapshot, read_complete, portable::MAX_REPLICATION_REPORT_ENTRIES)
}

/// Presentation limits do not restrict native-state examination or change the original source/read counts.
pub fn explain_bounded(
    snapshot: &ReplicationSnapshot,
    read_complete: bool,
    max_entries: usize,
) -> Result<ReplicationReport> {
    explain_rows(snapshot.context.clone(), &snapshot.sources, &snapshot.observations, read_complete, max_entries)
}

/// Originals already own their observations. Links and observations stay paired in
/// the caller, while this view sees the same complete population as an ordinary scan.
pub(crate) fn explain_original<'a>(
    source: &'a CollectionDescription,
    rows: impl IntoIterator<Item = &'a ReplicationObservation>,
    read_complete: bool,
) -> Result<ReplicationReport> {
    let (context, sources) = ReplicationReadContext::from_source(source)?;
    explain_rows(context, sources, rows, read_complete, portable::MAX_REPLICATION_REPORT_ENTRIES)
}

fn explain_rows<'a>(
    context: ReplicationReadContext,
    sources: &'a [culprit_model::StateSourceCoverage],
    observations: impl IntoIterator<Item = &'a ReplicationObservation>,
    read_complete: bool,
    max_entries: usize,
) -> Result<ReplicationReport> {
    let read = context.admit(sources, observations, read_complete).ok_or_else(portable::invalid_read)?;
    portable::explain(
        read,
        context.into_observation(),
        max_entries,
        culprit_mssql::replication::coverage_limitations(sources),
        conditions,
        describe,
    )
}

fn with_sample<T>(
    row: &ReplicationObservation,
    sample: &NativeReplicationSample,
    project: impl FnOnce(&NativeSample<'_>) -> Option<T>,
) -> Option<T> {
    if !matches!(&row.fact, ReplicationFact::Native(original) if original.as_ref() == sample) {
        return None;
    }
    project(&NativeSample { source: &row.source, measurements: &sample.measurements })
}

fn conditions(row: &ReplicationObservation) -> Vec<ReplicationCondition> {
    match &row.fact {
        ReplicationFact::Engine(_) => row.fact.owner_sample().map(|sample| sample.conditions()),
        ReplicationFact::Native(sample) => {
            with_sample(row, sample, |sample| streaming::conditions(sample).or_else(|| channel::conditions(sample)))
        }
    }
    .unwrap_or_default()
}

fn describe(row: &ReplicationObservation) -> (Details, Option<&NativeReplicationSample>) {
    let entry = match &row.fact {
        ReplicationFact::Engine(_) => row.fact.owner_sample().map(|sample| (sample.details(), None)),
        ReplicationFact::Native(sample) => with_sample(row, sample, |native| {
            if let Some(details) = streaming::explain(native) {
                return Some((details, Some(sample.as_ref())));
            }
            channel::explain(native, || {
                let condition = crate::telemetry::mysql_purged_gtids_from_observation(row)?;
                Some((condition.explanation(), condition.investigation()))
            })
            .map(|details| (details, None))
        }),
    };
    entry.unwrap_or_else(|| {
        let scope = match &row.fact {
            ReplicationFact::Native(sample) => sample.measurements.scope,
            ReplicationFact::Engine(_) => culprit_model::MeasurementScope::Database,
        };
        (portable::unknown(scope), None)
    })
}

#[cfg(test)]
pub(super) fn render(row: &ReplicationObservation) -> culprit_model::replication::ReplicationEntry {
    let (details, session) = describe(row);
    tests::native_entry(row, details, session)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod mysql_tests;
#[cfg(test)]
mod postgres_tests;
