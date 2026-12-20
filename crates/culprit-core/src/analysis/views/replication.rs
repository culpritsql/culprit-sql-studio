//! Native replication states are interpreted once, without inventing application ownership or catch-up time.

use crate::NativeReplication;
use crate::telemetry::{
    CollectionDescription, ReplicationFact, ReplicationObservation, ReplicationReadContext, ReplicationSnapshot,
};
use culprit_check_kit::replication::Details;
#[cfg(test)]
use culprit_check_kit::replication::NativeSample;
use culprit_checks::views::replication as portable;
use culprit_model::replication::NativeReplicationSample;
#[cfg(test)]
use culprit_model::replication::ReplicationCondition;
use culprit_model::{EngineId, OwnerVisitor, Result};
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
    let owner = context.native().map(|native| native.target.engine()).or_else(|| single_claimed_source_owner(sources));
    let shared = owner.as_ref().map(<dyn NativeReplication>::for_engine);
    let coverage_limitations = shared.map(|replication| replication.coverage_limitations(sources)).unwrap_or_default();
    // An original read with no shared owner still admits each observation on its own evidence.
    let for_row = |row: &ReplicationObservation| {
        shared.or_else(|| row_owner(row).as_ref().map(<dyn NativeReplication>::for_engine))
    };
    portable::explain(
        read,
        context.into_observation(),
        max_entries,
        coverage_limitations,
        |row| for_row(row).map(|replication| replication.conditions(row)).unwrap_or_default(),
        |row| describe_for(for_row(row), row),
    )
}

fn single_claimed_source_owner(sources: &[culprit_model::StateSourceCoverage]) -> Option<EngineId> {
    let mut single: Option<EngineId> = None;
    for source in sources {
        let claimed = <dyn NativeReplication>::view_owner(&source.source).ok()??;
        if let Some(existing) = &single {
            if *existing != claimed {
                return None;
            }
        } else {
            single = Some(claimed);
        }
    }
    single
}

fn row_owner(row: &ReplicationObservation) -> Option<EngineId> {
    if let Some(owner) = <dyn NativeReplication>::view_owner(&row.source).ok()? {
        return Some(owner);
    }
    let claims = OwnerVisitor::collect(&row.fact).ok()?;
    match claims.owners() {
        [single] => Some(single.clone()),
        _ => None,
    }
}

#[cfg(test)]
pub(super) fn with_sample<T>(
    row: &ReplicationObservation,
    sample: &NativeReplicationSample,
    project: impl FnOnce(&NativeSample<'_>) -> Option<T>,
) -> Option<T> {
    let (native, original) = row.native_sample()?;
    if original != sample {
        return None;
    }
    project(&native)
}

fn describe_for<'a>(
    policy: Option<&dyn NativeReplication>,
    row: &'a ReplicationObservation,
) -> (Details, Option<&'a NativeReplicationSample>) {
    policy.and_then(|replication| replication.describe(row)).unwrap_or_else(|| {
        let scope = match &row.fact {
            ReplicationFact::Native(sample) => sample.measurements.scope,
            ReplicationFact::Engine(_) => culprit_model::MeasurementScope::Database,
        };
        (portable::unknown(scope), None)
    })
}

#[cfg(test)]
pub(super) fn render(row: &ReplicationObservation) -> culprit_model::replication::ReplicationEntry {
    let (details, session) = describe_for(row_owner(row).as_ref().map(<dyn NativeReplication>::for_engine), row);
    tests::native_entry(row, details, session)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod mysql_tests;
#[cfg(test)]
mod postgres_tests;
