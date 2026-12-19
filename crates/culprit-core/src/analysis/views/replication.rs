//! Native replication states are interpreted once, without inventing application ownership or catch-up time.

use crate::telemetry::{
    CollectionDescription, ReplicationFact, ReplicationObservation, ReplicationReadContext, ReplicationSnapshot,
};
use culprit_check_kit::replication::{Details, NativeSample};
use culprit_checks::views::replication as portable;
use culprit_model::replication::{NativeReplicationSample, ReplicationCondition};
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
    let target_owner = context.native().map(|native| native.target.engine());
    let coverage_owner = target_owner.clone().or_else(|| single_claimed_source_owner(sources));
    let coverage_limitations = coverage_owner
        .as_ref()
        .map(|engine| crate::engines::native_spec_for_id(engine).replication_coverage_limitations(sources))
        .unwrap_or_default();
    portable::explain(
        read,
        context.into_observation(),
        max_entries,
        coverage_limitations,
        |row| conditions_for(target_owner.as_ref(), row),
        |row| describe_for(target_owner.as_ref(), row),
    )
}

fn single_claimed_source_owner(sources: &[culprit_model::StateSourceCoverage]) -> Option<EngineId> {
    let mut single: Option<EngineId> = None;
    for source in sources {
        let claimed = <dyn crate::NativeEngineSpec>::claimed_replication_view_owner(&source.source).ok()??;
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

fn row_owner(target_owner: Option<&EngineId>, row: &ReplicationObservation) -> Option<EngineId> {
    if let Some(owner) = target_owner {
        return Some(owner.clone());
    }
    if let Some(owner) = <dyn crate::NativeEngineSpec>::claimed_replication_view_owner(&row.source).ok()? {
        return Some(owner);
    }
    let claims = OwnerVisitor::collect(&row.fact).ok()?;
    match claims.owners() {
        [single] => Some(single.clone()),
        _ => None,
    }
}

pub(crate) fn with_native_sample<'a, T>(
    row: &'a ReplicationObservation,
    project: impl FnOnce(&NativeSample<'a>) -> Option<T>,
) -> Option<(T, &'a NativeReplicationSample)> {
    let ReplicationFact::Native(sample) = &row.fact else { return None };
    let value = project(&NativeSample { source: &row.source, measurements: &sample.measurements })?;
    Some((value, sample.as_ref()))
}

#[cfg(test)]
pub(super) fn with_sample<T>(
    row: &ReplicationObservation,
    sample: &NativeReplicationSample,
    project: impl FnOnce(&NativeSample<'_>) -> Option<T>,
) -> Option<T> {
    if !matches!(&row.fact, ReplicationFact::Native(original) if original.as_ref() == sample) {
        return None;
    }
    project(&NativeSample { source: &row.source, measurements: &sample.measurements })
}

fn conditions_for(target_owner: Option<&EngineId>, row: &ReplicationObservation) -> Vec<ReplicationCondition> {
    let mut out = Vec::new();
    if let Some(engine) = row_owner(target_owner, row) {
        crate::engines::native_spec_for_id(&engine).replication_conditions(row, &mut out);
    }
    out
}

fn describe_for<'a>(
    target_owner: Option<&EngineId>,
    row: &'a ReplicationObservation,
) -> (Details, Option<&'a NativeReplicationSample>) {
    let mut out = None;
    if let Some(engine) = row_owner(target_owner, row) {
        crate::engines::native_spec_for_id(&engine).describe_replication_sample(row, &mut out);
    }
    out.unwrap_or_else(|| {
        let scope = match &row.fact {
            ReplicationFact::Native(sample) => sample.measurements.scope,
            ReplicationFact::Engine(_) => culprit_model::MeasurementScope::Database,
        };
        (portable::unknown(scope), None)
    })
}

#[cfg(test)]
pub(super) fn render(row: &ReplicationObservation) -> culprit_model::replication::ReplicationEntry {
    let (details, session) = describe_for(None, row);
    tests::native_entry(row, details, session)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod mysql_tests;
#[cfg(test)]
mod postgres_tests;
