//! Native replication states are interpreted once, without inventing application ownership or catch-up time.

use crate::telemetry::*;
use culprit_check_kit::replication::{Details, NativeSample, NativeScalar};
use culprit_model::coverage::{SourceOutcome, SourceState};
use culprit_model::replication::{ReplicationCondition, ReplicationEntry};
use culprit_model::{Error, Result, format, locate_error, t};
use culprit_model::{
    coverage::StateSourceCoverage, replication::NativeReplicationSample, runtime_measurement::MeasurementValue,
};
use culprit_mysql_knowledge::replica_view as channel;
use culprit_postgres_knowledge::family::replica_view as streaming;
use culprit_protocol::reports::replication_report::ReplicationReport;

pub(crate) const REPORT_TITLE: culprit_check_kit::sections::SectionTitle =
    culprit_check_kit::sections::SectionTitle::new(culprit_model::catalog_key!("view.replication.title"));

pub(crate) mod support;

pub const MAX_REPLICATION_REPORT_ENTRIES: usize = 256;

pub fn explain(snapshot: &ReplicationSnapshot, read_complete: bool) -> Result<ReplicationReport> {
    explain_bounded(snapshot, read_complete, MAX_REPLICATION_REPORT_ENTRIES)
}

/// Presentation limits do not restrict native-state examination or change the original source/read counts.
pub fn explain_bounded(
    snapshot: &ReplicationSnapshot,
    read_complete: bool,
    max_entries: usize,
) -> Result<ReplicationReport> {
    if !snapshot.is_valid_read(read_complete) {
        return Err(locate_error!(Error::invalid(t!("view.replication.invalid")), "view.replication.read"));
    }
    let mut counts = std::collections::BTreeMap::<&str, usize>::new();
    let mut selected = snapshot
        .observations
        .iter()
        .map(|row| {
            *counts.entry(&row.source).or_default() += 1;
            (conditions(row), row.source.as_str(), row.fact.key(), row)
        })
        .collect::<Vec<_>>();
    let state_rows = selected.iter().filter(|(conditions, ..)| !conditions.is_empty()).count();
    selected.sort_by(|left, right| (left.0.is_empty(), left.1, &left.2).cmp(&(right.0.is_empty(), right.1, &right.2)));
    let max_entries = max_entries.min(MAX_REPLICATION_REPORT_ENTRIES);
    let entries_limited = selected.len() > max_entries;
    let entries = selected
        .into_iter()
        .take(max_entries)
        .map(|(conditions, _, _, row)| {
            let mut entry = render(row);
            entry.conditions = conditions;
            entry
        })
        .collect::<Vec<_>>();
    let sources = snapshot
        .sources
        .iter()
        .map(|source| outcome(source, counts.get(source.source.as_str()).copied().unwrap_or(0), read_complete))
        .collect::<Result<Vec<_>>>()?;
    let mut limitations = vec![
        t!("view.replication.limit.point"),
        t!("view.replication.limit.owner"),
        t!("view.replication.limit.timing"),
        t!("view.replication.limit.topology"),
    ];
    limitations.extend(culprit_mssql::replication::coverage_limitations(&snapshot.sources));
    if snapshot.context.native().is_none() {
        limitations.push(t!("view.replication.limit.collector_clock"));
    } else if snapshot.context.native().is_some_and(|context| !context.has_qualified_local_owner()) {
        limitations.push(t!("view.replication.limit.origin"));
    }
    if !read_complete {
        limitations.push(t!("view.replication.limit.read"));
    }
    if snapshot.sources.iter().any(|source| !source.complete_scope) {
        limitations.push(t!("view.replication.limit.source"));
    }
    if entries_limited {
        limitations.push(t!("view.replication.limit.presentation"));
    }
    Ok(ReplicationReport {
        context: snapshot.context.clone().into_observation(),
        sources,
        read_complete,
        native_rows: snapshot.sources.iter().map(|source| source.records).sum(),
        observed_rows: snapshot.observations.len() as u32,
        state_rows: state_rows as u32,
        presented_rows: entries.len() as u32,
        entries_limited,
        title: REPORT_TITLE.display(),
        summary: t!(
            "view.replication.summary",
            n = snapshot.observations.len(),
            count = format::digits(snapshot.observations.len().to_string()),
            shown = format::digits(entries.len().to_string())
        ),
        limitations,
        entries,
    })
}

fn with_sample<T>(
    row: &ReplicationObservation,
    sample: &NativeReplicationSample,
    project: impl FnOnce(&NativeSample<'_>) -> Option<T>,
) -> Option<T> {
    if !matches!(&row.fact, ReplicationFact::Native(original) if original.as_ref() == sample) {
        return None;
    }
    let counter = |key: &str| {
        let value = sample.measurements.counters.iter().find(|counter| counter.key == key)?;
        Some(match &value.value {
            MeasurementValue::Integer(value) => NativeScalar::Integer(value.as_str()),
            MeasurementValue::Real(value) => NativeScalar::Real(*value),
        })
    };
    project(&NativeSample {
        source: &row.source,
        scope: sample.measurements.scope,
        properties: &sample.measurements.properties,
        counter: &counter,
    })
}

fn native_entry(
    row: &ReplicationObservation,
    details: Details,
    session: Option<&NativeReplicationSample>,
) -> ReplicationEntry {
    let mut entry = support::entry(row, details.scope, details.title, details.explanation);
    entry.conditions = details.conditions;
    entry.fields = details.fields;
    entry.groups = details.groups;
    entry.investigation = details.investigation;
    entry.verify = details.verify;
    entry.session = session.and_then(|sample| sample.session.clone());
    entry.unresolved_session_id = session.and_then(|sample| sample.unresolved_session_id.clone());
    entry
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

pub(super) fn render(row: &ReplicationObservation) -> ReplicationEntry {
    let entry = match &row.fact {
        ReplicationFact::Engine(_) => row.fact.owner_sample().map(|sample| native_entry(row, sample.details(), None)),
        ReplicationFact::Native(sample) => with_sample(row, sample, |native| {
            if let Some(details) = streaming::explain(native) {
                return Some(native_entry(row, details, Some(sample)));
            }
            channel::explain(native, || {
                let condition = crate::telemetry::mysql_purged_gtids_from_observation(row)?;
                Some((condition.explanation(), condition.investigation()))
            })
            .map(|details| native_entry(row, details, None))
        }),
    };
    entry.unwrap_or_else(|| {
        let scope = match &row.fact {
            ReplicationFact::Native(sample) => sample.measurements.scope,
            ReplicationFact::Engine(_) => culprit_model::MeasurementScope::Database,
        };
        support::entry(
            row,
            scope,
            t!("view.replication.unknown.title"),
            culprit_model::message!("view.replication.unknown.detail").into(),
        )
    })
}

fn outcome(source: &StateSourceCoverage, rows: usize, read_complete: bool) -> Result<SourceOutcome> {
    let readable = matches!(source.state, SourceState::Collected | SourceState::Partial | SourceState::Empty);
    let incomplete = readable && (!read_complete || rows != source.records as usize);
    let reason = if incomplete {
        Some(culprit_model::message!("view.replication.limit.read"))
    } else if source.error_code.is_some() {
        Some(culprit_model::message!("view.replication.source_error"))
    } else {
        None
    };
    Ok(SourceOutcome {
        source: source.source_id()?,
        state: if incomplete { SourceState::Partial } else { source.state },
        reason: reason.map(culprit_model::LocalizedText::new),
    })
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod mysql_tests;
#[cfg(test)]
mod postgres_tests;
