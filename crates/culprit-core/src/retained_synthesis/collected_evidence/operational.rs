//! Database-scoped Operational, Cleanup, PlanCacheSummary, WaitCounters, and DeadlockHistory captures feed pure checks without a connection.
use crate::SnapshotDraft as Snapshot;
use crate::evidence::NativeProjection;
mod mssql;
use super::{
    AnalysisOrigin, AnalysisPolicy, CollectedAnalysisLimit, CollectedAnalysisLimitation, OriginalProjection, Result,
    RetainedAccess, Roster, SourceOutcome, SourceState, catalogs, finish_retained_report, invalid, limit, source_id,
};
use crate::{
    CleanupHolder, Deadlock, DeadlockReport, MeasurementScope, OpenTransaction, PlanCacheUse, Pressure, Report,
    TransactionActivity, WaitStat, locate_error, operations::SpaceUsage, telemetry::*,
};
use std::collections::BTreeMap;

pub struct RetainedOperationalAnalysis {
    pub report: Report,
    pub limitations: Vec<CollectedAnalysisLimitation>,
}

pub fn supports_operational(original: &dyn OriginalProjection<NativeProjection>) -> bool {
    original.source().target.database().is_some()
        && (original.source().observation.events().is_some()
            || original.source().observation.snapshot().is_some_and(|snapshot| match snapshot.dataset {
                SnapshotDataset::Operational | SnapshotDataset::Cleanup => true,
                dataset @ SnapshotDataset::Mssql(_) => dataset.retained_projector().is_some(),
                _ => false,
            }))
}

#[cfg(any(test, feature = "test-support"))]
pub fn analyze_operational_original(
    original: &dyn OriginalProjection<NativeProjection>,
    catalogs: &catalogs::CatalogContext,
    pipeline: &dyn crate::retained_synthesis::report_parts::ReportPartsBuilder,
) -> Result<RetainedOperationalAnalysis> {
    let roster = culprit_portable_roster::builtin_roster();
    let owner = roster.require(&original.source().target.engine())?;
    analyze_operational_original_in(original, catalogs, pipeline, &roster, owner)
}

pub fn analyze_operational_original_in(
    original: &dyn OriginalProjection<NativeProjection>,
    catalogs: &catalogs::CatalogContext,
    pipeline: &dyn crate::retained_synthesis::report_parts::ReportPartsBuilder,
    roster: &Roster,
    owner: crate::ResolvedEngine,
) -> Result<RetainedOperationalAnalysis> {
    let meaning = super::native_operations::NativeMeaning::default();
    analyze_operational_original_registered(
        original,
        catalogs,
        pipeline,
        roster,
        owner,
        meaning.for_original(original.source())?,
    )
}

pub(crate) fn analyze_operational_original_registered(
    original: &dyn OriginalProjection<NativeProjection>,
    catalogs: &catalogs::CatalogContext,
    pipeline: &dyn crate::retained_synthesis::report_parts::ReportPartsBuilder,
    roster: &Roster,
    owner: crate::ResolvedEngine,
    meaning: Option<&dyn super::native_operations::OperationalProjection>,
) -> Result<RetainedOperationalAnalysis> {
    let source = original.source();
    let database = source.target.database().ok_or_else(|| locate_error!(invalid()))?.clone();
    if (meaning.is_none() && !supports_operational(original))
        || !source.partition_is_consistent()
        || !original.original().is_valid()
    {
        return Err(locate_error!(invalid()));
    }
    let taken_at = if let Some(header) = source.observation.snapshot() {
        if !header.is_valid() || original.records().len() > header.records as usize {
            return Err(locate_error!(invalid()));
        }
        header.observed_until.clone()
    } else if let Some(events) = source.observation.events() {
        events.observed_at.clone()
    } else {
        return Err(locate_error!(invalid()));
    };
    catalogs.require_primary(original)?;
    let records = || original.records().iter().map(|record| record.row());
    if meaning.is_some() {
        culprit_evidence::original_projection::validate_native_records(source, records())?;
    }
    let engine = RetainedAccess::bind(roster, owner, source.target.engine())?;
    if meaning.is_some() {
        culprit_evidence::original_projection::admit_records_in(source, records(), roster)?;
    }
    let mut limitations = vec![
        limit(None, CollectedAnalysisLimit::MissingCurrentServerMetadata),
        limit(None, CollectedAnalysisLimit::MissingSchema),
        limit(None, CollectedAnalysisLimit::MissingSettings),
        limit(None, CollectedAnalysisLimit::MissingResourceMeasurements),
    ];
    let analysis_key = original.original().key()?;
    let policy = AnalysisPolicy {
        analysis_key: &analysis_key,
        pipeline,
        origin: crate::AnalysisOrigin::RetainedInput,
        catalogs,
    };
    let mut snapshot = super::snapshot(original, database, None, !original.is_read_complete(), &policy, engine)?;
    snapshot.taken_at = taken_at;
    catalogs.apply(&mut snapshot);
    if catalogs.settings_complete() {
        limitations.retain(|limitation| limitation.reason != CollectedAnalysisLimit::MissingSettings);
    }

    let mut contributions = culprit_check_kit::Contributions::default();
    if let Some(projection) = meaning {
        let read = crate::retained_synthesis::original_projection::operational_read(original)?;
        let identity = snapshot.database_identity();
        let id = snapshot.id.clone();
        let taken_at = snapshot.taken_at.clone();
        populate_projection(projection, &read, &mut snapshot, roster)?;
        if snapshot.database_identity() != identity || snapshot.id != id || snapshot.taken_at != taken_at {
            return Err(locate_error!(invalid()));
        }
        contributions = projection.contributions(&read)?;
    } else if let Some(header) = source.observation.snapshot() {
        match header.dataset {
            SnapshotDataset::Operational => populate_operational(original, &mut snapshot)?,
            SnapshotDataset::Cleanup => populate_cleanup(original, &mut snapshot)?,
            dataset @ SnapshotDataset::Mssql(_) => {
                dataset.retained_projector().ok_or_else(|| locate_error!(invalid()))?(original, &mut snapshot, engine)?
            }
            _ => return Err(locate_error!(invalid())),
        }
    } else if let Some(events) = source.observation.events() {
        populate_deadlocks(original, events, &mut snapshot, engine)?;
    } else {
        return Err(locate_error!(invalid()));
    }

    let report = finish_retained_report(
        engine.run_with_contributions(pipeline, snapshot, &contributions)?,
        AnalysisOrigin::RetainedInput,
        &mut limitations,
    );
    Ok(RetainedOperationalAnalysis { report, limitations })
}

fn populate_projection(
    projection: &dyn super::native_operations::OperationalProjection,
    read: &CapturedOperationalRead,
    snapshot: &mut Snapshot,
    roster: &Roster,
) -> Result<()> {
    let header = read.description.observation.snapshot().ok_or_else(|| locate_error!(invalid()))?;
    let mut observed = BTreeMap::new();
    for row in &read.observations {
        *observed.entry(row.source.as_str()).or_insert(0) += 1;
    }
    for coverage in &header.sources {
        let count = observed.remove(coverage.source.as_str()).unwrap_or_default();
        let outcome =
            crate::retained_synthesis::collected_resources::read_outcome(coverage, count, read.read_complete)?;
        if let Some(existing) =
            snapshot.sources.iter_mut().find(|source| crate::coverage::same_source(&source.source, &coverage.source))
        {
            existing.state = outcome.state;
            if outcome.reason.is_some() || matches!(outcome.state, SourceState::Collected | SourceState::Empty) {
                existing.reason = outcome.reason;
            }
        } else {
            snapshot.sources.push(outcome);
        }
    }
    if !observed.is_empty() {
        return Err(locate_error!(invalid()));
    }
    projection.populate(read, snapshot, roster)
}

fn populate_operational(original: &dyn OriginalProjection<NativeProjection>, snapshot: &mut Snapshot) -> Result<()> {
    let read = crate::retained_synthesis::original_projection::operational_read(original)?;
    if read
        .description
        .observation
        .snapshot()
        .is_some_and(|header| header.sources.iter().any(|entry| StorageRead::recognizes(&entry.source)))
    {
        let storage = StorageRead::from_source(&read.description, read.observations.clone(), read.read_complete)?;
        let mut spaces = Vec::new();
        for row in &storage.observations {
            let crate::ObservationBody::OperationalSpace(native) = &row.body else { continue };
            let (Some(total), Some(used)) = (
                native.total_bytes.as_deref().and_then(|v| v.parse::<u64>().ok()),
                native.used_bytes.as_deref().and_then(|v| v.parse::<u64>().ok()),
            ) else {
                continue;
            };
            let limit_bytes = native
                .limit_bytes
                .as_deref()
                .map(str::parse::<u64>)
                .transpose()
                .map_err(|_| locate_error!(invalid()))?
                .map(|v| v as f64);
            let name = match native.kind {
                crate::FileKind::Log => "Transaction log".into(),
                crate::FileKind::Temp => "Tempdb".into(),
                _ => native.database.clone().unwrap_or_else(|| "Data files".into()),
            };
            spaces.push(SpaceUsage {
                origin: Some(StoragePointRef { source: row.source.to_string(), key: row.key.clone() }),
                name,
                name_token: None,
                kind: native.kind,
                scope: native.scope,
                total_bytes: total as f64,
                used_bytes: used as f64,
                parts: Vec::new(),
                growth_enabled: native.growth_enabled,
                limit_bytes,
                reuse_wait: native.reuse_wait.clone(),
            });
        }
        for coverage in &storage.sources {
            set_source_state(snapshot, &coverage.source, coverage.state, original.is_read_complete());
        }
        snapshot.set_spaces(spaces);
        storage.install_retained_storage(snapshot);
    }
    read.apply_retained_posture(original, snapshot);
    Ok(())
}

fn record_posture_collected(snapshot: &mut Snapshot) {
    if let Some(existing) = snapshot.sources.iter_mut().find(|entry| entry.source == crate::POSTURE_SOURCE) {
        existing.state = SourceState::Collected;
        existing.reason = None;
    } else {
        snapshot.sources.push(SourceOutcome {
            source: crate::coverage::SourceId::parse(crate::POSTURE_SOURCE).expect("a valid source identifier"),
            state: SourceState::Collected,
            reason: None,
        });
    }
}

fn populate_cleanup(original: &dyn OriginalProjection<NativeProjection>, snapshot: &mut Snapshot) -> Result<()> {
    let read = crate::retained_synthesis::original_projection::operational_read(original)?;
    for name in [source_id::OPEN_TRANSACTIONS, source_id::VERSION_STORE, source_id::PERSISTENT_VERSION_STORE] {
        if let Some(coverage) = read.source_coverage(name) {
            set_source_state(snapshot, name, coverage.state, original.is_read_complete());
        }
    }
    read.apply_retained_cleanup(snapshot);
    Ok(())
}

fn populate_deadlocks(
    original: &dyn OriginalProjection<NativeProjection>,
    events: &EventHistoryDescription,
    snapshot: &mut Snapshot,
    engine: RetainedAccess<'_>,
) -> Result<()> {
    let from = chrono::DateTime::parse_from_rfc3339(&events.from).map_err(|_| locate_error!(invalid()))?;
    let until = chrono::DateTime::parse_from_rfc3339(&events.until).map_err(|_| locate_error!(invalid()))?;
    let seconds = (until - from).num_seconds();
    if seconds <= 0 {
        return Err(locate_error!(invalid()));
    }
    if events.unavailable_error.is_some() {
        if !original.records().is_empty() {
            return Err(locate_error!(invalid()));
        }
        set_source_state(snapshot, source_id::DEADLOCKS, SourceState::Unavailable, false);
        snapshot.deadlocks = None;
        return Ok(());
    }
    let since_hours = (seconds as f64 / 3600.0).max(1.0 / 3600.0);
    let mut deadlocks = Vec::new();
    for row in original.records() {
        let TelemetryRecord::Deadlock(event) = &row.row().record else { return Err(locate_error!(invalid())) };
        if !event.is_valid() {
            return Err(locate_error!(invalid()));
        }
        let mut graph = Deadlock::new(
            &original.source().source,
            Some(event.at.clone()),
            event.processes.clone(),
            event.resources.clone(),
        );
        let spec = engine.owner().spec();
        crate::deadlock::classify_in(spec, &mut graph);
        crate::deadlock::redact_in(&mut graph, spec);
        deadlocks.push(graph);
    }
    deadlocks.sort_by(|a, b| b.at.cmp(&a.at));
    let state = if deadlocks.is_empty() { SourceState::Empty } else { SourceState::Collected };
    set_source_state(snapshot, source_id::DEADLOCKS, state, original.is_read_complete());
    snapshot.deadlocks = Some(DeadlockReport {
        scope: Some(MeasurementScope::Database),
        deadlocks,
        source: original.source().source.clone(),
        since_hours,
        recent_only: !events.history_complete,
        ..Default::default()
    });
    Ok(())
}

fn set_source_state(snapshot: &mut Snapshot, name: &str, state: SourceState, complete: bool) {
    if let Some(outcome) = snapshot.sources.iter_mut().find(|entry| entry.source == name) {
        outcome.state = if !complete && matches!(state, SourceState::Collected | SourceState::Empty) {
            SourceState::Partial
        } else {
            state
        };
        if matches!(outcome.state, SourceState::Collected | SourceState::Empty) {
            outcome.reason = None;
        }
    }
}
