//! Database-scoped Operational, Cleanup, PlanCacheSummary, WaitCounters, and DeadlockHistory captures feed pure checks without a connection.

use crate::SnapshotDraft as Snapshot;
use crate::evidence::{NativeProjection, NativeRange};
mod mssql;
use super::{
    AnalysisOrigin, AnalysisPolicy, OriginalProjection, Result, RetainedAccess, Roster, SourceOutcome, SourceState,
    catalogs, finish_retained_report, invalid, limit, source_id,
};
use crate::{Pressure, Report, telemetry::*};
use culprit_evidence::original_projection::finding::OperationalEvidence;
use culprit_model::derived_diagnosis::{CollectedAnalysisLimit, CollectedAnalysisLimitation};
use culprit_model::locate_error;

pub struct RetainedOperationalAnalysis {
    pub report: Report,
    pub limitations: Vec<CollectedAnalysisLimitation>,
    /// Original positions retain the evidence selected while deriving the measured inputs.
    pub(crate) measured: OperationalEvidence,
}

pub fn supports_operational(original: &dyn OriginalProjection<NativeProjection>) -> bool {
    original.source().target.database().is_some()
        && (original.source().observation.events().is_some()
            || original.source().observation.snapshot().is_some_and(|snapshot| match snapshot.dataset {
                SnapshotDataset::Operational | SnapshotDataset::Cleanup => true,
                SnapshotDataset::Native(dataset) => dataset.operational_projection().is_some(),
                _ => false,
            }))
}

pub fn analyze_operational_original_in(
    original: &dyn OriginalProjection<NativeProjection>,
    catalogs: &catalogs::CatalogContext,
    pipeline: &dyn crate::retained_synthesis::report_parts::ReportPartsBuilder,
    roster: &Roster,
    owner: culprit_model::ResolvedEngine,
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
    owner: culprit_model::ResolvedEngine,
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
    culprit_evidence::original_projection::references::verified_range::<NativeRange>(original)?;
    let records = || original.records().iter().map(|record| record.row());
    culprit_evidence::original_projection::validate_native_records(source, records())?;
    let engine = RetainedAccess::bind(roster, owner, source.target.engine())?;
    culprit_evidence::original_projection::admit_records_in(source, records(), roster)?;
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
        origin: culprit_model::analysis_provenance::AnalysisOrigin::RetainedInput,
        catalogs,
    };
    let mut snapshot = super::snapshot(original, database, None, !original.is_read_complete(), &policy, engine)?;
    snapshot.taken_at = taken_at;
    catalogs.apply(&mut snapshot);
    if catalogs.settings_complete() {
        limitations.retain(|limitation| limitation.reason != CollectedAnalysisLimit::MissingSettings);
    }

    let mut contributions = culprit_check_kit::Contributions::default();
    let mut measured = OperationalEvidence::bind(original);
    if let Some(projection) = meaning {
        let read = crate::retained_synthesis::original_projection::operational_read(original)?;
        let identity = snapshot.database_identity();
        let id = snapshot.id.clone();
        let taken_at = snapshot.taken_at.clone();
        let header = read.description.observation.snapshot().ok_or_else(|| locate_error!(invalid()))?;
        culprit_evidence::original_projection::state::record_sources(
            &mut snapshot.sources,
            &header.sources,
            read.observations.iter().map(|row| row.source.as_str()),
            read.read_complete,
        )?;
        projection.populate(&read, &mut snapshot, roster)?;
        if snapshot.database_identity() != identity || snapshot.id != id || snapshot.taken_at != taken_at {
            return Err(locate_error!(invalid()));
        }
        contributions = projection.contributions(&read)?;
    } else if let Some(header) = source.observation.snapshot() {
        match header.dataset {
            SnapshotDataset::Operational => populate_operational(original, &mut snapshot, &mut measured)?,
            SnapshotDataset::Cleanup => populate_cleanup(original, &mut snapshot)?,
            SnapshotDataset::Native(dataset) => dataset
                .operational_projection()
                .ok_or_else(|| locate_error!(invalid()))?(
                original, &mut snapshot, &mut measured
            )?,
            _ => return Err(locate_error!(invalid())),
        }
    } else if source.observation.events().is_some() {
        populate_deadlocks(original, &mut snapshot, engine, &mut measured)?;
    } else {
        return Err(locate_error!(invalid()));
    }

    let report = finish_retained_report(
        engine.run_with_contributions(pipeline, snapshot, &contributions)?,
        AnalysisOrigin::RetainedInput,
        &mut limitations,
    );
    Ok(RetainedOperationalAnalysis { report, limitations, measured })
}

fn populate_operational(
    original: &dyn OriginalProjection<NativeProjection>,
    snapshot: &mut Snapshot,
    measured: &mut OperationalEvidence,
) -> Result<()> {
    let read = crate::retained_synthesis::original_projection::operational_read(original)?;
    if read
        .description
        .observation
        .snapshot()
        .is_some_and(|header| header.sources.iter().any(|entry| StorageRead::recognizes(&entry.source)))
    {
        let storage = StorageRead::from_source(&read.description, read.observations.clone(), read.read_complete)?;
        for coverage in &storage.sources {
            set_source_state(snapshot, &coverage.source, coverage.state, original.is_read_complete());
        }
        mssql::install_retained_storage(storage, snapshot);
    }
    read.apply_retained_posture(original, snapshot, measured)
}

fn record_posture_collected(snapshot: &mut Snapshot) {
    if let Some(existing) =
        snapshot.sources.iter_mut().find(|entry| entry.source == culprit_model::posture::POSTURE_SOURCE)
    {
        existing.state = SourceState::Collected;
        existing.reason = None;
    } else {
        snapshot.sources.push(SourceOutcome {
            source: culprit_model::SourceId::parse(culprit_model::posture::POSTURE_SOURCE)
                .expect("a valid source identifier"),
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
    read.apply_retained_cleanup(snapshot)
}

fn populate_deadlocks(
    original: &dyn OriginalProjection<NativeProjection>,
    snapshot: &mut Snapshot,
    engine: RetainedAccess<'_>,
    measured: &mut OperationalEvidence,
) -> Result<()> {
    let history = crate::deadlock::retained(original.source(), engine.owner())?;
    let events = original.records().iter().map(|row| match &row.row().record {
        TelemetryRecord::Deadlock(event) => Ok(event),
        _ => Err(locate_error!(invalid())),
    });
    let complete = original.is_read_complete();
    snapshot.deadlocks = history.report(events, complete, measured)?;
    let state = match &snapshot.deadlocks {
        None => SourceState::Unavailable,
        Some(report) if report.deadlocks.is_empty() => SourceState::Empty,
        Some(_) => SourceState::Collected,
    };
    set_source_state(snapshot, culprit_model::coverage::sources::DEADLOCKS, state, complete);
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
