//! Database-scoped Operational, Cleanup, PlanCacheSummary, WaitCounters, and DeadlockHistory captures feed pure checks without a connection.

use super::{
    AnalysisOrigin, AnalysisPolicy, Result, RetainedAccess, Roster, catalogs, finish_retained_report, invalid,
};
use crate::SnapshotDraft as Snapshot;
use crate::evidence::{NativeProjection, NativeRange};
use crate::{Report, telemetry::*};
use culprit_evidence::original_projection::analysis::report_limitations;
use culprit_evidence::original_projection::finding::OperationalEvidence;
use culprit_evidence::original_projection::state::CapturedRows;
use culprit_model::derived_diagnosis::CollectedAnalysisLimitation;
use culprit_model::locate_error;
use culprit_protocol::derived_diagnosis::DerivedFindingScope;

pub struct RetainedOperationalAnalysis {
    pub report: Report,
    pub limitations: Vec<CollectedAnalysisLimitation>,
    /// Original positions retain the evidence selected while deriving the measured inputs.
    pub(crate) measured: OperationalEvidence,
}

pub fn supports_operational(original: &NativeProjection<'_>) -> bool {
    let source = original.source();
    source.target.database().is_some()
        && (source.observation.events().is_some()
            || source.observation.snapshot().is_some_and(|snapshot| match snapshot.dataset {
                SnapshotDataset::Operational | SnapshotDataset::Cleanup => true,
                SnapshotDataset::Native(_) => crate::engines::native_spec_for_id(&source.target.engine())
                    .operational()
                    .saved_captures()
                    .is_some_and(|captures| captures.reads(snapshot.dataset)),
                _ => false,
            }))
}

#[cfg(any(test, feature = "test-support"))]
pub fn analyze_operational_original_in(
    original: &NativeProjection<'_>,
    catalogs: &catalogs::CatalogContext,
    pipeline: &dyn crate::retained_synthesis::report_parts::ReportPartsBuilder,
    roster: &Roster,
    owner: culprit_model::Engine,
) -> Result<RetainedOperationalAnalysis> {
    analyze_operational_original_registered(
        original,
        catalogs,
        pipeline,
        roster,
        owner,
        super::native_operations::declared_meaning(original.source())?,
    )
}

pub(crate) fn analyze_operational_original_registered(
    original: &NativeProjection<'_>,
    catalogs: &catalogs::CatalogContext,
    pipeline: &dyn crate::retained_synthesis::report_parts::ReportPartsBuilder,
    roster: &Roster,
    owner: culprit_model::Engine,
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
    let mut limitations = report_limitations(&DerivedFindingScope::Operational, catalogs.settings_complete());

    let mut contributions = culprit_check_kit::Contributions::default();
    let mut measured = OperationalEvidence::bind(original);
    if let Some(projection) = meaning {
        let verified = CapturedRows::<crate::Observation>::reconstruct(original)?;
        let read = verified.as_read();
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
        projection.populate(read, &mut snapshot, roster)?;
        if snapshot.database_identity() != identity || snapshot.id != id || snapshot.taken_at != taken_at {
            return Err(locate_error!(invalid()));
        }
        contributions = projection.contributions(read)?;
    } else if let Some(header) = source.observation.snapshot() {
        let captures = crate::native_spec(engine.owner()).operational().saved_captures();
        match (captures.filter(|captures| captures.reads(header.dataset)), header.dataset) {
            (Some(captures), dataset) => captures.write(dataset, original, &mut snapshot, &mut measured)?,
            // No check of this engine reads the rows. The capture still has to be whole.
            (None, SnapshotDataset::Operational | SnapshotDataset::Cleanup) => {
                CapturedRows::<crate::Observation>::verified_points(original)?;
            }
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

fn populate_deadlocks(
    original: &NativeProjection<'_>,
    snapshot: &mut Snapshot,
    engine: RetainedAccess<'_>,
    measured: &mut OperationalEvidence,
) -> Result<()> {
    let history = original.source().retained_deadlocks(engine.owner())?;
    let events = original.records().iter().map(|row| match &row.row().record {
        TelemetryRecord::Deadlock(event) => Ok((row.row_ordinal(), event)),
        _ => Err(locate_error!(invalid())),
    });
    let complete = original.is_read_complete();
    snapshot.deadlocks = history.report(events, complete, measured)?;
    let outcome = culprit_evidence::original_projection::deadlocks::History::source_outcome(
        snapshot.deadlocks.as_ref(),
        complete,
    )?;
    super::RetainedCoverage::record(&mut snapshot.sources, outcome);
    Ok(())
}
