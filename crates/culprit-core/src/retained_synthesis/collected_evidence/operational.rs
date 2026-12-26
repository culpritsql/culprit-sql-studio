//! Database-scoped Operational, Cleanup, PlanCacheSummary, WaitCounters, Activity, and DeadlockHistory captures feed pure checks without a connection.

use super::{
    AnalysisOrigin, AnalysisPolicy, Result, RetainedAccess, RetainedCoverage, Roster, catalogs, crowds,
    finish_retained_report, invalid,
    own::{Beside, write_limits},
};
use crate::SnapshotDraft as Snapshot;
use crate::evidence::{NativeProjection, NativeRange};
use crate::{Report, telemetry::*};
use culprit_evidence::original_projection::analysis::report_limitations;
use culprit_evidence::original_projection::finding::OperationalEvidence;
use culprit_evidence::original_projection::state::CapturedRows;
use culprit_model::derived_diagnosis::CollectedAnalysisLimitation;
use culprit_model::{SourceId, SourceState, ledger::HourPage, locate_error};
use culprit_protocol::{derived_diagnosis::DerivedFindingScope, saved_scan::ScanUse};

pub struct RetainedOperationalAnalysis {
    pub report: Report,
    pub limitations: Vec<CollectedAnalysisLimitation>,
    /// Original positions retain the evidence selected while deriving the measured inputs.
    pub(crate) measured: OperationalEvidence,
    /// For later captures of the same source.
    pub(crate) hours: Vec<HourPage>,
}

pub fn supports_operational(original: &NativeProjection<'_>) -> bool {
    let source = original.source();
    match super::own::use_in_scan(source) {
        Some(ScanUse::Read(())) => {
            let read = &source.observation;
            read.snapshot().is_some() || read.samples().is_some() || read.activity().is_some()
        }
        Some(ScanUse::Shared) => source.observation.events().is_some(),
        _ => false,
    }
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
        Beside::default(),
        catalogs,
        pipeline,
        roster,
        owner,
        super::native_operations::declared_meaning(original.source())?,
    )
}

pub(crate) fn analyze_operational_original_registered(
    original: &NativeProjection<'_>,
    beside: Beside<'_>,
    catalogs: &catalogs::CatalogContext,
    pipeline: &dyn crate::retained_synthesis::report_parts::ReportPartsBuilder,
    roster: &Roster,
    owner: culprit_model::Engine,
    meaning: Option<&dyn super::native_operations::OperationalProjection>,
) -> Result<RetainedOperationalAnalysis> {
    let source = original.source();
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
    } else if let Some(samples) = source.observation.samples() {
        if !samples.is_valid() {
            return Err(locate_error!(invalid()));
        }
        samples.observed_at().to_owned()
    } else if let Some(poll) = source.observation.activity() {
        poll.observed_until.clone()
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
        earlier: None,
    };
    let mut snapshot = super::snapshot(original, &source.target, None, None, &policy, engine)?;
    snapshot.taken_at = taken_at;
    catalogs.apply(&mut snapshot);
    let mut limitations = report_limitations(&DerivedFindingScope::Operational, catalogs.settings_complete());

    let whole_server = source.target.shared().cloned();
    let mut contributions = culprit_check_kit::Contributions { whole_server, ..Default::default() };
    let mut measured = OperationalEvidence::bind(original);
    let mut hours = Vec::new();
    let levels = super::own::earlier_levels(original, beside.earlier)?;
    let captures = super::own::captures_of(&engine.owner().id());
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
        if let Some(seen) = captures.write(header.dataset, original, beside, &mut snapshot, &mut measured)? {
            hours = seen.pages;
            contributions.sampled_hours = Some(seen.unusual);
        }
    } else if source.observation.samples().is_some() {
        hours = write_limits(original, captures, beside, &mut snapshot, &mut measured)?;
    } else if source.observation.activity().is_some() {
        let seen = crowds::read(original, beside, &mut measured)?;
        hours = seen.pages;
        contributions.repeated_waits = Some(seen.new_hours);
        let complete = original.is_read_complete();
        let outcome = SourceState::Collected.recorded_outcome(SourceId::parse(&source.source)?, complete);
        RetainedCoverage::record(&mut snapshot.sources, outcome);
    } else if source.observation.events().is_some() {
        populate_deadlocks(original, &mut snapshot, engine, &mut measured)?;
    } else {
        return Err(locate_error!(invalid()));
    }

    contributions.captured = Some(super::captured(source, &snapshot, catalogs, None));
    contributions.earlier_levels = levels;
    let report = finish_retained_report(
        engine.run_with_contributions(pipeline, snapshot, &contributions)?,
        AnalysisOrigin::RetainedInput,
        &mut limitations,
    );
    Ok(RetainedOperationalAnalysis { report, limitations, measured, hours })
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
    RetainedCoverage::record(&mut snapshot.sources, outcome);
    Ok(())
}
