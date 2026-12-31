//! Database-scoped Operational, Cleanup, PlanCacheSummary, WaitCounters, Activity, and DeadlockHistory captures feed pure checks without a connection.

use super::{
    AnalysisOrigin, AnalysisPolicy, Result, RetainedAccess, RetainedCoverage, Roster, catalogs, crowds, deadlocks,
    finish_retained_report, invalid,
    own::{Beside, write_limits},
    storage_use::{StorageHistory, StorageUsers},
};
use crate::Report;
use crate::evidence::{NativeProjection, NativeRange};
use culprit_checks::slow_storage::asks_for_statements;
use culprit_evidence::original_projection::analysis::report_limitations;
use culprit_evidence::original_projection::finding::OperationalEvidence;
use culprit_model::derived_diagnosis::CollectedAnalysisLimitation;
use culprit_model::{SourceId, SourceState, locate_error};
use culprit_protocol::{AnalyzedHour, derived_diagnosis::DerivedFindingScope, saved_scan::ScanUse};

pub struct RetainedOperationalAnalysis {
    pub report: Report,
    pub limitations: Vec<CollectedAnalysisLimitation>,
    /// Original positions retain the evidence selected while deriving the measured inputs.
    pub(crate) measured: OperationalEvidence,
    /// For later captures of the same source.
    pub(crate) hours: Vec<AnalyzedHour>,
    /// `None` if no storage was slow, or if no history beside it can say who used it.
    pub(crate) storage_users: Option<StorageUsers>,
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
    analyze_operational_original_registered(original, Beside::default(), catalogs, pipeline, roster, owner)
}

/// What the checks make of a read's answer once it's saved, maybe with a query history beside it. `None` if they don't use
/// this kind.
#[cfg(any(test, feature = "test-support"))]
pub fn analyze_records(
    capture: Records<'_>,
    history: Option<Records<'_>>,
) -> Option<Result<RetainedOperationalAnalysis>> {
    let coverage = Default::default();
    let original = match as_saved(capture, &coverage) {
        Ok(original) if supports_operational(&original) => original,
        Ok(_) => return None,
        Err(error) => return Some(Err(error)),
    };
    let history = match history.map(|history| as_saved(history, &coverage)).transpose() {
        Ok(history) => history,
        Err(error) => return Some(Err(error)),
    };
    let pipeline = crate::analysis::Pipeline::builtin();
    let owner = crate::telemetry::fixture::fixture_engine(original.source().target.engine());
    let (roster, catalogs) = (culprit_portable_roster::builtin_roster(), Default::default());
    let beside = Beside::with_history(history.as_ref());
    Some(analyze_operational_original_registered(&original, beside, &catalogs, &pipeline, &roster, owner))
}

/// What a test holds of one capture.
#[cfg(any(test, feature = "test-support"))]
pub type Records<'a> = (&'a crate::telemetry::CollectionDescription, &'a [crate::telemetry::ExportedRecord]);

#[cfg(any(test, feature = "test-support"))]
fn as_saved<'a>(
    (source, records): Records<'a>,
    coverage: &'a culprit_protocol::ReferenceCoverage,
) -> Result<NativeProjection<'a>> {
    use culprit_evidence::original_projection::{OriginalProjection, OriginalProjectionRecord};
    let read = &source.observation;
    let (collected_from, collected_until) = if let Some(read) = read.snapshot() {
        (read.observed_from.as_str(), read.observed_until.as_str())
    } else if let Some(poll) = read.activity() {
        (poll.at.as_str(), poll.observed_until.as_str())
    } else if let Some(events) = read.events() {
        (events.from.as_str(), events.until.as_str())
    } else if let Some(samples) = read.samples() {
        (samples.from(), samples.until())
    } else {
        let history = source.query_history().ok_or_else(|| locate_error!(invalid()))?;
        (history.interval.from.as_str(), history.interval.until.as_str())
    };
    let mut streams: Vec<_> = source.observation.collection().streams().iter().map(|kind| (*kind, 0)).collect();
    let mut rows = Vec::new();
    for row in records {
        let stream = streams.iter_mut().find(|(kind, _)| *kind == row.record.stream());
        let (_, ordinal) = stream.ok_or_else(|| locate_error!(invalid()))?;
        rows.push(OriginalProjectionRecord::new(row, *ordinal, row.payload_sha256()?));
        *ordinal += 1;
    }
    let of_a_test = || culprit_model::CaptureIdentity {
        observation_id: "an-empty-read".into(),
        revision: Some(culprit_model::CaptureRevision {
            outbox_id: "a-test".into(),
            owner_epoch: "1".into(),
            sequence: "1".into(),
        }),
    };
    let receipt = culprit_protocol::DiagnosticCaptureRef {
        capture: records.first().map_or_else(of_a_test, |row| row.capture.clone()),
        manifest_sha256: culprit_model::plan::digest(source.source.as_bytes()).into(),
        source_scope_id: source.captured_range()?.scope_id,
    };
    Ok(OriginalProjection { source, receipt, rows, coverage, streams, collected_from, collected_until, gaps: &[] })
}

pub(crate) fn analyze_operational_original_registered(
    original: &NativeProjection<'_>,
    beside: Beside<'_>,
    catalogs: &catalogs::CatalogContext,
    pipeline: &dyn crate::retained_synthesis::report_parts::ReportPartsBuilder,
    roster: &Roster,
    owner: culprit_model::Engine,
) -> Result<RetainedOperationalAnalysis> {
    let source = original.source();
    if !supports_operational(original) || !source.partition_is_consistent() || !original.original().is_valid() {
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
    if let Some(header) = source.observation.snapshot() {
        let read = captures.write(header.dataset, original, beside, &mut snapshot, &mut measured)?;
        if let Some(seen) = read.samples {
            hours.extend(seen.pages.into_iter().map(AnalyzedHour::from));
            contributions.sampled_hours = Some(seen.unusual);
        }
        if let Some(logged) = read.logged {
            hours.extend(super::hour_of_log(original, &logged, beside.earlier, super::ranking(pipeline, engine))?);
        }
    } else if source.observation.samples().is_some() {
        let pages = write_limits(original, captures, beside, &mut snapshot, &mut measured)?;
        hours.extend(pages.into_iter().map(AnalyzedHour::from));
    } else if source.observation.activity().is_some() {
        let seen = crowds::read(original, beside, &mut measured)?;
        hours.extend(seen.pages.into_iter().map(AnalyzedHour::from));
        contributions.repeated_waits = Some(seen.new_hours);
        let complete = original.is_read_complete();
        let outcome = SourceState::Collected.recorded_outcome(SourceId::parse(&source.source)?, complete);
        RetainedCoverage::record(&mut snapshot.sources, outcome);
    } else if source.observation.events().is_some() {
        if let Some(seen) = deadlocks::read(original, beside.earlier, engine, &mut snapshot, &mut measured)? {
            hours.extend(seen.pages.into_iter().map(AnalyzedHour::from));
            contributions.repeated_deadlocks = Some(seen.repeated);
        }
    } else {
        return Err(locate_error!(invalid()));
    }

    let slow = snapshot.pressure.as_ref().is_some_and(|pressure| asks_for_statements(&pressure.base));
    let started_at = source.observation.snapshot().and_then(|header| header.server_started_at());
    let history = beside.history_before.filter(|_| slow);
    let history = history.map(|history| StorageHistory::read(history, engine.owner(), started_at.cloned()));
    let history = history.transpose()?.flatten();
    contributions.statements_beside = history.as_ref().map(|history| history.statements.clone());
    contributions.captured = Some(super::captured(source, &snapshot, catalogs, None));
    contributions.earlier_levels = levels;
    let report = finish_retained_report(
        engine.run_with_contributions(pipeline, snapshot, &contributions)?,
        AnalysisOrigin::RetainedInput,
        &mut limitations,
    );
    let storage_users = history.map(|history| history.users(&report.findings)).transpose()?;
    Ok(RetainedOperationalAnalysis { report, limitations, measured, hours, storage_users })
}
