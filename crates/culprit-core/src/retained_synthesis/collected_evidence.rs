//! A verified historical query capture can feed the existing pure checks without a database provider or credentials.

use crate::evidence::EvidenceCapture;
use crate::evidence::{NativeProjection, NativeRange};
use crate::{
    SNAPSHOT_FORMAT, SnapshotDraft as Snapshot, Workload, collected_analysis::*, telemetry::CollectionDescription,
};
use culprit_check_kit::{Contributions, captured::Captured};
use culprit_checks::{ledger, query_ranking::rank_statements};
use culprit_evidence::original_projection::analysis::{
    AnalysisBudget, MAX_RETAINED_ANALYSIS_BYTES, apply_executable_fix_policy, report_limitations,
};
use culprit_evidence::original_projection::coverage::RetainedCoverage;
use culprit_evidence::original_projection::window::{
    history::index::{HistoryInput, QueryHistory},
    scope::QuerySource,
};
use culprit_model::derived_diagnosis::{CollectedAnalysisLimitation, CollectedQueryInput, CollectedQueryPopulation};
use culprit_model::{
    Environment, LocalizedText, SourceId, UtcInstant,
    analysis_provenance::AnalysisOrigin,
    coverage::sources,
    ledger::EarlierPages,
    locate_error,
    workload::{
        family::RecordedInterval,
        share::{RankedStatements, RecognizedStatements, StatementsWithoutText},
    },
};
use culprit_model::{Result, Roster, derived_diagnosis::runtime::CapturedTotals, error_detail::DeliveryProblem};
use culprit_protocol::{
    AnalyzedHour, CollectionTarget, CountedHistory, RecordedHour, derived_diagnosis::DerivedFindingScope,
    saved_scan::LoggedWork, synthesis_catalog::coverage::canonical_sources,
};

pub mod catalog_findings;
pub mod catalogs;
pub(super) mod crowds;
pub(super) mod deadlocks;
mod history;
mod index_reads;
mod operational;
#[cfg_attr(
    not(engine_answers = "every"),
    expect(dead_code, reason = "The generic native adapter has no callers in a host without native engines.")
)]
pub(crate) mod own;
pub mod settings;
pub mod statement_counters;
pub(super) mod storage_use;
pub use catalog_findings::RetainedCatalogAnalysis;
#[cfg(any(test, feature = "test-support"))]
pub use catalog_findings::analyze_catalog_originals_in;
pub use index_reads::other_members;
pub(crate) use operational::analyze_operational_original_registered;
pub use operational::{RetainedOperationalAnalysis, supports_operational};
#[cfg(any(test, feature = "test-support"))]
pub use operational::{analyze_operational_original_in, analyze_records};
pub use own::{
    captures_of, catalog_policy, every_engine, has_slow_files, is_shared, reads_a_history, series_of, server_of,
    shows_kept_plans, supplied,
};
pub use settings::RetainedSettingsAnalysis;
pub use storage_use::counted_before;
#[cfg(test)]
mod tests;
pub mod window;
use crate::retained_synthesis::RetainedAccess;
pub use window::analyze_window_with_in;

/// Analyze one explicitly selected capture. This cannot merge overlapping captures, source epochs or databases.
pub fn analyze_in(
    capture: &EvidenceCapture,
    population: Option<&culprit_model::identity::NativeIdentity>,
    pipeline: &dyn crate::retained_synthesis::report_parts::ReportPartsBuilder,
    roster: &Roster,
) -> Result<CollectedQueryAnalysis> {
    analyze_with_limit_in(capture, population, MAX_RETAINED_ANALYSIS_BYTES, pipeline, roster)
}

pub fn analyze_with_limit_in(
    capture: &EvidenceCapture,
    population: Option<&culprit_model::identity::NativeIdentity>,
    limit: usize,
    pipeline: &dyn crate::retained_synthesis::report_parts::ReportPartsBuilder,
    roster: &Roster,
) -> Result<CollectedQueryAnalysis> {
    culprit_evidence::original_projection::references::validate_capture(capture)?;
    let original = capture.verified_original()?;
    let input = HistoryInput::<NativeRange>::require(&original)?;
    let mut analysis = CollectedQueryAnalysis {
        context: culprit_evidence::original_projection::context::from_capture(capture),
        requested_population: population.cloned(),
        analyses: Vec::new(),
    };
    let budget = AnalysisBudget::for_capture(&analysis, limit)?;
    analysis.analyses = budget.collect(analyze_populations(
        &input.index(population)?,
        AnalysisPolicy {
            analysis_key: capture.range_id(),
            pipeline,
            origin: culprit_model::analysis_provenance::AnalysisOrigin::ArchivedTelemetry,
            catalogs: &catalogs::CatalogContext::default(),
            earlier: None,
        },
        roster,
        |_| Ok(()),
    )?)?;
    Ok(analysis)
}

#[cfg(any(test, feature = "test-support"))]
pub fn analyze_original_with_catalogs_in(
    capture: &NativeProjection<'_>,
    analysis_key: &str,
    pipeline: &dyn crate::retained_synthesis::report_parts::ReportPartsBuilder,
    catalogs: &catalogs::CatalogContext,
    roster: &Roster,
) -> Result<Vec<CollectedQueryAnalysisResult>> {
    analyze_original_for_findings(capture, analysis_key, pipeline, catalogs, roster, &mut |_| Ok(()))
}

/// Inspect each admitted report before its snapshot is projected away.
#[cfg(any(test, feature = "test-support"))]
pub fn analyze_original_for_findings(
    capture: &NativeProjection<'_>,
    analysis_key: &str,
    pipeline: &dyn crate::retained_synthesis::report_parts::ReportPartsBuilder,
    catalogs: &catalogs::CatalogContext,
    roster: &Roster,
    inspect: &mut dyn FnMut(&crate::Report) -> Result<()>,
) -> Result<Vec<CollectedQueryAnalysisResult>> {
    let history = HistoryInput::<NativeRange>::require(capture)?.index(None)?;
    AnalysisBudget::for_populations().collect(analyze_history(
        &history,
        analysis_key,
        pipeline,
        catalogs,
        None,
        roster,
        |checked| inspect(checked.report),
    )?)
}

/// Every link is projected while the exact population's admitted snapshot
/// and its original measurements are still available together.
pub(super) struct CheckedPopulation<'a> {
    pub report: &'a crate::Report,
    pub population: &'a CollectedQueryPopulation,
    pub query_inputs: &'a [CollectedQueryInput],
    pub limitations: &'a [CollectedAnalysisLimitation],
    pub hour: Option<&'a AnalyzedHour>,
}

pub(super) fn analyze_history<'policy>(
    history: &QueryHistory<'_, NativeRange>,
    analysis_key: &'policy str,
    pipeline: &'policy dyn crate::retained_synthesis::report_parts::ReportPartsBuilder,
    catalogs: &'policy catalogs::CatalogContext,
    earlier: Option<&'policy EarlierPages>,
    roster: &Roster,
    inspect: impl FnMut(CheckedPopulation<'_>) -> Result<()>,
) -> Result<impl Iterator<Item = Result<CollectedQueryAnalysisResult>>> {
    let policy: AnalysisPolicy<'policy> =
        AnalysisPolicy { analysis_key, pipeline, origin: AnalysisOrigin::RetainedInput, catalogs, earlier };
    analyze_populations(history, policy, roster, inspect)
}
/// Comparison uses the same empty historical Snapshot owner, with only the admitted settings populated.
pub fn settings_snapshot_in(
    original: &NativeProjection<'_>,
    settings: Vec<culprit_model::catalog::Setting>,
    taken_at: &str,
    pipeline: &dyn crate::retained_synthesis::report_parts::ReportPartsBuilder,
    roster: &Roster,
) -> Result<Snapshot> {
    let target = &original.source().target;
    if target.database().is_none() {
        return Err(locate_error!(invalid()));
    }
    let analysis_key = original.original().key()?;
    let catalogs = catalogs::CatalogContext::default();
    let policy = AnalysisPolicy {
        analysis_key: &analysis_key,
        pipeline,
        origin: culprit_model::analysis_provenance::AnalysisOrigin::RetainedInput,
        catalogs: &catalogs,
        earlier: None,
    };
    let engine = RetainedAccess::resolve(roster, target.engine())?;
    let mut snapshot = snapshot(original, target, None, None, &policy, engine)?;
    snapshot.taken_at = taken_at.into();
    snapshot.settings = settings;
    Ok(snapshot)
}
fn analyze_populations(
    history: &QueryHistory<'_, NativeRange>,
    policy: AnalysisPolicy<'_>,
    roster: &Roster,
    mut inspect: impl FnMut(CheckedPopulation<'_>) -> Result<()>,
) -> Result<impl Iterator<Item = Result<CollectedQueryAnalysisResult>>> {
    let capture = history.original();
    policy.catalogs.require_primary(capture)?;
    let source = history.source();
    let engine = RetainedAccess::resolve(roster, capture.source().target.engine())?;
    let parse = RetainedAccess::plan_parser(roster);
    let rank = ranking(policy.pipeline, engine);
    Ok(history
        .prepare(engine.owner(), move |text| parse(engine.owner(), text), rank)?
        .map(move |prepared| finish_population(capture, source, prepared?, &policy, engine, &mut inspect)))
}

/// The rule that finds the statements behind the work of one interval. `None` if the engine can't say which queries are one
/// statement.
pub(in crate::retained_synthesis) fn ranking(
    pipeline: &dyn crate::retained_synthesis::report_parts::ReportPartsBuilder,
    engine: RetainedAccess<'_>,
) -> impl Fn(RecordedInterval<'_>) -> Option<RecognizedStatements> + use<> {
    let statements = pipeline.recorded_statements(engine.owner());
    move |interval| Some(rank_statements(statements?, interval))
}

type PreparedPopulation = culprit_evidence::original_projection::window::PreparedPopulation<Workload>;

fn finish_population(
    capture: &NativeProjection<'_>,
    source: QuerySource<'_>,
    prepared: PreparedPopulation,
    policy: &AnalysisPolicy<'_>,
    engine: RetainedAccess<'_>,
    inspect: &mut dyn FnMut(CheckedPopulation<'_>) -> Result<()>,
) -> Result<CollectedQueryAnalysisResult> {
    let without_rows = prepared.workload.is_none() && !prepared.nothing_ran(source.history.recording);
    let PreparedPopulation {
        population,
        totals,
        query_inputs,
        mut workload,
        mut ranked,
        without_text,
        partial,
        limitations: observations,
    } = prepared;
    let runtime_totals = totals.as_ref().map(CapturedTotals::report);
    let ranked = ranked_of(workload.as_mut(), ranked.as_mut());
    let mut hour = hour_of(capture, &population, (ranked, without_text.as_ref()), policy.earlier)?;
    let mut plans_of_day = None;
    if let (Some(hour), Some(work)) = (&mut hour, &workload) {
        let ids = source.lasting_ids(&population, &query_inputs)?;
        ledger::keep_plans(&mut hour.page, &work.queries, &ids);
        let of_day = |earlier| ledger::plans_of_day(&hour.page, earlier, &work.queries, &ids);
        plans_of_day = policy.earlier.map(of_day);
    }
    let gap = RetainedCoverage::gap(partial, None);
    let mut snapshot = snapshot(capture, &capture.source().target, workload, gap, policy, engine)?;
    policy.catalogs.apply(&mut snapshot);
    let mut limitations = report_limitations(
        &DerivedFindingScope::QueryHistory { population: population.clone() },
        policy.catalogs.settings_complete(),
    );
    limitations.extend(observations);
    // Somebody who asks about a window of time gets every check. What's published for a capture is about that capture.
    let captured = (policy.origin == AnalysisOrigin::RetainedInput)
        .then(|| captured(capture.source(), &snapshot, policy.catalogs, without_rows.then_some(sources::WORKLOAD)));
    let contributions = Contributions { captured, plans_of_day, ..Contributions::default() };
    let report = engine.run_with_contributions(policy.pipeline, snapshot, &contributions)?;
    let report = finish_retained_report(report, policy.origin, &mut limitations);
    inspect(CheckedPopulation {
        report: &report,
        population: &population,
        query_inputs: &query_inputs,
        limitations: &limitations,
        hour: hour.as_ref(),
    })?;
    Ok(CollectedQueryAnalysisResult {
        runtime_totals,
        population,
        query_inputs,
        workload: report.snapshot.workload,
        findings: report.findings,
        assessments: report.assessments,
        locked: report.locked,
        limitations,
        provenance: report.provenance,
    })
}

/// An interval in which nothing ran has a ranking without a workload.
fn ranked_of<'r>(
    workload: Option<&'r mut Workload>,
    without_workload: Option<&'r mut RankedStatements>,
) -> Option<&'r mut RankedStatements> {
    match workload {
        Some(workload) => workload.contributors.as_mut(),
        None => without_workload,
    }
}

/// What later hours are compared with. It also says of each statement what it did in earlier hours, and which ones needed
/// far more now. `None` if the statements weren't ranked, or if the interval isn't a part of one hour.
fn hour_of(
    capture: &NativeProjection<'_>,
    population: &CollectedQueryPopulation,
    (ranked, without_text): (Option<&mut RankedStatements>, Option<&StatementsWithoutText>),
    earlier: Option<&EarlierPages>,
) -> Result<Option<AnalyzedHour>> {
    let Some(ranked) = ranked else { return Ok(None) };
    let source = capture.source();
    let ([period], Some(recorded)) = (ranked.whole.as_slice(), source.recorded_in(population)) else {
        return Ok(None);
    };
    let Some(scope) = ledger::scope(&source.target.telemetry_id()?, population)? else { return Ok(None) };
    let read = ledger::ReadInterval {
        scope,
        source: recorded.source,
        query_ids: recorded.query_ids,
        recording: recorded.recording,
        ..own::read_of(capture)?
    };
    let Some(mut page) = ledger::page_of(read, ranked, without_text)? else { return Ok(None) };
    let Some(hour) = page.hour.start() else { return Ok(None) };
    let read = UtcInstant::parse(&period.interval.until).map_err(|_| locate_error!(invalid()))?;
    let until = page.hour.end().map_or(read.clone(), |end| read.min(end));
    let mut recorded = RecordedHour::new(population.clone(), hour, until);
    let next = ledger::next_page_of(&page, &period.interval);
    if let Some(earlier) = earlier {
        let ledger::ComparedHour { heavy, finished } = ledger::compare(ranked, &mut page, earlier)?;
        (recorded.heavy, recorded.finished) = (heavy, finished);
    }
    Ok(Some(AnalyzedHour { page, next, recorded: Some(recorded) }))
}

/// The hour that a report with the end of a log belongs to. It counts only what no report before it had. `None` if that is
/// nothing.
fn hour_of_log(
    capture: &NativeProjection<'_>,
    logged: &LoggedWork,
    earlier: Option<&EarlierPages>,
    rank: impl Fn(RecordedInterval<'_>) -> Option<RecognizedStatements>,
) -> Result<Option<AnalyzedHour>> {
    let source = capture.source();
    let Some(CountedHistory { population, .. }) = source.counted_history() else { return Ok(None) };
    let Some((log, _)) = source.logged_parts() else { return Ok(None) };
    let Some(scope) = ledger::scope(&source.target.telemetry_id()?, &population)? else { return Ok(None) };
    let new = ledger::not_read_before(logged, earlier, [&scope, log]);
    let Some(mut found) = new.and_then(rank) else { return Ok(None) };
    hour_of(capture, &population, (Some(&mut found.ranked), found.without_text.as_ref()), earlier)
}

fn snapshot(
    capture: &NativeProjection<'_>,
    target: &CollectionTarget,
    workload: Option<Workload>,
    gap: Option<LocalizedText>,
    policy: &AnalysisPolicy<'_>,
    engine: RetainedAccess<'_>,
) -> Result<Snapshot> {
    let captures = captures_of(&engine.owner().id());
    let RetainedCoverage { server, sources, note } = RetainedCoverage::for_analysis(
        engine.owner().id(),
        target.name(),
        workload.as_ref(),
        gap,
        policy.pipeline.archive_placeholder_sources(engine.owner()),
        crate::own_policies(&engine.owner().id()).sources,
        policy.pipeline.required_capabilities(engine.roster()).into_iter().map(|one| (one, captures.only_live(one))),
    )?;
    Ok(Snapshot {
        format: SNAPSHOT_FORMAT,
        id: policy.analysis_key.into(),
        connection: String::new(),
        // No connection is opened and no environment/session claim is exposed by CollectedQueryAnalysis.
        environment: Environment::Production,
        taken_at: capture.collected_until().into(),
        duration_ms: 0.0,
        server,
        runtime_populations: None,
        workload,
        tables: vec![],
        indexes: vec![],
        columns: vec![],
        foreign_keys: vec![],
        missing_indexes: vec![],
        statistics: vec![],
        waits: vec![],
        resources: vec![],
        settings: vec![],
        notes: vec![note],
        pressure: None,
        options: None,
        query_families: vec![],
        native: None,
        deadlocks: None,
        constraints: vec![],
        histograms: None,
        evictions_before: None,
        sizes_before: None,
        observations: Vec::new(),
        sources,
        closed: vec![],
        identity: target.database().cloned(),
    })
}

/// What the capture brought itself, for the choice of its checks. `beside` are the sources of the catalogs that came with
/// it. `without_rows` is what the capture is about although it brought nothing usable of it, so the checks that need it say
/// that they had nothing. An hour in which nothing ran has no such gap.
fn captured(
    source: &CollectionDescription,
    snapshot: &Snapshot,
    beside: &catalogs::CatalogContext,
    without_rows: Option<&'static str>,
) -> Captured {
    let companions: Vec<_> = beside.sources().collect();
    let read = RetainedCoverage::read(&snapshot.sources).filter(|source| !companions.contains(source)).cloned();
    described(source, read.chain(without_rows.map(SourceId::from_static)))
}

/// The kind of the capture and the sources that its own description names, with those that were `read`.
fn described(source: &CollectionDescription, read: impl IntoIterator<Item = SourceId>) -> Captured {
    let header = source.observation.snapshot();
    let kind = header.map_or(&[][..], |header| canonical_sources(&header.dataset));
    let named = header.into_iter().flat_map(|header| &header.sources);
    let named = named.filter_map(|part| SourceId::parse(&part.source).ok()).chain(read);
    let rules = crate::own_policies(&source.target.engine()).evidence;
    Captured::new(kind, named, rules.plan_cache_source)
}

fn finish_retained_report(
    mut report: crate::Report,
    origin: AnalysisOrigin,
    limitations: &mut Vec<CollectedAnalysisLimitation>,
) -> crate::Report {
    report.provenance.origin = origin;
    apply_executable_fix_policy(
        report.findings.iter_mut().map(|finding| &mut finding.base),
        report.snapshot.workload.as_mut(),
        limitations,
    );
    report
}

pub(super) fn invalid() -> culprit_model::error::Error {
    DeliveryProblem::Integrity.error()
}

struct AnalysisPolicy<'a> {
    analysis_key: &'a str,
    pipeline: &'a dyn crate::retained_synthesis::report_parts::ReportPartsBuilder,
    origin: culprit_model::analysis_provenance::AnalysisOrigin,
    catalogs: &'a catalogs::CatalogContext,
    /// What was read of the hours before. `None` where nobody keeps it.
    earlier: Option<&'a EarlierPages>,
}
