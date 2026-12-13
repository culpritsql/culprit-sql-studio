//! A verified historical query capture can feed the existing pure checks without a database provider or credentials.

use crate::evidence::EvidenceCapture;
use crate::evidence::NativeProjection;
use crate::{SNAPSHOT_FORMAT, SnapshotDraft as Snapshot, Workload, collected_analysis::*, source_id};
use culprit_evidence::original_projection::OriginalProjection;
use culprit_model::derived_diagnosis::{
    CollectedAnalysisLimit, CollectedAnalysisLimitation, CollectedQueryInput, CollectedQueryPopulation,
};
use culprit_model::{
    CollectorNote, Environment,
    analysis_provenance::AnalysisOrigin,
    coverage::{SourceOutcome, SourceState},
    locate_error,
    plan::{JsonSizeError, json_size},
};
use culprit_model::{
    MissingCapability, Result, Roster, ServerInfo, derived_diagnosis::runtime::CapturedTotals,
    error_detail::DeliveryProblem,
};

pub mod catalog_findings;
pub mod catalogs;
mod groups;
pub mod native_operations;
mod operational;
mod populations;
pub mod settings;
pub mod statement_counters;
mod validation;
mod waits;
pub use catalog_findings::{
    CatalogProvenance, RetainedCatalogAnalysis, analyze_catalog_originals_in, record_provenance,
    supports_catalog_findings,
};
pub(crate) use operational::analyze_operational_original_registered;
pub use operational::{RetainedOperationalAnalysis, analyze_operational_original_in, supports_operational};
pub(crate) use settings::analyze_settings_original_impl;
pub use settings::{RetainedSettingsAnalysis, settings_read};
#[cfg(test)]
mod tests;
pub mod window;
use crate::retained_synthesis::retained_access::RetainedAccess;
pub use window::analyze_window_with_in;

pub const MAX_RETAINED_ANALYSIS_BYTES: usize = 256 * 1024 * 1024;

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
    validation::warehouse_capture(capture)?;
    let original = capture.verified_original()?;
    let mut analysis = CollectedQueryAnalysis {
        context: culprit_evidence::original_projection::context::from_capture(capture),
        requested_population: population.cloned(),
        analyses: Vec::new(),
    };
    let retained = json_size(&analysis, limit).map_err(output_size_error)?;
    analysis.analyses = analyze_original_with_limit(
        &original,
        population,
        limit - retained,
        &AnalysisPolicy {
            analysis_key: capture.range_id(),
            pipeline,
            origin: culprit_model::analysis_provenance::AnalysisOrigin::ArchivedTelemetry,
            catalogs: &catalogs::CatalogContext::default(),
        },
        roster,
        &mut |_| Ok(()),
    )?;
    Ok(analysis)
}

pub fn analyze_original_with_catalogs_in(
    capture: &dyn OriginalProjection<NativeProjection>,
    analysis_key: &str,
    pipeline: &dyn crate::retained_synthesis::report_parts::ReportPartsBuilder,
    catalogs: &catalogs::CatalogContext,
    roster: &Roster,
) -> Result<Vec<CollectedQueryAnalysisResult>> {
    analyze_original_with_catalogs_impl(capture, analysis_key, pipeline, catalogs, roster, &mut |_| Ok(()))
}

/// Inspect each admitted report before its snapshot is projected away.
pub fn analyze_original_for_findings(
    capture: &dyn OriginalProjection<NativeProjection>,
    analysis_key: &str,
    pipeline: &dyn crate::retained_synthesis::report_parts::ReportPartsBuilder,
    catalogs: &catalogs::CatalogContext,
    roster: &Roster,
    inspect: &mut dyn FnMut(&crate::Report) -> Result<()>,
) -> Result<Vec<CollectedQueryAnalysisResult>> {
    analyze_original_with_catalogs_impl(capture, analysis_key, pipeline, catalogs, roster, inspect)
}

fn analyze_original_with_catalogs_impl(
    capture: &dyn OriginalProjection<NativeProjection>,
    analysis_key: &str,
    pipeline: &dyn crate::retained_synthesis::report_parts::ReportPartsBuilder,
    catalogs: &catalogs::CatalogContext,
    roster: &Roster,
    inspect: &mut dyn FnMut(&crate::Report) -> Result<()>,
) -> Result<Vec<CollectedQueryAnalysisResult>> {
    analyze_original_with_limit(
        capture,
        None,
        MAX_RETAINED_ANALYSIS_BYTES - 2,
        &AnalysisPolicy { analysis_key, pipeline, origin: AnalysisOrigin::RetainedInput, catalogs },
        roster,
        inspect,
    )
}
/// Comparison uses the same empty historical Snapshot owner, with only the admitted settings populated.
pub fn settings_snapshot_in(
    original: &dyn OriginalProjection<NativeProjection>,
    settings: Vec<culprit_model::catalog::Setting>,
    taken_at: &str,
    pipeline: &dyn crate::retained_synthesis::report_parts::ReportPartsBuilder,
    roster: &Roster,
) -> Result<Snapshot> {
    let database = original.source().target.database().ok_or_else(|| locate_error!(invalid()))?.clone();
    let analysis_key = original.original().key()?;
    let catalogs = catalogs::CatalogContext::default();
    let policy = AnalysisPolicy {
        analysis_key: &analysis_key,
        pipeline,
        origin: culprit_model::analysis_provenance::AnalysisOrigin::RetainedInput,
        catalogs: &catalogs,
    };
    let engine = RetainedAccess::resolve(roster, database.engine.clone())?;
    let mut snapshot = snapshot(original, database, None, false, &policy, engine)?;
    snapshot.taken_at = taken_at.into();
    snapshot.settings = settings;
    Ok(snapshot)
}
fn analyze_original_with_limit(
    capture: &dyn OriginalProjection<NativeProjection>,
    population: Option<&culprit_model::identity::NativeIdentity>,
    limit: usize,
    policy: &AnalysisPolicy<'_>,
    roster: &Roster,
    inspect: &mut dyn FnMut(&crate::Report) -> Result<()>,
) -> Result<Vec<CollectedQueryAnalysisResult>> {
    let database = validation::capture(capture)?;
    let selected = populations::PopulationIndex::new(capture, population)?;
    let definitions = validation::Definitions::new(capture)?;
    policy.catalogs.require_primary(capture)?;
    let engine = RetainedAccess::resolve(roster, capture.source().target.engine())?;
    let mut results = Vec::new();
    let mut retained = 0usize;
    for population in selected.selected() {
        let prepared =
            prepare_population(capture, &definitions, population.clone(), selected.rows(population)?, engine)?;
        let result = finish_population(capture, &database, prepared, policy, engine, inspect)?;
        let comma = usize::from(!results.is_empty());
        let remaining = limit
            .checked_sub(retained)
            .and_then(|remaining| remaining.checked_sub(comma))
            .ok_or_else(|| output_size_error(JsonSizeError::LimitExceeded))?;
        let bytes = json_size(&result, remaining).map_err(output_size_error)?;
        retained += comma + bytes;
        results.push(result);
    }
    Ok(results)
}

fn output_size_error(error: JsonSizeError) -> culprit_model::error::Error {
    match error {
        JsonSizeError::LimitExceeded => DeliveryProblem::Capacity
            .error()
            .with_hint(culprit_model::t!("engine.collected_analysis.output_limit_hint")),
        JsonSizeError::Serialization => locate_error!(DeliveryProblem::Integrity.error()),
    }
}

struct PreparedPopulation {
    population: CollectedQueryPopulation,
    totals: Option<CapturedTotals>,
    query_inputs: Vec<CollectedQueryInput>,
    workload: Option<Workload>,
    partial: bool,
    limitations: Vec<CollectedAnalysisLimitation>,
}
fn prepare_population(
    capture: &dyn OriginalProjection<NativeProjection>,
    definitions: &validation::Definitions<'_>,
    population: CollectedQueryPopulation,
    rows: &populations::NativeRows<'_>,
    engine: RetainedAccess<'_>,
) -> Result<PreparedPopulation> {
    let mut limitations = vec![
        limit(None, CollectedAnalysisLimit::MissingCurrentServerMetadata),
        limit(None, CollectedAnalysisLimit::MissingSchema),
        limit(None, CollectedAnalysisLimit::MissingSettings),
        limit(None, CollectedAnalysisLimit::MissingResourceMeasurements),
    ];
    let totals = if population == CollectedQueryPopulation::Unknown {
        None
    } else {
        groups::captured_totals(capture, definitions, rows)?
    };
    let (workload, query_inputs, partial) = if population == CollectedQueryPopulation::Unknown {
        limitations.push(limit(None, CollectedAnalysisLimit::ExecutionPopulationUnknown));
        (None, vec![], true)
    } else {
        let (queries, inputs, partial) =
            groups::project(capture, definitions, &population, rows, engine, &mut limitations)?;
        (workload(capture, &population, totals.as_ref(), queries, &mut limitations)?, inputs, partial)
    };
    let membership_incomplete = capture
        .source()
        .query_history()
        .and_then(|history| history.population_catalog.as_ref())
        .is_some_and(|catalog| !catalog.has_complete_membership());
    Ok(PreparedPopulation {
        population,
        totals,
        query_inputs,
        workload,
        partial: partial || membership_incomplete,
        limitations,
    })
}
fn finish_population(
    capture: &dyn OriginalProjection<NativeProjection>,
    database: &culprit_model::identity::DatabaseIdentity,
    prepared: PreparedPopulation,
    policy: &AnalysisPolicy<'_>,
    engine: RetainedAccess<'_>,
    inspect: &mut dyn FnMut(&crate::Report) -> Result<()>,
) -> Result<CollectedQueryAnalysisResult> {
    let PreparedPopulation { population, totals, query_inputs, workload, partial, mut limitations } = prepared;
    let runtime_totals = totals.as_ref().map(CapturedTotals::report);
    let mut snapshot = snapshot(capture, database.clone(), workload, partial, policy, engine)?;
    policy.catalogs.apply(&mut snapshot);
    if policy.catalogs.settings_complete() {
        limitations.retain(|limitation| limitation.reason != CollectedAnalysisLimit::MissingSettings);
    }
    let report = finish_retained_report(engine.run(policy.pipeline, snapshot)?, policy.origin, &mut limitations);
    inspect(&report)?;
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

fn workload(
    capture: &dyn OriginalProjection<NativeProjection>,
    population: &CollectedQueryPopulation,
    totals: Option<&CapturedTotals>,
    queries: Vec<crate::QueryStat>,
    limitations: &mut Vec<CollectedAnalysisLimitation>,
) -> Result<Option<Workload>> {
    if queries.is_empty() {
        return Ok(None);
    }
    let history = capture.source().query_history().ok_or_else(|| locate_error!(invalid()))?;
    let Some(total) = totals.and_then(CapturedTotals::denominator) else {
        limitations.push(limit(None, CollectedAnalysisLimit::RuntimeDenominatorUnavailable));
        return Ok(None);
    };
    let hours = validation::hours(&history.interval.from, &history.interval.until)?;
    Ok(Some(Workload {
        population: match population {
            CollectedQueryPopulation::Population { identity } => Some(identity.clone()),
            _ => None,
        },
        population_catalog: None,
        source: capture.source().source.clone(),
        kind: None,
        windowed: true,
        log: None,
        window_start: Some(history.interval.from.clone()),
        window_end: Some(history.interval.until.clone()),
        window_hours: Some(hours),
        total_time_ms: total.time_ms,
        total_cpu_ms: total.cpu_ms,
        total_executions: total.executions,
        query_count: total.query_count,
        queries,
        timeline: None,
        untracked_time_ms: None,
        hourly_time_ms: None,
        min_logged_ms: None,
        history_inputs: vec![],
        counter_set: None,
        source_label: None,
    }))
}

fn snapshot(
    capture: &dyn OriginalProjection<NativeProjection>,
    database: culprit_model::identity::DatabaseIdentity,
    workload: Option<Workload>,
    partial: bool,
    policy: &AnalysisPolicy<'_>,
    engine: RetainedAccess<'_>,
) -> Result<Snapshot> {
    let have_plans =
        workload.as_ref().is_some_and(|workload| workload.queries.iter().any(|query| query.plan.is_some()));
    let reason = culprit_model::message!("engine.collected_analysis.not_captured");
    let mut sources = policy
        .pipeline
        .archive_placeholder_sources(engine.owner())
        .iter()
        .map(|source| {
            Ok(SourceOutcome {
                source: culprit_model::SourceId::parse(source)?,
                state: SourceState::Unavailable,
                reason: Some(culprit_model::LocalizedText::new(reason.clone())),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let mut record = |id: &str, partial: bool| -> Result<()> {
        let state = if partial { SourceState::Partial } else { SourceState::Collected };
        let reason = partial.then(|| culprit_model::message!("engine.collected_analysis.partial_workload").into());
        if let Some(source) = sources.iter_mut().find(|source| source.source == id) {
            source.state = state;
            source.reason = reason;
        } else {
            sources.push(SourceOutcome { source: culprit_model::SourceId::parse(id)?, state, reason });
        }
        Ok(())
    };
    if workload.is_some() {
        record(culprit_model::coverage::sources::WORKLOAD, partial)?;
    }
    if let Some(workload) = &workload
        && workload.queries.iter().any(|query| query.waits_coverage.is_some())
    {
        let complete = workload.queries.iter().all(|query| {
            query.waits_coverage.as_ref().is_some_and(|coverage| coverage.complete && coverage.is_valid())
        });
        record(culprit_model::coverage::sources::QUERY_WAITS, !complete)?;
    }
    if have_plans {
        record(culprit_mssql::plan_capture::cache::RETAINED_PLANS_SOURCE, true)?;
    }
    let roster = engine.roster();
    let capabilities = policy.pipeline.required_capabilities(roster);
    let server = ServerInfo {
        engine: database.engine.clone(),
        database: database.database.clone(),
        product: String::new(),
        version: String::new(),
        edition: None,
        cloud: None,
        platform: None,
        database_size_bytes: None,
        started_at: None,
        read_only_session: false,
        capabilities: if have_plans { vec![culprit_model::Capability::QueryPlans] } else { vec![] },
        missing: capabilities
            .into_iter()
            .filter(|capability| !have_plans || *capability != culprit_model::Capability::QueryPlans)
            .map(|capability| MissingCapability::new(capability, reason.clone()))
            .collect(),
    };
    Ok(Snapshot {
        suspect_pages: None,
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
        notes: vec![CollectorNote::recorded("collected-evidence", reason)],
        pressure: None,
        options: None,
        query_families: vec![],
        plan_cache: None,
        tuning: None,
        deadlocks: None,
        constraints: vec![],
        histograms: None,
        escalations_before: None,
        compilations_before: None,
        contention_before: None,
        evictions_before: None,
        sizes_before: None,
        redaction_stamps: None,
        observations: Vec::new(),
        sources,
        identity: Some(database),
    })
}

pub fn limit(record_id: Option<String>, reason: CollectedAnalysisLimit) -> CollectedAnalysisLimitation {
    CollectedAnalysisLimitation::new(record_id, reason)
}

fn finish_retained_report(
    mut report: crate::Report,
    origin: AnalysisOrigin,
    limitations: &mut Vec<CollectedAnalysisLimitation>,
) -> crate::Report {
    if let Some(provenance) = &mut report.provenance {
        provenance.origin = origin;
    }
    apply_executable_fix_policy(&mut report.findings, report.snapshot.workload.as_mut(), limitations);
    report
}

pub fn apply_executable_fix_policy(
    findings: &mut [crate::Finding],
    workload: Option<&mut Workload>,
    limitations: &mut Vec<CollectedAnalysisLimitation>,
) {
    let prerequisites_missing = limitations.iter().any(|limitation| {
        matches!(
            limitation.reason,
            CollectedAnalysisLimit::MissingCurrentServerMetadata
                | CollectedAnalysisLimit::MissingSchema
                | CollectedAnalysisLimit::MissingSettings
        )
    });
    if !prerequisites_missing {
        return;
    }
    // This decision follows missing native prerequisites, not the age or storage location of the input.
    // Preserve the check's plain-language advice and verification while withholding unestablished executable SQL.
    for finding in findings {
        if let Some(fix) = &mut finding.fix
            && fix.sql.take().is_some()
        {
            limitations
                .push(limit(Some(finding.id.to_string()), CollectedAnalysisLimit::ExecutableFixPrerequisitesUnknown));
        }
    }
    for query in workload.into_iter().flat_map(|workload| &mut workload.queries) {
        let mut changed = false;
        for plan in query
            .plan
            .iter_mut()
            .chain(query.plan_history.iter_mut().filter_map(|history| history.captured_plan.as_mut()))
        {
            changed |= culprit_protocol::synthesis_archived_advice::withhold_plan_sql(plan);
        }
        if changed {
            limitations.push(limit(Some(query.id.clone()), CollectedAnalysisLimit::ExecutableFixPrerequisitesUnknown));
        }
    }
}

pub(super) fn invalid() -> culprit_model::error::Error {
    DeliveryProblem::Integrity.error()
}

/// Reuse the same exact native definition join for a developer-facing original query.
pub fn original_query<'a>(
    capture: &'a dyn OriginalProjection<NativeProjection>,
    references: &culprit_model::runtime_measurement::StatementReferences,
) -> Result<Option<&'a crate::telemetry::QueryDefinition>> {
    Ok(validation::Definitions::new(capture)?.join(references)?.query)
}

struct AnalysisPolicy<'a> {
    analysis_key: &'a str,
    pipeline: &'a dyn crate::retained_synthesis::report_parts::ReportPartsBuilder,
    origin: culprit_model::analysis_provenance::AnalysisOrigin,
    catalogs: &'a catalogs::CatalogContext,
}
