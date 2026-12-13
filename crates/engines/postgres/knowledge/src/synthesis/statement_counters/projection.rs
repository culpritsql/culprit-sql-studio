//! A measured PostgreSQL statement population over guarded points and exact SQL definitions.
//! The caller owns receipt validation and binding to its concrete snapshot and report.
use super::{
    MAX_EXACT_COUNT, exact_calls, is_top_level, postgres_sample_metrics,
    window::{CounterPoint, Definition, Definitions, SOURCE, StatementWindows, entry_key},
};
use culprit_model::{
    NativeQueryIdentity, Result, WaitClass, WorkloadKind,
    derived_diagnosis::{CollectedAnalysisLimit, CollectedAnalysisLimitation},
    error_detail::DeliveryProblem,
    locate_error,
    plan::DefinitionPayload,
    time::canonical_time,
    waits::WaitStat,
    workload::{QueryStat, StatementOrigin, Workload},
};
use culprit_protocol::{DiagnosticEvidenceRef, StatementCounterSample, StatementQueryMetrics};

pub struct QueryEvidence<'a> {
    pub id: String,
    pub counter: usize,
    pub definition: Definition<'a>,
    pub earlier: Option<DiagnosticEvidenceRef>,
    pub baseline: Option<DiagnosticEvidenceRef>,
}

pub struct Population<'a> {
    pub workload: Option<Workload>,
    pub limitations: Vec<CollectedAnalysisLimitation>,
    pub partial: bool,
    pub evidence: Vec<QueryEvidence<'a>>,
}

pub fn project_population<'a>(
    primary: CounterPoint<'_>,
    definitions: &Definitions<'a>,
    windows: StatementWindows,
    scoped_id: impl Fn(&NativeQueryIdentity) -> Result<String>,
) -> Result<Population<'a>> {
    if windows.current.as_ref().is_some_and(|window| window.end_point != *primary.context) {
        return Err(locate_error!(DeliveryProblem::Integrity.error()));
    }
    let mut limitations = vec![
        CollectedAnalysisLimitation::new(None, CollectedAnalysisLimit::MissingCurrentServerMetadata),
        CollectedAnalysisLimitation::new(None, CollectedAnalysisLimit::MissingSchema),
        CollectedAnalysisLimitation::new(None, CollectedAnalysisLimit::MissingSettings),
        CollectedAnalysisLimitation::new(None, CollectedAnalysisLimit::MissingResourceMeasurements),
    ];
    let mut partial = false;
    let mut denominator = Some(ApplicationTotals::default());
    let mut queries = Vec::new();
    let mut evidence = Vec::new();

    for row in primary.rows.iter().filter(|row| is_top_level(row.sample)) {
        let key = entry_key(&row.sample.identity);
        let joined = definitions.entries.get(&key);
        if joined.is_some_and(|def| def.origin.excludes_application_work()) {
            continue;
        }
        let (effective_sample, earlier_ref) = match &windows.current {
            Some(window) => {
                let (sample, earlier_ref) =
                    window.samples.get(&key).ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error()))?;
                (sample, earlier_ref.clone())
            }
            None => (row.sample, None),
        };
        let Some(metrics) = StatementQueryMetrics::from_sample(effective_sample)? else {
            limitations.push(CollectedAnalysisLimitation::new(
                row.record_id.clone(),
                StatementQueryMetrics::unavailable_reason(effective_sample),
            ));
            denominator = None;
            partial = true;
            record_definition_gap(&mut limitations, row.record_id.clone(), joined.copied());
            continue;
        };
        let Some(calls) = exact_calls(effective_sample) else {
            limitations.push(CollectedAnalysisLimitation::new(
                row.record_id.clone(),
                CollectedAnalysisLimit::CounterPrecision,
            ));
            denominator = None;
            partial = true;
            continue;
        };
        // An unknown definition can hide the query, but never its measured work.
        denominator = denominator.and_then(|totals| totals.add(calls, metrics.total_time_ms));
        let Some((def, text)) = joined.copied().and_then(application_text) else {
            record_definition_gap(&mut limitations, row.record_id.clone(), joined.copied());
            partial = true;
            continue;
        };
        if calls == 0 {
            continue;
        }
        let id = scoped_id(&effective_sample.identity)?;
        let mut query = build_query_stat(id.clone(), text.to_owned(), metrics, effective_sample)?;
        let baseline_ref = if earlier_ref.is_some() {
            windows.previous.as_ref().map(|window| window.attach_baseline(&key, &mut query)).transpose()?.flatten()
        } else {
            None
        };
        evidence.push(QueryEvidence {
            id,
            counter: row.position,
            definition: def,
            earlier: earlier_ref,
            baseline: baseline_ref,
        });
        queries.push(query);
    }

    let workload = if queries.is_empty() {
        None
    } else if let Some(totals) = denominator.filter(|totals| totals.time_ms > 0.0) {
        let (windowed, window_start, window_end, window_hours) = match &windows.current {
            Some(window) => (true, Some(window.from.clone()), Some(window.until.clone()), Some(window.hours)),
            None => (false, None, Some(canonical_time(&primary.context.observed_until)?), None),
        };
        Some(Workload {
            population: None,
            population_catalog: None,
            source: SOURCE.into(),
            kind: Some(WorkloadKind::StatementStats),
            windowed,
            log: None,
            window_start,
            window_end,
            window_hours,
            total_time_ms: totals.time_ms,
            total_cpu_ms: None,
            total_executions: totals.executions as f64,
            query_count: totals.active_entries as f64,
            queries,
            timeline: None,
            untracked_time_ms: None,
            hourly_time_ms: None,
            min_logged_ms: None,
            history_inputs: vec![],
            counter_set: None,
            source_label: None,
        })
    } else {
        limitations.push(CollectedAnalysisLimitation::new(None, CollectedAnalysisLimit::RuntimeDenominatorUnavailable));
        None
    };

    Ok(Population { workload, limitations, partial, evidence })
}

#[derive(Default)]
struct ApplicationTotals {
    executions: u64,
    time_ms: f64,
    active_entries: usize,
}

impl ApplicationTotals {
    fn add(self, calls: u64, elapsed_ms: f64) -> Option<Self> {
        let executions = self.executions.checked_add(calls).filter(|sum| *sum <= MAX_EXACT_COUNT)?;
        let time_ms = self.time_ms + elapsed_ms;
        time_ms.is_finite().then_some(Self {
            executions,
            time_ms,
            active_entries: self.active_entries + usize::from(calls > 0),
        })
    }
}

fn application_text<'a>(definition: Definition<'a>) -> Option<(Definition<'a>, &'a str)> {
    let DefinitionPayload::Available { text, .. } = definition.sql else {
        return None;
    };
    (definition.origin == StatementOrigin::Application).then_some((definition, text))
}

fn record_definition_gap(
    limitations: &mut Vec<CollectedAnalysisLimitation>,
    record_id: Option<String>,
    def: Option<Definition<'_>>,
) {
    match def {
        None => {
            limitations.push(CollectedAnalysisLimitation::new(
                record_id.clone(),
                CollectedAnalysisLimit::MissingQueryDefinition,
            ));
            limitations
                .push(CollectedAnalysisLimitation::new(record_id, CollectedAnalysisLimit::UnknownStatementOrigin));
        }
        Some(def) => {
            if def.origin == StatementOrigin::Unknown {
                limitations.push(CollectedAnalysisLimitation::new(
                    record_id.clone(),
                    CollectedAnalysisLimit::UnknownStatementOrigin,
                ));
            }
            if !def.sql.is_available() {
                limitations
                    .push(CollectedAnalysisLimitation::new(record_id, CollectedAnalysisLimit::QueryTextUnavailable));
            }
        }
    }
}

fn build_query_stat(
    id: String,
    text: String,
    metrics: StatementQueryMetrics,
    sample: &StatementCounterSample,
) -> Result<QueryStat> {
    let costs = crate::statements::parallel_workers(&sample.totals).map(Into::into);
    let mut query = metrics.into_query(id, text, costs);
    query.native_identity = Some(sample.identity.clone());
    query.temporary_work = sample.temporary_work(SOURCE)?.into_iter().next();
    let pg = postgres_sample_metrics(sample);
    query.physical_reads = pg.physical_reads;
    query.logical_reads = pg.logical_reads;
    if let Some(wait_ms) = pg.io_wait_ms {
        query.waits.push(WaitStat {
            mechanism: None,
            category: Some(WaitClass::Io),
            wait_type: pg.io_wait_type,
            wait_ms: Some(wait_ms),
            tasks: None,
        });
    }
    Ok(query)
}
