//! Runtime differences describe recorded populations. They cannot establish why execution took a different path.

use std::collections::BTreeSet;

use culprit_check_kit::{
    CheckDecl, Contributed, Decision, Diagnosis, Evidence as CheckEvidence, ImpactEvidence, MetricEvidence,
    MetricValue, Scan, ScoreBasis, Verdict, Wording, Words,
    evidence::{Requirement, complete_workload},
    share_score,
    statement_handle::Handle,
};
use culprit_model::finding::{
    Actionability, Category, Confidence, FindingRuntimeVariation, QueryRef, Subject, SubjectKind,
};
use culprit_model::workload::{
    DistributionPopulation, PlanVariant, QueryStat, RuntimeDistribution, RuntimeQuantile, Workload,
};
use culprit_model::{CheckId, EngineRefusal, Fix, MetricKey, Result, SnapshotBase, Unit, format, key, t};

const MIN_RUNS: f64 = 50.0;
const MIN_PLAN_RUNS: f64 = 10.0;
const MIN_PLAN_SHARE: f64 = 0.01;
const MIN_FACTOR: f64 = 5.0;
const MIN_GAP_MS: f64 = 5.0;
const MIN_TAIL_FACTOR: f64 = 10.0;
const MIN_TAIL_BASE_MS: f64 = 0.05;
const MIN_TAIL_MS: f64 = 200.0;
const MAX_FINDINGS: usize = 6;
pub const MIN_TAIL_RUNS: f64 = 3.0;

#[derive(Debug)]
enum Shape<'a> {
    Plans { faster: &'a PlanVariant, slower: &'a PlanVariant },
    Tail { distribution: &'a RuntimeDistribution, counted: Option<HistogramTail> },
}
#[derive(Debug)]
struct HistogramTail {
    samples: u64,
    slow_samples: u64,
    lower_bound_ms: f64,
}

fn nonnegative(value: f64) -> bool {
    value.is_finite() && value >= 0.0
}
fn valid_statement(query: &QueryStat) -> bool {
    nonnegative(query.executions) && query.executions >= MIN_RUNS && nonnegative(query.total_time_ms)
}
fn valid_plans(query: &QueryStat) -> bool {
    let mut ids = BTreeSet::new();
    query.workload_plans().iter().all(|plan| {
        !plan.id.is_empty()
            && ids.insert(&plan.id)
            && nonnegative(plan.executions)
            && plan.executions <= query.executions
            && nonnegative(plan.mean_time_ms)
            && nonnegative(plan.total_time_ms)
    })
}
fn plans_shape(query: &QueryStat) -> Option<Shape<'_>> {
    if !valid_statement(query) || !valid_plans(query) {
        return None;
    }
    let eligible = || {
        query
            .workload_plans()
            .iter()
            .filter(|plan| plan.executions >= MIN_PLAN_RUNS && plan.executions >= query.executions * MIN_PLAN_SHARE)
    };
    let faster = eligible().min_by(|left, right| left.mean_time_ms.total_cmp(&right.mean_time_ms))?;
    let slower = eligible().max_by(|left, right| left.mean_time_ms.total_cmp(&right.mean_time_ms))?;
    (faster.id != slower.id
        && slower.mean_time_ms >= faster.mean_time_ms * MIN_FACTOR
        && slower.mean_time_ms - faster.mean_time_ms >= MIN_GAP_MS)
        .then_some(Shape::Plans { faster, slower })
}

fn histogram_tail(distribution: &RuntimeDistribution, lower_bound_ms: f64) -> Option<HistogramTail> {
    let samples = distribution.population.sample_count()?;
    let mut slow_samples = 0u64;
    for bucket in &distribution.histogram {
        if bucket.lower.milliseconds()? >= lower_bound_ms {
            slow_samples = slow_samples.checked_add(bucket.samples.get())?;
        }
    }
    (samples as f64 >= MIN_RUNS && slow_samples as f64 >= MIN_TAIL_RUNS).then_some(HistogramTail {
        samples,
        slow_samples,
        lower_bound_ms,
    })
}
fn tail_shape(query: &QueryStat) -> Option<Shape<'_>> {
    if !nonnegative(query.total_time_ms) {
        return None;
    }
    query.spread.as_ref()?.bounded_distributions()?.iter().filter(|observed| observed.is_usable()).find_map(
        |distribution| {
            if distribution.population.sample_count()? < MIN_RUNS as u64 {
                return None;
            }
            let (median_upper, p99_lower) =
                (distribution.p50.as_ref()?.upper_ms()?, distribution.p99.as_ref()?.lower_ms()?);
            let lower_bound_ms = median_upper.max(MIN_TAIL_BASE_MS) * MIN_TAIL_FACTOR;
            if p99_lower < lower_bound_ms || p99_lower < MIN_TAIL_MS {
                return None;
            }
            let counted = if distribution.histogram.is_empty() {
                None
            } else {
                Some(histogram_tail(distribution, lower_bound_ms)?)
            };
            Some(Shape::Tail { distribution, counted })
        },
    )
}

pub struct ParameterSensitive<'s> {
    query: &'s QueryStat,
    shape: Shape<'s>,
    share: f64,
    per_day_ms: Option<f64>,
    score: f64,
    tail_source: TailSource,
    totals: Option<&'s Workload>,
    compilation: Option<CompiledContext>,
    readings: Vec<(&'static str, MetricValue)>,
}

struct CompiledContext {
    plan_id: String,
    parameters: String,
}

#[derive(Clone, Copy)]
enum TailSource {
    NativeCounters,
    SlowLog(Option<f64>),
    Samples,
}

/// The host opens the exact captured plan only when an admitted case needs its compilation context.
type CompilationParameters<'a> = dyn Fn(usize) -> Result<Option<String>> + Send + Sync + 'a;

pub struct ParameterSensitiveDiagnosis<'a> {
    base: &'a SnapshotBase,
    declaration: CheckDecl,
    application_queries: Contributed<Vec<usize>>,
    handle: fn(&QueryStat) -> Handle,
    log_threshold_ms: Option<f64>,
    parameters: Box<CompilationParameters<'a>>,
}

impl<'a> ParameterSensitiveDiagnosis<'a> {
    pub fn bind(
        base: &'a SnapshotBase,
        id: CheckId,
        application_queries: Contributed<Vec<usize>>,
        handle: fn(&QueryStat) -> Handle,
        log_threshold_ms: Option<f64>,
        parameters: impl Fn(usize) -> Result<Option<String>> + Send + Sync + 'a,
    ) -> Self {
        let mut declaration = CheckDecl::new(id, Category::Queries);
        declaration.requires = &[Requirement::Observed(has_runtime_evidence)];
        Self { base, declaration, application_queries, handle, log_threshold_ms, parameters: Box::new(parameters) }
    }
}

impl Diagnosis for ParameterSensitiveDiagnosis<'_> {
    type Case<'s> = ParameterSensitive<'s>;

    fn declaration(&self) -> &CheckDecl {
        &self.declaration
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        if !std::ptr::eq(self.base, scan.base()) {
            return Err(EngineRefusal::InvalidSource.into());
        }
        let positions = scan.contribution(&self.application_queries)?;
        let Some(workload) = scan.base().fields().workload.as_ref() else { return Ok(Vec::new()) };
        let candidates = positions.iter().map(|position| {
            let query = workload.queries.get(*position).ok_or(EngineRefusal::InvalidSource)?;
            Ok((*position, query))
        });
        selected_cases(workload, candidates, self.log_threshold_ms, &self.parameters)?
            .into_iter()
            .map(|case| {
                Ok(Decision {
                    subject_key: case.query.id.clone(),
                    subject: Subject { kind: SubjectKind::Query, name: case.query.id.clone() },
                    evidence: CheckEvidence {
                        impact: ImpactEvidence {
                            score: ScoreBasis::Explicit(case.score),
                            db_time_share: Some(case.share),
                            time_ms_per_day: case.per_day_ms,
                        },
                        metrics: case
                            .readings
                            .iter()
                            .cloned()
                            .map(|(key, value)| Ok(MetricEvidence { key: Some(MetricKey::parse(key)?), value }))
                            .collect::<Result<Vec<_>>>()?,
                        queries: vec![QueryRef { id: case.query.id.clone(), plan_node: None, note: None }],
                        ..Default::default()
                    },
                    facts: culprit_model::FindingFacts {
                        focuses_plan_view: true,
                        runtime_variation: Some(runtime_variation(&case.shape)),
                        ..Default::default()
                    },
                    rate_basis: Default::default(),
                    tense: Default::default(),
                    case,
                })
            })
            .collect()
    }

    fn verdict(&self, _: &Self::Case<'_>) -> Verdict {
        verdict()
    }

    fn word(&self, _: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        words(case, (self.handle)(case.query))
    }
}

culprit_check_kit::diagnose!(ParameterSensitiveDiagnosis<'_>);

fn has_runtime_evidence(scan: &Scan<'_>) -> bool {
    let fields = scan.base().fields();
    let Some(workload) = fields.workload.as_ref() else { return false };
    if !complete_workload(workload, &fields.sources) {
        return false;
    }
    !workload.queries.is_empty()
        && workload.queries.iter().all(|query| {
            query.workload_plans().len() >= 2
                || query.spread.as_ref().and_then(|spread| spread.bounded_distributions()).is_some_and(|observed| {
                    observed.iter().any(|distribution| {
                        distribution.is_usable()
                            && distribution.population.sample_count().is_some_and(|count| count >= MIN_RUNS as u64)
                            && distribution.p50.as_ref().and_then(RuntimeQuantile::upper_ms).is_some()
                            && distribution.p99.as_ref().and_then(RuntimeQuantile::lower_ms).is_some()
                    })
                })
        })
}

fn selected_cases<'s>(
    workload: &'s Workload,
    candidates: impl Iterator<Item = Result<(usize, &'s QueryStat)>>,
    log_threshold_ms: Option<f64>,
    compilation_parameters: impl Fn(usize) -> Result<Option<String>>,
) -> Result<Vec<ParameterSensitive<'s>>> {
    let slow_log = workload.kind() == Some(culprit_model::WorkloadKind::SlowLog);
    let mut cases = Vec::new();
    for candidate in candidates {
        let (position, query) = candidate?;
        let Some(shape) = plans_shape(query).or_else(|| tail_shape(query)) else { continue };
        let share = workload.statement_share(query);
        if !share.is_finite() || share < 0.01 {
            continue;
        }
        let tail_source = match &shape {
            Shape::Tail { distribution, .. }
                if matches!(distribution.population, DistributionPopulation::NativeCounters { .. }) =>
            {
                TailSource::NativeCounters
            }
            _ if slow_log => TailSource::SlowLog(log_threshold_ms),
            _ => TailSource::Samples,
        };
        let compilation = match &shape {
            Shape::Plans { faster, slower } => {
                if let Some(selected) = query.captured_plan_variant()
                    && (selected.id == faster.id || selected.id == slower.id)
                    && selected.compiled.is_none()
                {
                    compilation_parameters(position)?
                        .map(|parameters| CompiledContext { plan_id: selected.id.clone(), parameters })
                } else {
                    None
                }
            }
            Shape::Tail { .. } => None,
        };
        let readings = measurements(query, &shape);
        cases.push(ParameterSensitive {
            query,
            shape,
            tail_source,
            compilation,
            readings,
            share: share.min(1.0),
            per_day_ms: workload.statement_time_per_day(query),
            score: share_score(share),
            totals: workload.scans_of(query).filter(|span| !span.is_recent(query)).map(|_| workload),
        });
    }
    cases.sort_by(|left, right| right.score.total_cmp(&left.score));
    cases.truncate(MAX_FINDINGS);
    Ok(cases)
}

fn verdict() -> Verdict {
    Verdict {
        severity: culprit_model::Severity::Low,
        confidence: Confidence::Medium,
        actionability: Actionability::Information,
        category: Category::Queries,
    }
}

fn runtime_variation(shape: &Shape<'_>) -> FindingRuntimeVariation {
    match shape {
        Shape::Plans { faster, slower } => {
            FindingRuntimeVariation::PlanAverages { faster_plan: faster.id.clone(), slower_plan: slower.id.clone() }
        }
        Shape::Tail { .. } => FindingRuntimeVariation::RuntimeTail,
    }
}

fn compiled_parameter_text<'s>(case: &'s ParameterSensitive<'_>, plan: &'s PlanVariant) -> Option<&'s str> {
    plan.compiled
        .as_deref()
        .or_else(|| {
            case.compilation
                .as_ref()
                .filter(|captured| captured.plan_id == plan.id)
                .map(|captured| captured.parameters.as_str())
        })
        .filter(|text| !text.trim().is_empty())
}

fn tail_source(source: TailSource, distribution: &RuntimeDistribution) -> String {
    match source {
        TailSource::NativeCounters => t!("check.parameter_sensitive.source.native", source = &distribution.source),
        TailSource::SlowLog(Some(milliseconds)) => {
            t!("check.parameter_sensitive.source.log_kept_over", threshold = format::duration(milliseconds))
        }
        TailSource::SlowLog(None) => t!("check.parameter_sensitive.source.log_kept"),
        TailSource::Samples => t!("check.parameter_sensitive.source.samples"),
    }
}

fn exact_tail(distribution: &RuntimeDistribution) -> bool {
    matches!(&distribution.p50, Some(RuntimeQuantile::SampleValue { .. }))
        && matches!(&distribution.p99, Some(RuntimeQuantile::SampleValue { .. }))
}

fn recorded_lock_ms(query: &QueryStat) -> Option<f64> {
    query.spread.as_ref().and_then(|spread| spread.lock_ms).filter(|value| nonnegative(*value) && *value > 0.0)
}

fn measurements(query: &QueryStat, shape: &Shape<'_>) -> Vec<(&'static str, MetricValue)> {
    let number = |key, value, unit| (key, MetricValue::Number { value, unit });
    let mut metrics =
        vec![number(key!("check.parameter_sensitive.metric.recorded_time"), query.total_time_ms, Unit::Ms)];
    match shape {
        Shape::Plans { faster, slower } => metrics.extend([
            number(key!("check.parameter_sensitive.metric.faster_plan"), faster.mean_time_ms, Unit::Ms),
            number(key!("check.parameter_sensitive.metric.slow_plan"), slower.mean_time_ms, Unit::Ms),
            number(key!("check.parameter_sensitive.metric.slower_plan_time"), slower.total_time_ms, Unit::Ms),
            number(key!("check.parameter_sensitive.metric.slower_plan_runs"), slower.executions, Unit::Count),
        ]),
        Shape::Tail { distribution, counted } => {
            let median_ms = distribution.p50.as_ref().and_then(RuntimeQuantile::upper_ms).expect("a measured median");
            let p99_ms = distribution.p99.as_ref().and_then(RuntimeQuantile::upper_ms).expect("a measured p99");
            let exact = exact_tail(distribution);
            metrics.extend([
                number(
                    if exact {
                        key!("check.parameter_sensitive.metric.typical_run")
                    } else {
                        key!("check.parameter_sensitive.metric.median_upper")
                    },
                    median_ms,
                    Unit::Ms,
                ),
                number(
                    if exact {
                        key!("check.parameter_sensitive.metric.p99")
                    } else {
                        key!("check.parameter_sensitive.metric.p99_upper")
                    },
                    p99_ms,
                    Unit::Ms,
                ),
            ]);
            if let Some(counted) = counted {
                metrics.extend([
                    (
                        key!("check.parameter_sensitive.metric.histogram_samples"),
                        if counted.samples <= (1u64 << 53) {
                            MetricValue::Number { value: counted.samples as f64, unit: Unit::Count }
                        } else {
                            MetricValue::Text(counted.samples.to_string())
                        },
                    ),
                    number(
                        key!("check.parameter_sensitive.metric.slow_runs"),
                        counted.slow_samples as f64 / counted.samples as f64,
                        Unit::Ratio,
                    ),
                ]);
            }
            if let Some(ms) = recorded_lock_ms(query) {
                metrics.push(number(key!("check.parameter_sensitive.metric.recorded_locks"), ms, Unit::Ms));
            }
        }
    }
    metrics
}

fn words(case: &ParameterSensitive<'_>, handle: Handle) -> Words {
    let query = case.query;
    let mut words = Words {
        impact_label: t!("check.parameter_sensitive.impact.recorded"),
        metric_labels: case.readings.iter().map(|(key, _)| culprit_model::i18n::t(key, &[])).collect(),
        fix: Some(runtime_variation_fix()),
        verify: vec![
            t!("check.parameter_sensitive.verify.compare"),
            t!(
                "check.parameter_sensitive.verify.rescan",
                queries = t!("ui.common.view.queries"),
                spread = t!("ui.runtime_spread.title")
            ),
        ],
        ..Default::default()
    };
    match &case.shape {
        Shape::Plans { faster, slower } => word_plan_observation(&mut words, case, faster, slower, &handle),
        Shape::Tail { distribution, counted } => {
            word_tail_observation(&mut words, case, distribution, counted.as_ref(), &handle)
        }
    }
    words.caveats.push(t!("check.parameter_sensitive.caveat.alternatives"));
    if query.variant_family.is_some() {
        words.caveats.push(t!("check.parameter_sensitive.caveat.native_routing"));
    }
    if let Some(workload) = case.totals {
        words.caveats.push(t!("check.parameter_sensitive.caveat.population", basis = workload.window_phrase()));
    }
    words
}

fn word_plan_observation(
    words: &mut Words,
    case: &ParameterSensitive<'_>,
    faster: &PlanVariant,
    slower: &PlanVariant,
    handle: &Handle,
) {
    words.title = t!(
        "check.parameter_sensitive.title.plans",
        query = handle.words(),
        fast = format::duration(faster.mean_time_ms),
        slow = format::duration(slower.mean_time_ms)
    );
    words.summary = t!(
        "check.parameter_sensitive.summary.plans",
        fast = &faster.id,
        fast_count = format::count(faster.executions),
        fast_ms = format::duration(faster.mean_time_ms),
        slow = &slower.id,
        slow_count = format::count(slower.executions),
        slow_ms = format::duration(slower.mean_time_ms)
    );
    for plan in [faster, slower] {
        if let Some(context) = compiled_parameter_text(case, plan) {
            words.caveats.push(t!("check.parameter_sensitive.compilation_context", plan = &plan.id, context = context));
        }
    }
    if case.query.workload_plans().iter().any(|plan| plan.is_forced == Some(true)) {
        words.caveats.push(t!("check.parameter_sensitive.caveat.forcing"));
    }
}

fn word_tail_observation(
    words: &mut Words,
    case: &ParameterSensitive<'_>,
    distribution: &RuntimeDistribution,
    counted: Option<&HistogramTail>,
    handle: &Handle,
) {
    let median = distribution.p50.as_ref().expect("the case requires a median");
    let p99 = distribution.p99.as_ref().expect("the case requires a p99");
    let median_ms = median.upper_ms().expect("the case validates durations");
    let p99_ms = p99.upper_ms().expect("the case validates durations");
    let source = tail_source(case.tail_source, distribution);
    if exact_tail(distribution) {
        words.title = t!(
            "check.parameter_sensitive.title.tail_observed",
            query = handle.words(),
            median = format::duration(median_ms),
            p99 = format::duration(p99_ms)
        );
        words.summary = t!(
            "check.parameter_sensitive.summary.tail_observed",
            source = source,
            median = format::duration(median_ms),
            p99 = format::duration(p99_ms)
        );
    } else {
        let lower = format::duration(p99.lower_ms().expect("the case requires a lower bound"));
        words.title = t!(
            "check.parameter_sensitive.title.tail_bounds",
            query = handle.words(),
            median = format::duration(median_ms),
            lower = &lower,
            upper = format::duration(p99_ms)
        );
        words.summary = t!(
            "check.parameter_sensitive.summary.tail_bounds",
            source = source,
            median = format::duration(median_ms),
            lower = lower,
            upper = format::duration(p99_ms)
        );
    }
    if let Some(counted) = counted {
        words.summary.push(' ');
        words.summary.push_str(&t!(
            "check.parameter_sensitive.summary.histogram_samples",
            slow = format::count(counted.slow_samples as f64),
            samples = format::count(counted.samples as f64),
            threshold = format::duration(counted.lower_bound_ms)
        ));
    }
    if matches!(case.tail_source, TailSource::NativeCounters) {
        words.caveats.push(t!("check.parameter_sensitive.caveat.native_population"));
    }
    if recorded_lock_ms(case.query).is_some() {
        words.caveats.push(t!("check.parameter_sensitive.caveat.locks"));
    }
}

/// No cause-specific mutation is authorized by a plan mean, variance or tail alone.
pub fn runtime_variation_fix() -> Fix {
    Fix { summary: t!("check.parameter_sensitive.fix.investigate"), sql: None, cost: None }
}
