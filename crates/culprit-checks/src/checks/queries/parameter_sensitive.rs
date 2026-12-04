//! Recorded plan-population or runtime-distribution differences are investigation evidence, not proof that
//! parameter values selected a plan or that another execution population could use the faster plan.
use crate::evidence::{QueryMeasure, Requirement as Evidence};
use crate::support::*;
use culprit_core::{Finding, PlanVariant, QueryStat, RuntimeDistribution, RuntimeQuantile, SnapshotDraft as Snapshot};
use culprit_model::finding::{Actionability, Category, CheckInfo, Confidence, FindingRuntimeVariation, SubjectKind};
use culprit_model::{Fix, Metric, Unit, format, t};
use std::{collections::BTreeSet, sync::LazyLock};

use culprit_check_kit::{
    CheckDecl, Decision, Diagnosis, Evidence as CheckEvidence, ImpactEvidence, MetricEvidence, MetricValue, Scan,
    ScoreBasis, Verdict, Wording, Words, evidence::Requirement,
};
use culprit_model::{CheckId, MetricKey, Result, Roster, workload::Workload};

const ID: &str = "parameter-sensitive";
static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(CheckId::parse(ID).expect("a valid check id"), Category::Queries);
    declaration.requires = &[Requirement::Observed(has_runtime_evidence)];
    declaration
});

const MIN_RUNS: f64 = 50.0;
const MIN_PLAN_RUNS: f64 = 10.0;
const MIN_PLAN_SHARE: f64 = 0.01;
const MIN_FACTOR: f64 = 5.0;
const MIN_GAP_MS: f64 = 5.0;
const MIN_TAIL_FACTOR: f64 = 10.0;
const MIN_TAIL_BASE_MS: f64 = 0.05;
const MIN_TAIL_MS: f64 = 200.0;
const MAX_FINDINGS: usize = 6;
pub(crate) const MIN_TAIL_RUNS: f64 = 3.0;

pub fn parameter_sensitive_info(engines: culprit_core::CheckEngines<'_>) -> CheckInfo {
    CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.parameter_sensitive.info.title"),
        category: Category::Queries,
        engines: engines.where_supported(|_| true),
        requires: vec![],
        description: t!("check.parameter_sensitive.info.description"),
    }
}
check!(
    ParameterSensitiveCheck: parameter_sensitive_info, select = roster,
    decide = parameter_sensitive_cases_in, policy = plans,
    render = parameter_sensitive_finding,
    case<'s> = ParameterSensitive<'s>,
    evidence = &[Evidence::Query(QueryMeasure::ParameterSpread)],
);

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
            slow_samples = slow_samples.checked_add(bucket.samples.parse::<u64>().ok()?)?;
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
    impact: QueryImpact,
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

pub(crate) struct ParameterSensitiveDiagnosis<'a> {
    pub roster: &'a Roster,
}

impl Diagnosis for ParameterSensitiveDiagnosis<'_> {
    type Case<'s> = ParameterSensitive<'s>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let fields = scan.base().fields();
        let Some(workload) = fields.workload.as_ref() else { return Ok(Vec::new()) };
        let profile = scan.engine().spec();
        let candidates = workload.queries.iter().filter(|query| is_application_query(query, profile));
        let threshold = fields
            .settings
            .iter()
            .find(|setting| setting.name.eq_ignore_ascii_case("long_query_time"))
            .and_then(|setting| threshold_ms(&setting.value));
        selected_cases(workload, candidates, threshold, |query| {
            let Some(plan) = &query.plan else { return Ok(None) };
            self.roster.admit_value(plan).map_err(culprit_model::EngineRefusal::from)?;
            self.roster.require(&plan.engine)?;
            Ok(plan.facts.compiled_parameters.clone())
        })?
        .into_iter()
        .map(|case| {
            Ok(Decision {
                subject_key: case.query.id.clone(),
                subject: subject(SubjectKind::Query, &case.query.id),
                evidence: CheckEvidence {
                    impact: ImpactEvidence {
                        score: ScoreBasis::Explicit(case.score),
                        db_time_share: Some(case.impact.share),
                        time_ms_per_day: case.impact.per_day_ms,
                    },
                    metrics: case
                        .readings
                        .iter()
                        .cloned()
                        .map(|(key, value)| Ok(MetricEvidence { key: Some(MetricKey::parse(key)?), value }))
                        .collect::<Result<Vec<_>>>()?,
                    queries: query_refs(&[case.query]),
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
        words(case)
    }
}

culprit_check_kit::diagnose!(ParameterSensitiveDiagnosis<'_>);

fn has_runtime_evidence(scan: &Scan<'_>) -> bool {
    let fields = scan.base().fields();
    let Some(workload) = fields.workload.as_ref() else { return false };
    let source = culprit_model::coverage::source_outcome(&fields.sources, workload.evidence_source());
    if source.is_some_and(|outcome| {
        matches!(outcome.state, culprit_model::SourceState::Partial | culprit_model::SourceState::Unavailable)
    }) || workload
        .population_catalog
        .as_ref()
        .is_some_and(|catalog| catalog.is_valid() && !catalog.has_complete_membership())
    {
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

fn is_application_query(query: &QueryStat, profile: &culprit_model::Profile) -> bool {
    let relations = profile.unqualified_monitoring_relations();
    !is_monitoring_text(&query.text)
        && (relations.is_empty()
            || query.text.contains('"')
            || !query.text.to_ascii_lowercase().contains("pg_")
            || !culprit_core::sql::tables_in_for_grammar(&query.text, profile.grammar())
                .iter()
                .any(|table| relations.contains(&table.as_str())))
}

fn threshold_ms(value: &str) -> Option<f64> {
    value
        .trim()
        .parse::<f64>()
        .ok()
        .filter(|seconds| nonnegative(*seconds))
        .map(|seconds| seconds * 1000.0)
        .filter(|milliseconds| milliseconds.is_finite())
}

fn selected_cases<'s>(
    workload: &'s Workload,
    candidates: impl Iterator<Item = &'s QueryStat>,
    log_threshold_ms: Option<f64>,
    mut compilation_parameters: impl FnMut(&QueryStat) -> Result<Option<String>>,
) -> Result<Vec<ParameterSensitive<'s>>> {
    let slow_log = workload.kind() == Some(culprit_model::WorkloadKind::SlowLog);
    let mut cases = Vec::new();
    for query in candidates {
        let Some(shape) = plans_shape(query).or_else(|| tail_shape(query)) else { continue };
        let share = workload.statement_share(query);
        if !share.is_finite() || share < 0.01 {
            continue;
        }
        let tail_source = match &shape {
            Shape::Tail { distribution, .. }
                if matches!(distribution.population, culprit_core::DistributionPopulation::NativeCounters { .. }) =>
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
                    compilation_parameters(query)?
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
            impact: QueryImpact { share: share.min(1.0), per_day_ms: workload.statement_time_per_day(query) },
            score: score_for_share(share),
            totals: workload.scans_of(query).filter(|span| !span.is_recent(query)).map(|_| workload),
        });
    }
    cases.sort_by(|left, right| right.score.total_cmp(&left.score));
    cases.truncate(MAX_FINDINGS);
    Ok(cases)
}

fn parameter_sensitive_cases_in<'s>(
    snapshot: &'s Snapshot,
    engine: culprit_core::EngineAccess,
    plans: culprit_core::CheckPlans<'_>,
) -> Vec<ParameterSensitive<'s>> {
    let Some(workload) = &snapshot.workload else { return Vec::new() };
    selected_cases(
        workload,
        app_queries_in(snapshot, engine),
        snapshot.setting("long_query_time").and_then(|setting| threshold_ms(&setting.value)),
        |query| {
            Ok(check_query_plan(query, Some(plans)).and_then(|input| input.wire().facts().compiled_parameters.clone()))
        },
    )
    .expect("legacy parameter evidence projection is infallible")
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
    let mut metrics = vec![number(
        culprit_core::key!("check.parameter_sensitive.metric.recorded_time"),
        query.total_time_ms,
        Unit::Ms,
    )];
    match shape {
        Shape::Plans { faster, slower } => metrics.extend([
            number(culprit_core::key!("check.parameter_sensitive.metric.faster_plan"), faster.mean_time_ms, Unit::Ms),
            number(culprit_core::key!("check.parameter_sensitive.metric.slow_plan"), slower.mean_time_ms, Unit::Ms),
            number(
                culprit_core::key!("check.parameter_sensitive.metric.slower_plan_time"),
                slower.total_time_ms,
                Unit::Ms,
            ),
            number(
                culprit_core::key!("check.parameter_sensitive.metric.slower_plan_runs"),
                slower.executions,
                Unit::Count,
            ),
        ]),
        Shape::Tail { distribution, counted } => {
            let median_ms = distribution.p50.as_ref().and_then(RuntimeQuantile::upper_ms).expect("a measured median");
            let p99_ms = distribution.p99.as_ref().and_then(RuntimeQuantile::upper_ms).expect("a measured p99");
            let exact = exact_tail(distribution);
            metrics.extend([
                number(
                    if exact {
                        culprit_core::key!("check.parameter_sensitive.metric.typical_run")
                    } else {
                        culprit_core::key!("check.parameter_sensitive.metric.median_upper")
                    },
                    median_ms,
                    Unit::Ms,
                ),
                number(
                    if exact {
                        "check.parameter_sensitive.metric.p99"
                    } else {
                        "check.parameter_sensitive.metric.p99_upper"
                    },
                    p99_ms,
                    Unit::Ms,
                ),
            ]);
            if let Some(counted) = counted {
                metrics.extend([
                    (
                        culprit_core::key!("check.parameter_sensitive.metric.histogram_samples"),
                        if counted.samples <= (1u64 << 53) {
                            MetricValue::Number { value: counted.samples as f64, unit: Unit::Count }
                        } else {
                            MetricValue::Text(counted.samples.to_string())
                        },
                    ),
                    number(
                        culprit_core::key!("check.parameter_sensitive.metric.slow_runs"),
                        counted.slow_samples as f64 / counted.samples as f64,
                        Unit::Ratio,
                    ),
                ]);
            }
            if let Some(ms) = recorded_lock_ms(query) {
                metrics.push(number(
                    culprit_core::key!("check.parameter_sensitive.metric.recorded_locks"),
                    ms,
                    Unit::Ms,
                ));
            }
        }
    }
    metrics
}

fn words(case: &ParameterSensitive<'_>) -> Words {
    let query = case.query;
    let mut words = Words {
        impact_label: t!("check.parameter_sensitive.impact.recorded"),
        metric_labels: case.readings.iter().map(|(key, _)| culprit_core::i18n::t(key, &[])).collect(),
        fix: Some(runtime_variation_fix()),
        verify: vec![
            t!("check.parameter_sensitive.verify.compare"),
            t!(
                "check.parameter_sensitive.verify.rescan",
                queries = culprit_core::t!("ui.common.view.queries"),
                spread = culprit_core::t!("ui.runtime_spread.title")
            ),
        ],
        ..Default::default()
    };
    match &case.shape {
        Shape::Plans { faster, slower } => word_plan_observation(&mut words, case, faster, slower),
        Shape::Tail { distribution, counted } => {
            word_tail_observation(&mut words, case, distribution, counted.as_ref())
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

fn word_plan_observation(words: &mut Words, case: &ParameterSensitive<'_>, faster: &PlanVariant, slower: &PlanVariant) {
    words.title = t!(
        "check.parameter_sensitive.title.plans",
        query = query_handle(case.query),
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
) {
    let median = distribution.p50.as_ref().expect("the case requires a median");
    let p99 = distribution.p99.as_ref().expect("the case requires a p99");
    let median_ms = median.upper_ms().expect("the case validates durations");
    let p99_ms = p99.upper_ms().expect("the case validates durations");
    let source = tail_source(case.tail_source, distribution);
    if exact_tail(distribution) {
        words.title = t!(
            "check.parameter_sensitive.title.tail_observed",
            query = query_handle(case.query),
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
            query = query_handle(case.query),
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

// Projects the same decisions and words until the upper pipeline accepts model findings.
fn parameter_sensitive_finding(_: &Snapshot, case: ParameterSensitive<'_>) -> Finding {
    let verdict = verdict();
    let words = words(&case);
    let mut finding = finding(ID, &case.query.id, verdict.category, subject(SubjectKind::Query, &case.query.id));
    finding.facts.focuses_plan_view = true;
    finding.facts.runtime_variation = Some(runtime_variation(&case.shape));
    finding.severity = verdict.severity;
    finding.actionability = verdict.actionability;
    finding.confidence = verdict.confidence;
    finding.impact.score = case.score;
    finding.impact.db_time_share = Some(case.impact.share);
    finding.impact.time_ms_per_day = case.impact.per_day_ms;
    finding.impact.set_label(words.impact_label);
    finding.title = words.title;
    finding.summary = words.summary;
    finding.metrics = case
        .readings
        .iter()
        .cloned()
        .zip(words.metric_labels)
        .map(|((key, value), label)| {
            match value {
                MetricValue::Number { value, unit } => Metric::new(label, value, unit),
                MetricValue::Text(text) => Metric::text(label, text),
            }
            .keyed(key)
        })
        .collect();
    finding.caveats = words.caveats;
    finding.fix = words.fix;
    finding.queries = query_refs(&[case.query]);
    finding.verify = words.verify;
    finding
}

/// No cause-specific mutation is authorized by a plan mean, variance or tail alone.
pub(crate) fn runtime_variation_fix() -> Fix {
    Fix { summary: t!("check.parameter_sensitive.fix.investigate"), sql: None, cost: None }
}

#[cfg(test)]
mod tests;
