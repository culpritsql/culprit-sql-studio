//! Select and explain observed statement recompilation policy without attributing current pressure.

use culprit_check_kit::{
    Applicability, CheckDecl, Contributed, Decision, Diagnosis, Evidence, MetricEvidence, MetricValue, Scan, Tense,
    Verdict, Wording, Words, evidence::Requirement,
};
use culprit_model::finding::{
    Actionability, Category, Confidence, FindingFacts, QueryRef, Subject, SubjectKind, VerificationBasis,
    WorkloadDependency,
};
use culprit_model::resources::CompilationMemory;
use culprit_model::{CheckId, EngineOwners, Fix, MetricKey, Result, Severity, SourceState, format, key, t};
use culprit_model::{
    i18n::{Message, MessageValue, ReportText},
    message,
};

pub const COMPILATION_SOURCE: &str = "query compilation";
const MAX_POLICY_FINDINGS: usize = 5;

const MIN_RECORDED_COMPILATIONS: u64 = 2;
const MIN_AVERAGE_COMPILE_MICROSECONDS: f64 = 500_000.0;
const MIN_TOTAL_COMPILE_MILLISECONDS: f64 = 5_000.0;

pub fn has_material_compile_cost(count: u64, average_microseconds: f64, total_milliseconds: f64) -> bool {
    count >= MIN_RECORDED_COMPILATIONS
        && average_microseconds >= MIN_AVERAGE_COMPILE_MICROSECONDS
        && total_milliseconds.is_finite()
        && total_milliseconds >= MIN_TOTAL_COMPILE_MILLISECONDS
}

#[derive(Clone, Copy, EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct CompilationCoverage {
    pub source: Option<SourceState>,
    pub clock_regression: bool,
    pub statement_unavailable: bool,
}

impl CompilationCoverage {
    pub(crate) fn source_limitation(source: Option<SourceState>) -> Option<Message> {
        match source {
            None => Some(message!("view.compilation.limit.source_unknown")),
            Some(SourceState::Partial) => Some(message!("view.compilation.limit.source_partial")),
            Some(SourceState::Unavailable | SourceState::NotApplicable) => {
                Some(message!("view.compilation.limit.source_unavailable"))
            }
            Some(SourceState::Collected | SourceState::Empty) => None,
        }
    }

    pub fn limitations(self, explicit_policy: bool) -> Vec<ReportText> {
        let mut limitations = vec![
            ReportText::from(message!("view.compilation.limit.lifetime")),
            ReportText::from(message!("view.compilation.limit.population")),
            if explicit_policy {
                ReportText::from(message!("view.compilation.limit.policy"))
            } else {
                ReportText::from(message!("view.compilation.limit.causes"))
            },
            ReportText::from(message!("check.planning_time.caveat.compile_memory")),
            ReportText::from(message!("view.compilation.limit.admission")),
            ReportText::from(message!("view.compilation.limit.stage_timings")),
        ];
        if self.clock_regression {
            limitations.push(ReportText::from(message!("view.compilation.limit.clock")));
        }
        if self.statement_unavailable {
            limitations.push(ReportText::from(message!("view.compilation.limit.statement")));
        }
        limitations.extend(Self::source_limitation(self.source).map(ReportText::from));
        limitations
    }
}

#[derive(Clone, EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct CompileStage {
    pub average_duration_us: Option<f64>,
    pub last_duration_us: Option<String>,
    pub average_cpu_us: Option<f64>,
    pub last_cpu_us: Option<String>,
}

#[derive(Clone, EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct CompileTimings {
    pub last_duration_us: Option<String>,
    pub binding: CompileStage,
    pub optimization: CompileStage,
}

#[derive(Clone, EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct RecompileReading {
    pub key: String,
    pub compilations: String,
    pub first_compile_at: String,
    pub last_compile_at: String,
    pub average_duration_us: f64,
    pub timings: CompileTimings,
    pub memory: Option<CompilationMemory>,
    pub statement: String,
    pub query_id: Option<String>,
    pub has_comparable_runtime: bool,
}

#[derive(EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct PolicyEvidence {
    pub coverage: CompilationCoverage,
    pub readings: Vec<RecompileReading>,
}

pub struct CompilationPolicyDiagnosis {
    declaration: CheckDecl,
    evidence: Contributed<Option<PolicyEvidence>>,
}

impl CompilationPolicyDiagnosis {
    pub fn bind(evidence: Contributed<Option<PolicyEvidence>>) -> Self {
        let mut declaration =
            CheckDecl::new(CheckId::parse("compilation-policy").expect("declared check ID"), Category::Queries);
        declaration.applicability = Applicability::Where(|owner| owner.id() == crate::ID);
        declaration.requires = &[Requirement::Source(COMPILATION_SOURCE), Requirement::Observed(|_| false)];
        Self { declaration, evidence }
    }
}

pub struct RecordedRecompilation {
    reading: RecompileReading,
    coverage: CompilationCoverage,
    total_milliseconds: f64,
    count: u64,
}

impl Diagnosis for CompilationPolicyDiagnosis {
    type Case<'s> = RecordedRecompilation;

    fn declaration(&self) -> &CheckDecl {
        &self.declaration
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let Some(evidence) = scan.contribution(&self.evidence)? else { return Ok(Vec::new()) };
        let mut cases: Vec<_> = evidence
            .readings
            .iter()
            .filter_map(|row| {
                let count = row.compilations.parse().ok()?;
                let total_milliseconds = row.average_duration_us / 1_000.0 * count as f64;
                (!row.has_comparable_runtime
                    && has_material_compile_cost(count, row.average_duration_us, total_milliseconds))
                .then(|| RecordedRecompilation {
                    reading: row.clone(),
                    coverage: evidence.coverage,
                    total_milliseconds,
                    count,
                })
            })
            .collect();
        cases.sort_by(|left, right| {
            right
                .total_milliseconds
                .total_cmp(&left.total_milliseconds)
                .then_with(|| left.reading.key.cmp(&right.reading.key))
        });
        cases.truncate(MAX_POLICY_FINDINGS);
        Ok(cases.into_iter().map(|case| decision(case, &scan.server().database)).collect())
    }

    fn verdict(&self, _: &RecordedRecompilation) -> Verdict {
        Verdict {
            category: Category::Queries,
            severity: Severity::Low,
            confidence: Confidence::High,
            actionability: Actionability::Information,
        }
    }

    fn word(&self, _: &Wording<'_>, case: &RecordedRecompilation) -> Words {
        words(case)
    }
}

culprit_check_kit::diagnose!(CompilationPolicyDiagnosis);

enum CompilationValue {
    Clock(String),
    Count(String),
    Micros(Option<String>),
    Millis(f64),
    Kibibytes(String),
}

impl CompilationValue {
    fn raw(&self) -> String {
        match self {
            Self::Clock(value) | Self::Count(value) | Self::Kibibytes(value) => value.clone(),
            Self::Micros(value) => value.clone().unwrap_or_default(),
            Self::Millis(value) => value.to_string(),
        }
    }

    fn word(&self) -> Option<String> {
        match self {
            Self::Clock(_) => None,
            Self::Count(value) => Some(format::digits(value.clone())),
            Self::Micros(Some(value)) => Some(t!("common.duration.us", n = format::digits(value.clone()))),
            Self::Micros(None) => Some(t!("view.compilation.timing_unknown")),
            Self::Millis(value) => Some(format::duration(*value)),
            Self::Kibibytes(value) => Some(t!("common.bytes.kib", n = format::digits(value.clone()))),
        }
    }
}

fn metrics(case: &RecordedRecompilation) -> Vec<(&'static str, CompilationValue)> {
    use CompilationValue::*;
    let row = &case.reading;
    let native = &row.timings;
    let mut metrics = vec![
        (key!("view.compilation.metric.count"), Count(row.compilations.clone())),
        (key!("view.compilation.metric.first"), Clock(row.first_compile_at.clone())),
        (key!("view.compilation.metric.last"), Clock(row.last_compile_at.clone())),
        (key!("view.compilation.metric.average_duration"), Micros(Some(row.average_duration_us.to_string()))),
        (key!("view.compilation.metric.last_duration"), Micros(native.last_duration_us.clone())),
        (
            key!("view.compilation.metric.average_bind_duration"),
            Micros(native.binding.average_duration_us.map(|value| value.to_string())),
        ),
        (key!("view.compilation.metric.last_bind_duration"), Micros(native.binding.last_duration_us.clone())),
        (
            key!("view.compilation.metric.average_bind_cpu"),
            Micros(native.binding.average_cpu_us.map(|value| value.to_string())),
        ),
        (key!("view.compilation.metric.last_bind_cpu"), Micros(native.binding.last_cpu_us.clone())),
        (
            key!("view.compilation.metric.average_optimize_duration"),
            Micros(native.optimization.average_duration_us.map(|value| value.to_string())),
        ),
        (key!("view.compilation.metric.last_optimize_duration"), Micros(native.optimization.last_duration_us.clone())),
        (
            key!("view.compilation.metric.average_optimize_cpu"),
            Micros(native.optimization.average_cpu_us.map(|value| value.to_string())),
        ),
        (key!("view.compilation.metric.last_optimize_cpu"), Micros(native.optimization.last_cpu_us.clone())),
        (key!("view.compilation.metric.lifetime_duration"), Millis(case.total_milliseconds)),
    ];
    if let Some(memory) = row.memory {
        metrics.extend(
            [
                (key!("common.metric.compile_memory_average"), memory.average_kb),
                (key!("common.metric.compile_memory_last"), memory.last_kb),
                (key!("common.metric.compile_memory_maximum"), memory.maximum_kb),
            ]
            .into_iter()
            .filter_map(|(key, value)| value.map(|value| (key, Kibibytes(value.to_string())))),
        );
    }
    metrics
}

fn decision(case: RecordedRecompilation, database: &str) -> Decision<RecordedRecompilation> {
    let query = case.reading.query_id.as_ref();
    let (kind, name) = query.map_or((SubjectKind::Database, database), |id| (SubjectKind::Query, id.as_str()));
    Decision {
        subject_key: case.reading.key.clone(),
        subject: Subject { kind, name: name.into() },
        evidence: Evidence {
            metrics: metrics(&case)
                .into_iter()
                .map(|(key, value)| MetricEvidence {
                    key: Some(MetricKey::parse(key).expect("declared check metric")),
                    value: MetricValue::Text(value.raw()),
                })
                .collect(),
            queries: query.into_iter().map(|id| QueryRef { id: id.clone(), plan_node: None, note: None }).collect(),
            verification_basis: VerificationBasis::CounterChange,
            ..Default::default()
        },
        facts: FindingFacts { workload_dependency: Some(WorkloadDependency::Independent), ..Default::default() },
        rate_basis: Default::default(),
        tense: Tense::Historical,
        case,
    }
}

pub(crate) fn compilation_summary(
    count: u64,
    digits: &str,
    recompile_ms: Option<f64>,
    memory_unknown: bool,
) -> Message {
    let mut clauses = vec![match count {
        0 => message!("view.compilation.entry.zero"),
        1 => message!("view.compilation.entry.single"),
        _ => message!("view.compilation.entry.multiple", count = MessageValue::Digits(digits.to_owned())),
    }];
    if let Some(total) = recompile_ms {
        clauses.push(message!("view.compilation.entry.recompile", total = MessageValue::Duration(total)));
    }
    if memory_unknown {
        clauses.push(message!("view.compilation.entry.memory_unknown"));
    }
    Message::paragraph(clauses)
}

fn words(case: &RecordedRecompilation) -> Words {
    let caveats = case.coverage.limitations(true).iter().map(ToString::to_string).collect();
    let row = &case.reading;
    let explanation =
        compilation_summary(case.count, &row.compilations, Some(case.total_milliseconds), row.memory.is_none());
    const TITLE_CHARACTERS: usize = 160;
    let mut statement: String = row.statement.chars().take(TITLE_CHARACTERS).collect();
    if row.statement.chars().count() > TITLE_CHARACTERS {
        statement.push('…');
    }
    let (metric_labels, metric_texts) =
        metrics(case).into_iter().map(|(key, value)| (culprit_model::i18n::t(key, &[]), value.word())).unzip();
    Words {
        title: t!("view.compilation.entry.recompile_title", statement = statement),
        summary: explanation.render(),
        fix: Some(Fix { summary: t!("check.planning_time.fix.recompile_hint"), sql: None, cost: None }),
        verify: vec![t!("view.compilation.verify.recompile")],
        caveats,
        impact_label_key: key!("check.compilation_policy.impact").into(),
        impact_label: t!("check.compilation_policy.impact"),
        metric_labels,
        metric_texts,
        ..Default::default()
    }
}
