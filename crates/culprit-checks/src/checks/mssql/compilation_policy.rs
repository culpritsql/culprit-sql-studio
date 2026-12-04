//! Exact retained compilation work and an explicit statement directive establish a policy to test, not live pressure.
use std::sync::LazyLock;

use super::kit;
use crate::checks::pressure::*;
use crate::{evidence::Requirement as Evidence, views::compilation};
use culprit_check_kit::{CheckDecl, Decision, Verdict, Words, evidence::Requirement};
use culprit_core::source_id;
use culprit_model::finding::{Actionability, VerificationBasis, WorkloadDependency};

const MAX_POLICY_FINDINGS: usize = 5;

const ID: &str = "compilation-policy";
static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    kit::declaration(
        ID,
        Category::Queries,
        &[],
        &[Requirement::Source(source_id::QUERY_COMPILATION), Requirement::Observed(|_| false)],
    )
});

kit::native_diagnosis!(
    CompilationPolicyCheck, case<'native> = RecordedRecompilation<'native>, declaration = DECLARATION,
    decide = |input| recorded_recompilations(input.snapshot, input.access).into_iter()
        .map(|case| decision(case, &input.snapshot.server.database)).collect(),
    verdict = verdict, word = words,
);

pub fn compilation_policy_info() -> CheckInfo {
    CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.compilation_policy.info.title"),
        category: Category::Queries,
        engines: vec![culprit_core::engine_ids::MSSQL],
        requires: vec![],
        description: t!("check.compilation_policy.info.description"),
    }
}

check!(
    CompilationPolicyCheck: compilation_policy_info,
    decide = recorded_recompilations, policy = admitted,
    render = compilation_policy_finding,
    case<'s> = RecordedRecompilation<'s>,
    evidence = &[Evidence::Source(source_id::QUERY_COMPILATION), Evidence::Incomplete(key!("evidence.compilation_policy_historical"))],
);

pub struct RecordedRecompilation<'s> {
    compilation: compilation::QueryCompilation<'s>,
    total_milliseconds: f64,
    count: u64,
    statement: &'s str,
    first_compile_at: String,
    read: &'s culprit_core::telemetry::CompilationSnapshot,
    source: Option<&'s culprit_core::SourceOutcome>,
    query: Option<&'s QueryStat>,
}

fn recorded_recompilations(snapshot: &Snapshot, access: culprit_core::EngineAccess) -> Vec<RecordedRecompilation<'_>> {
    let Some(compilation::CapturedCompilations { read, source, cases }) =
        compilation::CapturedCompilations::from_snapshot(snapshot, access)
    else {
        return Vec::new();
    };
    let mut cases = cases
        .into_iter()
        .filter_map(|compilation| {
            let recompilation = compilation.recompile.as_ref()?;
            let total_milliseconds = recompilation.total_milliseconds;
            let statement = recompilation.statement;
            let first_compile_at = compilation.native.first_compile_at().ok()?;
            let count = compilation.native.compilations.parse().ok()?;
            let query = compilation::workload_query(snapshot, read, compilation.native);
            if query.is_some_and(|query| crate::signals::comparable_planning_time(query).is_some()) {
                return None;
            }
            Some(RecordedRecompilation {
                compilation,
                total_milliseconds,
                count,
                statement,
                first_compile_at,
                read,
                source,
                query,
            })
        })
        .collect::<Vec<_>>();
    cases.sort_by(|left, right| {
        right
            .total_milliseconds
            .total_cmp(&left.total_milliseconds)
            .then_with(|| left.compilation.observation.key.cmp(&right.compilation.observation.key))
    });
    cases.truncate(MAX_POLICY_FINDINGS);
    cases
}

fn verdict(_: &RecordedRecompilation<'_>) -> Verdict {
    Verdict {
        actionability: Actionability::Information,
        ..kit::verdict(Category::Queries, Severity::Low, Confidence::High)
    }
}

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

fn metrics(case: &RecordedRecompilation<'_>) -> Vec<(&'static str, CompilationValue)> {
    use CompilationValue::*;
    let row = case.compilation.native;
    let native = &row.timings;
    let mut metrics = vec![
        (key!("view.compilation.metric.count"), Count(row.compilations.clone())),
        (key!("view.compilation.metric.first"), Clock(case.first_compile_at.clone())),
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

fn decision<'s>(case: RecordedRecompilation<'s>, database: &str) -> Decision<RecordedRecompilation<'s>> {
    let (kind, name) =
        case.query.map_or((SubjectKind::Database, database), |query| (SubjectKind::Query, &query.id[..]));
    let key = case.compilation.observation.key.clone();
    let mut decided = kit::decision(case, key, kind, name);
    decided.evidence.metrics =
        metrics(&decided.case).into_iter().map(|(key, value)| kit::text_metric(key, value.raw())).collect();
    if let Some(query) = decided.case.query {
        decided.evidence.queries = query_refs(&[query]);
    }
    decided.facts.workload_dependency = Some(WorkloadDependency::Independent);
    decided.evidence.verification_basis = VerificationBasis::CounterChange;
    decided.tense = culprit_check_kit::Tense::Historical;
    decided
}

fn words(case: &RecordedRecompilation<'_>) -> Words {
    let rows = case.read.observations.iter().collect::<Vec<_>>();
    let caveats = compilation::limitations(
        &rows,
        case.source,
        true,
        rows.iter().any(|row| {
            matches!(&row.body, culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(culprit_core::facts::MssqlFact::MssqlQueryCompilation(native))) if !native.statement.is_available())
        }),
    );
    let row = case.compilation.native;
    let count = format::digits(row.compilations.clone());
    let mut explanation = vec![
        match case.count {
            0 => t!("view.compilation.entry.zero"),
            1 => t!("view.compilation.entry.single"),
            _ => t!("view.compilation.entry.multiple", count = count),
        },
        t!("view.compilation.entry.recompile", total = format::duration(case.total_milliseconds)),
    ];
    if row.memory.is_none() {
        explanation.push(t!("view.compilation.entry.memory_unknown"));
    }
    const TITLE_CHARACTERS: usize = 160;
    let mut statement: String = case.statement.chars().take(TITLE_CHARACTERS).collect();
    if case.statement.chars().count() > TITLE_CHARACTERS {
        statement.push('…');
    }
    let (metric_labels, metric_texts) =
        metrics(case).into_iter().map(|(key, value)| (culprit_core::i18n::t(key, &[]), value.word())).unzip();
    Words {
        title: t!("view.compilation.entry.recompile_title", statement = statement),
        summary: explanation.join(" "),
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

fn compilation_policy_finding(snapshot: &Snapshot, case: RecordedRecompilation<'_>) -> Finding {
    let words = words(&case);
    let verdict = verdict(&case);
    kit::legacy(&DECLARATION, decision(case, &snapshot.server.database), verdict, words)
}

#[cfg(test)]
mod tests;
