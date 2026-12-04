//! Compiler admission can delay this database's requests without exhausting all server memory. Recent expensive
//! compiles are investigation candidates; a historical peak never identifies a current compiler-memory owner.
use std::sync::LazyLock;

use super::kit;
use culprit_check_kit::{CheckDecl, Decision, Verdict, Words, evidence::Requirement};

use crate::checks::pressure::*;
use crate::{evidence::Requirement as Evidence, views::compilation};
use culprit_core::{QueryStat, SourceState, signal_id, telemetry::ObservationBounds};
use culprit_model::finding::QueryRef;
use culprit_model::{MeasurementScope, SignalScope};
use std::time::Duration;

const RECENT_COMPILE_LOOKBACK: Duration = Duration::from_secs(5 * 60);
const CANDIDATE_MEMORY_KB: f64 = 16.0 * 1024.0;
const MAX_CANDIDATES: usize = 5;

const ID: &str = "compile-queue";
pub(crate) static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = kit::declaration(
        ID,
        Category::Queries,
        &[],
        &[Requirement::Observed(|scan| {
            scan.base()
                .fields()
                .pressure
                .as_ref()
                .and_then(|pressure| pressure.signal(signal_id::COMPILATION_WAITING))
                .is_some()
        })],
    );
    declaration.graded_signal = Some(culprit_check_kit::GradedSignal {
        key: culprit_model::MetricKey::parse(signal_id::COMPILATION_WAITING).expect("a valid signal key"),
    });
    declaration
});

kit::native_diagnosis!(
    CompileQueueCheck, case<'native> = CompilationQueue<'native>, declaration = DECLARATION,
    decide = |input| compilation_queues(input.snapshot, input.access, input.plans).into_iter().map(|case| decision(case, &input.snapshot.server.database)).collect(),
    verdict = verdict, word = words,
);

pub fn compile_queue_info() -> CheckInfo {
    CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.compile_queue.info.title"),
        category: Category::Queries,
        engines: vec![culprit_core::engine_ids::MSSQL],
        requires: vec![],
        description: t!("check.compile_queue.info.description"),
    }
}

check!(
    CompileQueueCheck: compile_queue_info,
    decide = compilation_queues, policy = plans,
    render = compilation_queue_finding,
    case<'s> = CompilationQueue<'s>,
    evidence = &[Evidence::Pressure {
        signal: Some(signal_id::COMPILATION_WAITING), timed_files: false, complete: true
    }],
);

pub struct CompilationQueue<'s> {
    waiting: f64,
    candidates: Vec<RecentCompiler<'s>>,
}

struct RecentCompiler<'s> {
    query: &'s QueryStat,
    memory_bytes: f64,
    compiled_at: &'s str,
}

fn compilation_queues<'s>(
    snapshot: &'s Snapshot,
    access: culprit_core::EngineAccess,
    plans: culprit_core::CheckPlans<'_>,
) -> Vec<CompilationQueue<'s>> {
    let Some(signal) = pressure(snapshot).and_then(|pressure| pressure.signal(signal_id::COMPILATION_WAITING)) else {
        return vec![];
    };
    if signal.scope != SignalScope::Now
        || signal.measurement_scope != Some(MeasurementScope::Database)
        || !signal.value.is_finite()
        || signal.value < 1.0
    {
        return vec![];
    }
    vec![CompilationQueue { waiting: signal.value, candidates: recent_compilers(snapshot, plans, access) }]
}

fn recent_compilers<'s>(
    snapshot: &'s Snapshot,
    plans: culprit_core::CheckPlans<'_>,
    access: culprit_core::EngineAccess,
) -> Vec<RecentCompiler<'s>> {
    let Some(compilation::CapturedCompilations { read, source, cases }) =
        compilation::CapturedCompilations::from_snapshot(snapshot, access)
    else {
        return Vec::new();
    };
    if !source.is_some_and(|source| matches!(source.state, SourceState::Collected | SourceState::Partial)) {
        return Vec::new();
    }
    // The retained context owns native acquisition clocks. Snapshot/read wrapper times are client clocks;
    // neither those clocks nor a query's projected history can establish a recent native compilation.
    let Some(context) = &read.context else { return Vec::new() };
    let mut candidates = cases
        .into_iter()
        .filter_map(|case| {
            let query = compilation::workload_query(snapshot, read, case.native)?;
            if is_monitoring_query_for_check(query, plans)
                || case.native.compilations.parse::<u64>().ok()? == 0
                || case.native.seconds_since_first_compile < 0
                || ObservationBounds::new(&case.native.first_compile_at().ok()?, &case.native.last_compile_at).is_none()
            {
                return None;
            }
            let age = ObservationBounds::new(&case.native.last_compile_at, &context.observed_until)?;
            if !age.duration_at_most(RECENT_COMPILE_LOOKBACK) {
                return None;
            }
            let memory_kb = case.native.memory?.last_kb.filter(|kb| *kb >= CANDIDATE_MEMORY_KB)?;
            let memory_bytes = memory_kb * 1024.0;
            memory_bytes.is_finite().then_some(RecentCompiler {
                query,
                memory_bytes,
                compiled_at: &case.native.last_compile_at,
            })
        })
        .collect::<Vec<_>>();
    candidates.sort_by(|a, b| b.memory_bytes.total_cmp(&a.memory_bytes).then_with(|| a.query.id.cmp(&b.query.id)));
    candidates.truncate(MAX_CANDIDATES);
    candidates
}

fn verdict(_: &CompilationQueue<'_>) -> Verdict {
    kit::verdict(Category::Queries, Severity::Low, Confidence::High)
}

fn metrics(case: &CompilationQueue<'_>) -> Vec<culprit_check_kit::MetricEvidence> {
    vec![kit::metric(key!("check.compile_queue.metric.waiting"), case.waiting, Unit::Count)]
}

fn decision<'s>(case: CompilationQueue<'s>, database: &str) -> Decision<CompilationQueue<'s>> {
    let mut decided = kit::decision(case, "server", SubjectKind::Database, database);
    decided.evidence.metrics = metrics(&decided.case);
    decided.evidence.queries = decided
        .case
        .candidates
        .iter()
        .map(|candidate| QueryRef { id: candidate.query.id.clone(), plan_node: None, note: None })
        .collect();
    decided
}

fn compilation_queue_finding(snapshot: &Snapshot, case: CompilationQueue<'_>) -> Finding {
    let words = words(&case);
    let verdict = verdict(&case);
    kit::legacy(&DECLARATION, decision(case, &snapshot.server.database), verdict, words)
}

fn words(case: &CompilationQueue<'_>) -> Words {
    let title = t!("check.compile_queue.title", n = case.waiting, count = format::count(case.waiting));
    Words {
        impact_label: title.clone(),
        title,
        summary: t!("check.compile_queue.summary"),
        metric_labels: kit::metric_labels(&metrics(case)),
        query_notes: case
            .candidates
            .iter()
            .map(|candidate| {
                Some(t!(
                    "check.compile_queue.candidate",
                    memory = format::bytes(candidate.memory_bytes),
                    at = candidate.compiled_at
                ))
            })
            .collect(),
        fix: Some(Fix { summary: t!("check.compile_queue.fix"), sql: None, cost: None }),
        verify: vec![t!("check.compile_queue.verify")],
        caveats: vec![t!("check.compile_queue.caveat")],
        ..Default::default()
    }
}

#[cfg(test)]
mod tests;
