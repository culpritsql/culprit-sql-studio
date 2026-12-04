//! Instance-wide compilation context, only when this database also has literal query families to inspect.

use std::sync::LazyLock;

use super::kit;
use culprit_check_kit::{CheckDecl, Decision, Verdict, Words, evidence::Requirement};

use crate::checks::pressure::*;
use crate::evidence::Requirement as Evidence;

const ID: &str = "compile-pressure";
static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut decl = kit::declaration(
        ID,
        Category::Configuration,
        &[],
        &[Requirement::Observed(|scan| {
            scan.base()
                .fields()
                .pressure
                .as_ref()
                .and_then(|p| p.signal(culprit_core::signal_id::COMPILES_PER_BATCH))
                .is_some()
        })],
    );
    decl.refine_role = Some(culprit_model::finding::FindingRole::CompilePressure);
    decl
});

kit::native_diagnosis!(
    CompilePressureCheck, case<'native> = CompileContext, declaration = DECLARATION,
    decide = |input| compile_context(input.snapshot, input.access).into_iter().map(|case| decision(case, &input.snapshot.server.database)).collect(),
    verdict = verdict, word = words,
);

pub fn compile_pressure_info() -> CheckInfo {
    CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.compile_pressure.info.title"),
        category: Category::Configuration,
        engines: vec![culprit_core::engine_ids::MSSQL],
        requires: vec![],
        description: t!("check.compile_pressure.info.description"),
    }
}

check!(
    CompilePressureCheck: compile_pressure_info,
    decide = compile_context, policy = admitted,
    render = compile_pressure_finding,
    case<'s> = CompileContext,
    evidence = &[Evidence::Pressure {
        signal: Some(culprit_core::signal_id::COMPILES_PER_BATCH),
        timed_files: false,
        complete: false
    }],
);

/// The compile-pressure findings of `snapshot`: its cases, each worded.
#[cfg(test)]
pub(crate) fn compile_pressure(snapshot: &Snapshot) -> Vec<Finding> {
    {
        let snapshot: &culprit_core::SnapshotDraft = snapshot;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::Check::run_in(
            &CompilePressureCheck,
            snapshot,
            culprit_core::EngineAccess::admitted(owner),
            culprit_core::CheckEngines::Admitted(&roster).plans(),
        )
    }
}

/// The instance's compile ratio since it started, as context for this database's literal query families: it doesn't
/// attribute the server's cost to this database.
pub struct CompileContext {
    engine_label: &'static str,
    hours: Option<f64>,
    /// Compiles per 100 batches.
    ratio: f64,
    /// Batches a second, averaged since the start.
    batches: f64,
    /// Compiles a minute.
    per_min: f64,
    /// Recompiles per 100 batches, when there were any.
    recompiles: Option<f64>,
}

fn compile_context(snapshot: &Snapshot, access: EngineAccess) -> Vec<CompileContext> {
    let Some(compiles) = pressure(snapshot).and_then(|p| p.signal(culprit_core::signal_id::COMPILES_PER_BATCH)) else {
        return Vec::new();
    };
    // Shared counters alone establish no compilation problem here; retained only as context when this database's own literal families make inspection worthwhile. Query Store supplies the database's measured compile costs.
    if snapshot.server.on(culprit_core::Platform::AzureSqlDatabase) || snapshot.query_families.is_empty() {
        return Vec::new();
    }
    let ratio = compiles.value;
    // The load behind the ratio, averaged over at least an hour since the start.
    let (Some(batches), Some(_)) = (signal(snapshot, culprit_core::signal_id::BATCH_REQUESTS), counter_hours(snapshot))
    else {
        return Vec::new();
    };
    if ratio < 15.0 || batches < 5.0 {
        return Vec::new();
    }
    vec![CompileContext {
        engine_label: crate::signals::engine_name(snapshot, access),
        hours: pressure(snapshot).and_then(|p| p.uptime_hours),
        ratio,
        batches,
        per_min: batches * ratio / 100.0 * 60.0,
        recompiles: signal(snapshot, culprit_core::signal_id::RECOMPILES_PER_BATCH).filter(|r| *r > 0.0),
    }]
}

fn verdict(_: &CompileContext) -> Verdict {
    kit::verdict(Category::Configuration, Severity::Low, Confidence::Medium)
}

fn metrics(c: &CompileContext) -> Vec<culprit_check_kit::MetricEvidence> {
    let mut metrics = vec![
        kit::metric(key!("check.compile_pressure.metric.compiles"), c.ratio, Unit::Count),
        kit::metric(key!("check.compile_pressure.metric.per_minute"), c.per_min, Unit::Count),
    ];
    if let Some(recompiles) = c.recompiles {
        metrics.push(kit::metric(key!("check.compile_pressure.metric.recompiles"), recompiles, Unit::Count));
    }
    metrics
}

fn decision(case: CompileContext, database: &str) -> Decision<CompileContext> {
    let mut decided = kit::decision(case, "server", SubjectKind::Database, database);
    decided.evidence.impact.score =
        culprit_check_kit::ScoreBasis::Explicit(base_score(Severity::Low) + decided.case.ratio / 5.0);
    decided.evidence.metrics = metrics(&decided.case);
    decided
}

fn compile_pressure_finding(snapshot: &Snapshot, case: CompileContext) -> Finding {
    let words = words(&case);
    let verdict = verdict(&case);
    kit::legacy(&DECLARATION, decision(case, &snapshot.server.database), verdict, words)
}

fn words(c: &CompileContext) -> Words {
    let mut f = Words { metric_labels: kit::metric_labels(&metrics(c)), ..Default::default() };
    let percent = format!("{:.0}", c.ratio);
    f.title = t!("check.compile_pressure.title", percent = &percent, per_minute = format::count(c.per_min));
    f.summary = t!(
        "check.compile_pressure.summary",
        since = kit::uptime(c.engine_label, c.hours, true),
        batches = format::count(c.batches),
        percent = &percent
    );
    // Historical instance-wide context, without assigning the server's cost to this database.
    f.impact_label = t!("check.compile_pressure.impact", percent = &percent);
    f.fix = Some(Fix { summary: t!("check.compile_pressure.fix"), sql: None, cost: None });
    f.verify = vec![t!("check.compile_pressure.verify")];
    f
}
