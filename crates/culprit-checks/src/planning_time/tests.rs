//! What planning is blamed on, for an engine that plans a statement and for one that compiles it.
use super::*;
use culprit_check_kit::{
    compiling::AskedEachRun,
    test_support::{ScanFixture, findings, profile::PROFILE},
};
use culprit_model::{
    Profile, catalog_key,
    finding::Finding,
    profile::{ReportingProfile, StatementMetricValues},
    workload::QueryCosts,
};
use std::collections::BTreeMap;

static COMPILES: Profile = Profile {
    reporting: &ReportingProfile {
        statement_metrics: StatementMetricValues {
            planning: PlanningStep::Compiling,
            ..PROFILE.reporting.statement_metrics
        },
        ..*PROFILE.reporting
    },
    ..PROFILE
};

/// Texts of an engine that compiles. Any that the check doesn't say itself in these cases will do.
const WORDS: CompilingWords = CompilingWords {
    asked_each_run: AskedEachRun {
        summary: catalog_key!("check.planning_time.info.title"),
        fix: catalog_key!("check.planning_time.info.description"),
        verify: catalog_key!("check.planning_time.fix.planning"),
    },
    memory: CompileMemoryWords {
        average: key!("check.planning_time.metric.plans"),
        last: key!("check.planning_time.metric.per_plan"),
        maximum: key!("check.planning_time.metric.share"),
        caveat: catalog_key!("check.sequence_capacity.info.title"),
    },
    counts: catalog_key!("check.sequence_capacity.info.description"),
};

/// A statement planned as long as it ran: ten minutes in ten days.
fn planned(profile: &'static Profile, change: impl FnOnce(&mut QueryStat)) -> ScanFixture {
    ScanFixture::of(profile).query("search", "SELECT id FROM app.orders WHERE customer_id = 7", |query| {
        (query.total_time_ms, query.mean_time_ms) = (600_000.0, 600.0);
        query.costs = Some(QueryCosts { plan_ms: Some(600_000.0), plans: Some(1_000.0), ..Default::default() });
        change(query);
    })
}

fn finding(scan: ScanFixture, memory: Option<CompilationMemory>, compiling: Option<CompilingWords>) -> Finding {
    let fixture = scan.admit();
    let memory: BTreeMap<_, _> = memory.into_iter().map(|memory| (0, memory)).collect();
    findings(&fixture, &PlanningTimeDiagnosis::bind(fixture.contributed(memory), compiling)).remove(0)
}

fn plain(scan: ScanFixture) -> Finding {
    finding(scan, None, None)
}

fn labels(finding: &Finding) -> Vec<&str> {
    finding.metrics.iter().map(|metric| metric.label.as_str()).collect()
}

/// Compilation counts say less about why: their finding is less certain and asks for the cause first.
#[test]
fn planning_and_compiling_are_told_apart() {
    let plans = plain(planned(&PROFILE, |_| {}));
    let compiles = plain(planned(&COMPILES, |_| {}));
    assert_eq!((plans.confidence, compiles.confidence), (Confidence::High, Confidence::Medium));
    assert_eq!(plans.fix.as_ref().unwrap().summary, t!("check.planning_time.fix.planning"));
    assert_eq!(compiles.fix.as_ref().unwrap().summary, t!("check.planning_time.fix.compilation_unknown"));
    for (finding, average, events) in [
        (&plans, t!("check.planning_time.metric.per_plan"), t!("check.planning_time.metric.plans")),
        (&compiles, t!("check.planning_time.metric.per_compile"), t!("check.planning_time.metric.compiles")),
    ] {
        let labels = labels(finding);
        assert!(labels.contains(&average.as_str()) && labels.contains(&events.as_str()), "{labels:?}");
    }
    let caveats = |compiling| finding(planned(&COMPILES, |_| {}), None, compiling).caveats;
    let noted = caveats(Some(WORDS));
    assert_eq!(noted.last(), Some(&t!("check.sequence_capacity.info.description")), "the engine's own caveat");
    assert_eq!(noted[..noted.len() - 1], caveats(None), "beside the ones that every engine has");
}

/// Only the statement's own directive explains its compilations, and only its engine can say what to do about it.
#[test]
fn a_recompile_directive_is_the_cause_where_the_text_has_one() {
    let told = |directive: Option<bool>, compiling| {
        let found = finding(planned(&COMPILES, |query| query.recompile_on_execution = directive), None, compiling);
        let explained = found.summary.contains(&t!("check.planning_time.info.title"));
        (explained, found.fix.unwrap().summary, found.verify.contains(&t!("check.planning_time.fix.planning")))
    };
    let unknown = (false, t!("check.planning_time.fix.compilation_unknown"), false);
    assert_eq!(told(Some(true), Some(WORDS)), (true, t!("check.planning_time.info.description"), true));
    assert_eq!(told(Some(false), Some(WORDS)), unknown);
    assert_eq!(told(None, Some(WORDS)), unknown);
    assert_eq!(told(Some(true), None), unknown, "an engine without words for it");
}

#[test]
fn an_average_needs_a_counted_event() {
    let averaged = |events: Option<f64>| {
        let found = plain(planned(&PROFILE, |query| query.costs.as_mut().unwrap().plans = events));
        labels(&found).contains(&t!("check.planning_time.metric.per_plan").as_str())
    };
    assert_eq!([averaged(Some(1.0)), averaged(Some(0.0)), averaged(None)], [true, false, false]);
}

#[test]
fn compile_memory_is_shown_when_it_was_measured() {
    let memory = |average_kb, last_kb| CompilationMemory { average_kb, last_kb, maximum_kb: None };
    let shown = |memory| {
        let found = finding(planned(&COMPILES, |_| {}), Some(memory), Some(WORDS));
        let caveat = found.caveats.contains(&t!("check.sequence_capacity.info.title"));
        (labels(&found).len(), caveat)
    };
    assert_eq!(shown(memory(Some(64.0), None)), (5, true));
    assert_eq!(shown(memory(None, None)), (4, false));
    assert_eq!(shown(memory(Some(64.0), Some(-1.0))), (4, false), "a negative size makes the record unusable");
}

#[test]
fn a_statement_that_stopped_is_told_in_the_past() {
    let title = |last_seen: &str| plain(planned(&PROFILE, |query| query.last_seen = Some(last_seen.into()))).title;
    let (now, then) = (title(ScanFixture::TAKEN_AT), title("2026-10-08T12:00:00Z"));
    assert!(now.contains(" takes ") && then.contains(" took "), "{now} | {then}");
}
