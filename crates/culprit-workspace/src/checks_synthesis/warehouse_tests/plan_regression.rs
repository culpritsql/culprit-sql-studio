//! A plan that replaced a faster one is found from saved hours, although the faster one ran in another hour.
use super::*;
use crate::capture_fixtures::window::{move_interval, rebind};
use culprit_core::Finding;
use culprit_model::{
    Counter,
    check_evidence::CheckStatus,
    identity::NativeIdentity,
    ledger::{OlderHours, PlanInHour},
    runtime_measurement::RuntimeMetricKey,
};

/// A query and how it ran in one hour with one plan.
#[derive(Clone, Copy)]
struct Ran {
    hour: u32,
    plan: &'static str,
    runs: u64,
    each_ms: f64,
    is_forced: Option<bool>,
}

const FAST: Ran = Ran { hour: 5, plan: "8", runs: 20, each_ms: 100.0, is_forced: Some(false) };
const SLOW: Ran = Ran { hour: 6, plan: "47", runs: 5, each_ms: 1_000.0, is_forced: Some(false) };

/// The hour as the collector captures it.
async fn captured(ran: Ran) -> EvidenceCapture {
    let (mut source, mut rows) = recorded_hour();
    // The runs with an error count apart. And an hour with waits that nobody can explain isn't known completely.
    rows.retain(|row| match row {
        TelemetryRecord::QueryRuntime(runtime) => runtime.key.native.qualifiers["execution_type"] == "0",
        TelemetryRecord::QueryWaits(_) => false,
        _ => true,
    });
    for row in &mut rows {
        match row {
            TelemetryRecord::PlanDefinition(definition) => definition.identity.plan_id = ran.plan.into(),
            TelemetryRecord::QueryRuntime(runtime) => {
                runtime.key.cohort = Some(NativeIdentity::new("all-plans").qualified("execution_type", "0"));
                runtime.key.references.plan.as_mut().unwrap().native.id = ran.plan.into();
                runtime.executions = Counter::new(ran.runs);
                runtime.is_forced = ran.is_forced;
                let duration = runtime.metrics.iter_mut().find(|metric| metric.key == RuntimeMetricKey::Duration);
                duration.unwrap().average = Some(ran.each_ms * 1_000.0);
            }
            _ => (),
        }
    }
    move_interval(&mut source, &mut rows, ran.hour, ran.hour + 1);
    rebind(&source, &mut rows);
    let sequence = 300 + u64::from(ran.hour);
    ReadOnlyFixture::capture_selected(source, rows, sequence, "2020-01-01T12:00:00Z", QUERY_FAMILIES).await
}

/// What later hours are compared with.
async fn saved(ran: Ran) -> HourPage {
    let capture = captured(ran).await;
    let original = capture.verified_original().unwrap();
    let analyzed =
        policy(false).replay(&[&original], RECORDED_AT, &display(), vec![], EarlierAnalyses::default()).unwrap().hours;
    let [AnalyzedHour { page, .. }] = &analyzed[..] else { panic!("one interval") };
    assert_eq!(page.plans.values().map(|plans| plans.len()).collect::<Vec<_>>(), [1]);
    page.clone()
}

/// What an hour publishes about the plan, and whether its query was judged.
fn published(capture: &EvidenceCapture, earlier: &EarlierPages) -> (Vec<Finding>, bool) {
    let original = capture.verified_original().unwrap();
    let (originals, display) = ([&original], display());
    let earlier = EarlierAnalyses { hours: Some(earlier), ..EarlierAnalyses::default() };
    let diagnosis = policy(false).replay(&originals, RECORDED_AT, &display, vec![], earlier).unwrap().diagnosis;
    let checks = &diagnosis.description.finding_evaluations.checks;
    let of_check = checks.iter().find(|row| row.check == "plan-regression").unwrap();
    assert_ne!(of_check.status, CheckStatus::Unavailable, "{of_check:?}");
    let judged = matches!(of_check.status, CheckStatus::Findings | CheckStatus::Assessed);
    let all: Vec<_> = diagnosis.findings.iter().map(|row| &row.finding.id).collect();
    eprintln!("{of_check:?}, and the diagnosis has {all:?}");
    let findings = diagnosis.findings.into_iter().map(|row| row.finding);
    (findings.filter(|finding| finding.id.starts_with("plan-regression:")).collect(), judged)
}

fn before(page: HourPage) -> EarlierPages {
    EarlierPages { hours: vec![page], ..Default::default() }
}

#[tokio::test]
async fn a_slower_plan_is_reported_although_the_faster_one_ran_in_an_earlier_hour() {
    let page = saved(FAST).await;
    let fast = page.plans.values().flat_map(|plans| plans.keys()).next().unwrap().clone();
    let (found, judged) = published(&captured(SLOW).await, &before(page));
    let [finding] = found.as_slice() else { panic!("{found:?}") };
    assert!(judged);
    for said in ["with plan 8 at 100 ms", "with plan 47 at 1.0 s"] {
        assert!(finding.summary.contains(said), "{}", finding.summary);
    }
    let change = finding.facts.plan_change.as_ref().unwrap();
    assert_eq!(change.from, fast.as_str(), "the ID that the plan has in the warehouse");
}

#[tokio::test]
async fn a_slower_plan_is_still_reported_days_after_the_faster_one_ran_last() {
    let HourPage { scope, source, epoch, mut plans, .. } = saved(FAST).await;
    for plan in plans.values_mut().flat_map(|plans| plans.values_mut()) {
        for at in [&mut plan.first, &mut plan.last] {
            *at = UtcInstant::from_millis(at.millis() - 9 * 86_400_000).unwrap();
        }
    }
    let (amounts, read, large_so_far, statements, days) = Default::default();
    let older = OlderHours { scope, source, epoch, amounts, read, large_so_far, statements, plans, days };
    let earlier = EarlierPages { older: vec![older], ..Default::default() };
    let (found, _) = published(&captured(SLOW).await, &earlier);
    let [finding] = found.as_slice() else { panic!("{found:?}") };
    let says_when_it_ends = |caveat: &String| caveat.starts_with("Culprit keeps the numbers of the faster plan until ");
    assert!(finding.caveats.iter().any(says_when_it_ends), "{:?}", finding.caveats);
}

#[tokio::test]
async fn an_hour_that_proves_no_change_publishes_nothing() {
    let now = captured(SLOW).await;
    let judged = |earlier: &EarlierPages| {
        let (found, judged) = published(&now, earlier);
        assert!(found.is_empty(), "{found:?}");
        judged
    };
    assert!(!judged(&EarlierPages::default()), "one plan has no other to compare");
    assert!(judged(&before(saved(Ran { each_ms: 600.0, ..FAST }).await)), "not twice as slow");
    assert!(judged(&before(saved(Ran { is_forced: Some(true), ..FAST }).await)));
    assert!(!judged(&before(saved(Ran { is_forced: None, ..FAST }).await)), "nobody knows if somebody forced it");
    let mut beside = saved(FAST).await;
    let still_runs = |plan: &mut PlanInHour| plan.last = UtcInstant::parse("2020-01-01T06:59:59Z").unwrap();
    beside.plans.values_mut().flat_map(|plans| plans.values_mut()).for_each(still_runs);
    assert!(judged(&before(beside)), "they run beside each other");
    let unknown = captured(Ran { is_forced: None, ..SLOW }).await;
    let (found, judged) = published(&unknown, &before(saved(FAST).await));
    assert!(found.is_empty() && !judged);
}
