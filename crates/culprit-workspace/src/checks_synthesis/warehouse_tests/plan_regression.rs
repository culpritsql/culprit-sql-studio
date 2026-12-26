//! A plan that replaced a faster one is found from saved hours, although the faster one ran in another hour.
use super::*;
use culprit_core::Finding;
use culprit_model::{
    Digest,
    check_evidence::CheckStatus,
    ledger::{OlderHours, PlanInHour},
};

/// In this hour, a query ran five times with one plan, for a second each.
async fn hour(is_forced: Option<bool>) -> EvidenceCapture {
    let (source, mut rows) = recorded_hour();
    for row in &mut rows {
        if let TelemetryRecord::QueryRuntime(runtime) = row {
            runtime.is_forced = is_forced;
        }
    }
    ReadOnlyFixture::capture_selected(source, rows, 302, "2020-01-01T12:00:00Z", QUERY_FAMILIES).await
}

/// What the hour publishes about the plan, and whether that query was judged. One hour before, it ran twenty times with
/// another plan, for a tenth of a second each.
fn published(capture: &EvidenceCapture, change: Option<&dyn Fn(&mut PlanInHour)>) -> (Vec<Finding>, bool) {
    published_after(capture, change, |hour| EarlierPages { hours: vec![hour], ..Default::default() })
}

fn published_after(
    capture: &EvidenceCapture,
    change: Option<&dyn Fn(&mut PlanInHour)>,
    saved: fn(HourPage) -> EarlierPages,
) -> (Vec<Finding>, bool) {
    let original = capture.verified_original().unwrap();
    let (policy, display, originals) = (policy(false), display(), [&original]);
    let replay = |hours| {
        let earlier = EarlierAnalyses { hours, ..EarlierAnalyses::default() };
        policy.replay(&originals, RECORDED_AT, &display, vec![], earlier).unwrap()
    };
    let mut before = replay(None).hours.remove(0).page;
    assert!(!before.plans.is_empty(), "the hour keeps the plans of its query");
    before.hour = before.hour.earlier(1);
    let an_hour_earlier = |at: &UtcInstant| UtcInstant::from_millis(at.millis() - 3_600_000).unwrap();
    for plans in before.plans.values_mut() {
        let (_, mut plan) = plans.pop_first().unwrap();
        (plan.native_id, plan.runs, plan.elapsed_ms) = ("8".into(), 20.0, 2_000.0);
        (plan.first, plan.last) = (an_hour_earlier(&plan.first), an_hour_earlier(&plan.last));
        plan.is_forced = Some(false);
        if let Some(change) = change {
            change(&mut plan);
        }
        plans.insert(Digest::sha256(b"fast"), plan);
    }
    let earlier = change.map(|_| saved(before)).unwrap_or_default();
    let diagnosis = replay(Some(&earlier)).diagnosis;
    let checks = &diagnosis.description.finding_evaluations.checks;
    let of_check = checks.iter().find(|row| row.check == "plan-regression").unwrap();
    assert_ne!(of_check.status, CheckStatus::Unavailable, "{of_check:?}");
    let judged = matches!(of_check.status, CheckStatus::Findings | CheckStatus::Assessed);
    let all: Vec<_> = diagnosis.findings.iter().map(|row| &row.finding.id).collect();
    eprintln!("{of_check:?}, and the diagnosis has {all:?}");
    let findings = diagnosis.findings.into_iter().map(|row| row.finding);
    (findings.filter(|finding| finding.id.starts_with("plan-regression:")).collect(), judged)
}

#[tokio::test]
async fn a_slower_plan_is_reported_although_the_faster_one_ran_in_an_earlier_hour() {
    let capture = hour(Some(false)).await;
    let (found, judged) = published(&capture, Some(&|_| ()));
    let [finding] = found.as_slice() else { panic!("{found:?}") };
    assert!(judged);
    for said in ["with plan 8 at 100 ms", "with plan native-plan-42 at 1.0 s"] {
        assert!(finding.summary.contains(said), "{}", finding.summary);
    }
    let change = finding.facts.plan_change.as_ref().unwrap();
    assert_eq!(change.from, Digest::sha256(b"fast").as_str(), "the ID that the plan has in the warehouse");
}

#[tokio::test]
async fn a_slower_plan_is_still_reported_days_after_the_faster_one_ran_last() {
    let capture = hour(Some(false)).await;
    let nine_days_before = |plan: &mut PlanInHour| {
        for at in [&mut plan.first, &mut plan.last] {
            *at = UtcInstant::from_millis(at.millis() - 9 * 86_400_000).unwrap();
        }
    };
    let (found, _) = published_after(&capture, Some(&nine_days_before), |hour| {
        let (amounts, read, large_so_far, statements, days) = Default::default();
        let HourPage { scope, source, epoch, plans, .. } = hour;
        let older = OlderHours { scope, source, epoch, amounts, read, large_so_far, statements, plans, days };
        EarlierPages { older: vec![older], ..Default::default() }
    });
    let [finding] = found.as_slice() else { panic!("{found:?}") };
    let says_when_it_ends = |caveat: &String| caveat.starts_with("Culprit keeps the numbers of the faster plan until ");
    assert!(finding.caveats.iter().any(says_when_it_ends), "{:?}", finding.caveats);
}

#[tokio::test]
async fn an_hour_that_proves_no_change_publishes_nothing() {
    let capture = hour(Some(false)).await;
    let judged = |change: Option<&dyn Fn(&mut PlanInHour)>| {
        let (found, judged) = published(&capture, change);
        assert!(found.is_empty(), "{found:?}");
        judged
    };
    assert!(!judged(None), "one plan has no other to compare");
    assert!(judged(Some(&|plan| plan.elapsed_ms = 12_000.0)), "not twice as slow");
    assert!(judged(Some(&|plan| plan.is_forced = Some(true))));
    assert!(!judged(Some(&|plan| plan.is_forced = None)), "nobody knows if somebody forced it");
    let still_runs = |plan: &mut PlanInHour| plan.last = UtcInstant::parse("2020-01-01T06:59:59Z").unwrap();
    assert!(judged(Some(&still_runs)), "they run beside each other");
    let (found, judged) = published(&hour(None).await, Some(&|_| ()));
    assert!(found.is_empty() && !judged);
}
