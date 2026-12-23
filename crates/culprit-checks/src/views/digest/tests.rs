use super::*;
use culprit_check_kit::test_support::{FixtureScan, ScanFixture};
use culprit_model::finding::{Actionability, QueryRef};

fn evidence(subject: &str) -> Finding<()> {
    use culprit_model::finding::{Category, Confidence, Impact, Subject};
    let check = culprit_model::CheckId::parse("test").unwrap();
    Finding {
        id: culprit_model::FindingId::new(&check, subject).unwrap(),
        check,
        category: Category::Queries,
        severity: Severity::Medium,
        actionability: Actionability::NeedsAttention,
        confidence: Confidence::High,
        title: "PRIVATE_TITLE".into(),
        summary: "PRIVATE_SUMMARY".into(),
        subject: Subject { kind: SubjectKind::Query, name: subject.into() },
        impact: Impact { label: "PRIVATE_IMPACT".into(), ..Default::default() },
        metrics: vec![],
        queries: vec![],
        fix: None,
        verify: vec![],
        verification_basis: VerificationBasis::Rescan,
        caveats: vec![],
        last_seen: None,
        inactive: false,
        facts: (),
    }
}

fn projected(finding: &Finding<()>) -> DigestFindingInput<'_, ()> {
    DigestFindingInput {
        evidence: finding,
        display_title: "shared title",
        display_impact: "shared impact",
        event_count: None,
        plan_baseline: None,
    }
}

#[test]
fn recovery_needs_assessed_absence_and_never_uses_counter_or_stopped_rows() {
    let before = [
        evidence("confirmed"),
        evidence("unknown"),
        evidence("present"),
        Finding { verification_basis: VerificationBasis::CounterChange, ..evidence("counter") },
        Finding { actionability: Actionability::Information, ..evidence("context") },
    ];
    let prior = DigestBaseline::from_scan(ScanReference::dated("2026-01-01T00:05:00Z"), before.iter().map(projected));
    let stopped = Finding { inactive: true, ..evidence("present") };
    let changes = prior.changes(
        &[projected(&stopped)],
        &[],
        5,
        |finding| {
            assert!(matches!(finding.id.as_str(), "test:confirmed" | "test:unknown"));
            finding.id == "test:confirmed"
        },
        |_, _, _| panic!("inactive evidence cannot authorize event deltas"),
    );
    assert_eq!(changes.fixed.len(), 1);
    assert_eq!(changes.fixed[0].id, "test:confirmed");
    assert_eq!(changes.fixed[0].title, "shared title");
    assert_eq!(changes.fixed[0].impact, "shared impact");
}

#[test]
fn ambiguous_or_imported_event_evidence_cannot_authorize_growth() {
    let repeated = [evidence("same"), evidence("same")];
    let reference = ScanReference::dated("2026-01-01T00:05:00Z");
    let inputs = repeated.each_ref().map(projected);
    for (prior, current) in [
        (DigestBaseline::from_scan(reference.clone(), repeated.iter().map(projected)), &inputs[..1]),
        (DigestBaseline::from_scan(reference.clone(), repeated[..1].iter().map(projected)), &inputs[..]),
        (DigestBaseline::import(reference.clone(), vec![finding_item(&inputs[0], None)]), &inputs[..1]),
    ] {
        let active = current.iter().collect::<Vec<_>>();
        let changes = prior.changes(current, &active, 3, |_| false, |_, _, _| panic!("missing or duplicated original"));
        assert!(changes.again.is_empty());
    }
}

#[test]
fn event_growth_uses_the_matching_scan_and_active_finding_even_after_reordering() {
    let before = [evidence("rising"), evidence("flat")];
    let reference = ScanReference { id: Some("previous".into()), ..ScanReference::dated("2026-01-01T00:05:00Z") };
    let prior = DigestBaseline::from_scan(reference.clone(), before.iter().map(projected));
    let now = [evidence("new"), evidence("flat"), evidence("rising")];
    let current = now.each_ref().map(projected);
    let active = current.iter().collect::<Vec<_>>();
    let changes = prior.changes(
        &current,
        &active,
        3,
        |_| panic!("both original events are present"),
        |finding, prior_finding, selected| {
            assert_eq!(selected, &reference);
            assert_eq!(prior_finding.id, finding.id);
            match finding.subject.name.as_str() {
                "rising" => Some(3.0),
                "flat" => Some(0.0),
                _ => panic!("a new finding has no earlier observation"),
            }
        },
    );
    assert_eq!(changes.new.len(), 1);
    assert_eq!(changes.new[0].id, "test:new");
    assert_eq!(changes.again.len(), 1);
    assert_eq!(changes.again[0].id, "test:rising");
    assert_eq!(changes.again[0].count_since, Some(3.0));
    assert_eq!(changes.again[0].title, "shared title");
}

#[test]
fn a_baseline_keeps_recovery_evidence_but_never_carries_prior_display_details() {
    let finding = DigestFinding {
        id: "plan_regression:42".into(),
        check: "plan_regression".into(),
        title: "Plan regression".into(),
        severity: Severity::High,
        actionability: Actionability::NeedsAttention,
        verification_basis: VerificationBasis::Rescan,
        db_time_share: Some(0.35),
        impact: "35%".into(),
        was: None,
        also: Vec::new(),
        count: None,
        count_since: None,
        queries: vec!["42".into()],
        plan_baseline: Some(PlanBaseline {
            query: "42".into(),
            mean_ms: 20.0,
            observed_until: "2026-01-01T00:00:00Z".into(),
        }),
        detail: None,
    };
    let mut submitted = finding.clone();
    submitted.detail = Some(culprit_model::reports::digest::DigestDetail {
        confidence: "high".into(),
        summary: "PRIVATE_PREVIOUS_SUMMARY".into(),
        metrics: Vec::new(),
        queries: Vec::new(),
        fix: None,
        verify: Vec::new(),
        caveats: Vec::new(),
    });

    let prior = DigestBaseline::<()>::import(ScanReference::dated("2026-01-01T00:05:00Z"), vec![submitted]);
    assert_eq!(prior.findings, vec![finding]);
}

#[test]
fn day_sentence_scales_across_regimes() {
    let up_times = day_sentence(&DigestDay { last_ms: 60_000.0, before_ms: Some(20_000.0) });
    assert!(up_times.contains("3.0"), "{up_times}");
    let same = day_sentence(&DigestDay { last_ms: 10_000.0, before_ms: Some(10_500.0) });
    assert!(same.contains("about the same"), "{same}");
    let last_only = day_sentence(&DigestDay { last_ms: 2_400.0, before_ms: None });
    assert_eq!(last_only, "Database time: 2.4 s in the last 24 hours.");
}

#[test]
fn a_limited_empty_history_cannot_establish_a_digest_zero_or_a_change_since_the_previous_scan() {
    let report = DeadlockReport {
        scope: Some(culprit_model::MeasurementScope::Database),
        recent_only: true,
        ..Default::default()
    };
    let digest = deadlocks(Some(&report), None, Some("2026-10-11T00:00:00Z"), 5, |_| unreachable!());
    assert_eq!((digest.count, digest.new_since), (None, None));
    assert_eq!(digest.note.as_deref(), Some("Some deadlocks may be missing from the retained history."));
}

#[test]
fn deadlocks_missing_and_unscoped_preserve_notes() {
    let missing = deadlocks(None, Some("Need permission.".into()), None, 5, |_| unreachable!());
    assert_eq!(missing.count, None);
    assert_eq!(missing.note.as_deref(), Some("Need permission."));

    let unscoped = DeadlockReport {
        source: "ring".into(),
        since_hours: 24.0,
        scope: None,
        deadlocks: vec![],
        counted: None,
        counted_since: None,
        note: Some("Instance-wide.".into()),
        lock_waits_logged: None,
        recent_only: false,
    };
    let out = deadlocks(Some(&unscoped), None, None, 5, |_| unreachable!());
    assert_eq!(out.count, None);
    assert!(out.note.as_deref().unwrap().contains("Instance-wide."));
}

fn workload() -> Workload {
    ScanFixture::healthy().admit().base().fields().workload.clone().unwrap()
}

#[test]
fn an_unknown_bucket_is_not_a_measured_zero_in_the_daily_digest() {
    let mut workload = workload();
    workload.window_start = Some("2026-01-01T00:00:00Z".into());
    workload.timeline = Some(culprit_model::workload::Timeline {
        starts: vec!["2026-01-01T00:00:00Z".into()],
        end: "2026-01-02T00:00:00Z".into(),
        time_ms: vec![Some(0.0)],
        executions: vec![Some(0.0)],
        ..Default::default()
    });
    assert_eq!(day_over_day(&workload).unwrap().last_ms, 0.0);
    workload.timeline.as_mut().unwrap().time_ms[0] = None;
    assert!(day_over_day(&workload).is_none());
}

/// `hours` hourly buckets ending at 2026-10-12T12:00Z, the bucket `i` hours before the end holding `ms(i)`.
fn hourly(hours: usize, ms: impl Fn(usize) -> f64) -> Workload {
    let at = |h: usize| format!("2026-10-{:02}T{:02}:00:00Z", 10 + h / 24, h % 24);
    let first = 60 - hours;
    let mut w = workload();
    w.window_start = Some(at(first));
    w.timeline = Some(culprit_model::workload::Timeline {
        source: Default::default(),
        starts: (first..60).map(at).collect(),
        end: at(60),
        time_ms: (first..60).map(|h| Some(ms(60 - h))).collect(),
        executions: vec![Some(0.0); hours],
        unknown: None,
    });
    w
}

#[test]
fn database_time_compares_the_last_24_hours_with_the_24_before() {
    // 49 hours of history: 200 ms an hour in the last day, 100 in the day before, an hour older than that.
    let w = hourly(49, |ago| if ago <= 24 { 200.0 } else { 100.0 });
    let day = day_over_day(&w).expect("a day");
    assert_eq!(day, DigestDay { last_ms: 4_800.0, before_ms: Some(2_400.0) });
    assert_eq!(
        day_sentence(&day),
        "Database time: 4.8 s in the last 24 hours, up 2.0× from the 24 hours before (2.4 s)."
    );
    // A bucket that straddles a cut counts in proportion: the window starts half way into the first bucket.
    let mut w = hourly(48, |_| 100.0);
    if let Some(t) = w.timeline.as_mut() {
        t.starts[0] = "2026-10-10T11:30:00Z".into();
    }
    let day = day_over_day(&w).expect("a day");
    assert_eq!(day.last_ms, 2_400.0);
    assert!((day.before_ms.expect("day before") - 2_400.0).abs() < 1e-6);
}

#[test]
fn a_day_holding_a_lower_bound_is_not_compared() {
    // The bucket 30 hours ago holds only a lower bound (a running total fell without a reset): the day before has
    // no total to compare; one 3 hours ago leaves the last day without one either.
    let mut w = hourly(49, |_| 100.0);
    let mark = |w: &mut Workload, ago: usize| {
        let t = w.timeline.as_mut().unwrap();
        let mut unknown = t.unknown.clone().unwrap_or_else(|| vec![false; t.starts.len()]);
        let at = t.starts.len() - ago;
        unknown[at] = true;
        t.unknown = Some(unknown);
    };
    mark(&mut w, 30);
    let day = day_over_day(&w).expect("the last day is whole");
    assert_eq!(day.before_ms, None);
    mark(&mut w, 3);
    assert_eq!(day_over_day(&w), None);
}

#[test]
fn database_time_without_two_days_of_history() {
    let day = day_over_day(&hourly(30, |_| 100.0)).expect("a day");
    assert_eq!(day.before_ms, None);
    assert_eq!(day_sentence(&day), "Database time: 2.4 s in the last 24 hours.");
    assert_eq!(day_over_day(&hourly(10, |_| 100.0)), None);
}

#[test]
fn database_time_says_how_much_it_moved() {
    let say = |last_ms, before_ms| day_sentence(&DigestDay { last_ms, before_ms: Some(before_ms) });
    assert!(
        say(13_500.0, 10_000.0).contains("up 35% from the 24 hours before (10.0 s)"),
        "{}",
        say(13_500.0, 10_000.0)
    );
    assert!(say(6_000.0, 10_000.0).contains("down 40% from"), "{}", say(6_000.0, 10_000.0));
    assert!(say(10_400.0, 10_000.0).contains("about the same as the 24 hours before"));
}

fn deadlock(at: &str, pattern: &str, objects: &[&str]) -> Deadlock {
    serde_json::from_value(serde_json::json!({
        "id": format!("dl-{at}"), "at": at, "source": "retained", "pattern": pattern, "objects": objects,
        "processes": [
            {"id": "p1", "victim": true, "statement": "UPDATE app.orders SET total = ? WHERE id = ?", "wait_mode": "U"},
            {"id": "p2", "victim": false, "statement": "SELECT total FROM app.orders WHERE id = ?", "wait_mode": "S"},
        ],
        "resources": [], "headline": "Two sessions waited on each other.", "explanation": "",
        "fixes": [{"title": "Touch rows in the same order", "detail": ""}],
    }))
    .expect("deadlock")
}

fn with_deadlocks(deadlocks: Vec<Deadlock>) -> DeadlockReport {
    DeadlockReport {
        scope: Some(culprit_model::MeasurementScope::Database),
        deadlocks,
        source: "retained".into(),
        since_hours: 48.0,
        ..Default::default()
    }
}

#[test]
fn masked_deadlock_tables_do_not_merge_independent_patterns() {
    let source = with_deadlocks(vec![
        deadlock("2026-10-11T11:00:00Z", "opposite-order", &["first.orders"]),
        deadlock("2026-10-11T10:00:00Z", "opposite-order", &["second.orders"]),
        deadlock("2026-10-11T09:00:00Z", "opposite-order", &["first.orders"]),
    ]);
    let original = &source;
    let mut displayed = original.clone();
    for deadlock in &mut displayed.deadlocks {
        deadlock.objects = vec!["….orders".into()];
    }
    let result = projected_deadlocks(Some(&displayed), Some(original), None, None, 10, str::to_owned);
    assert_eq!(result.count, Some(3));
    assert_eq!(result.patterns.iter().map(|p| p.count).collect::<Vec<_>>(), [2, 1]);
    assert!(result.patterns.iter().all(|pattern| pattern.tables == ["….orders"]));
}
