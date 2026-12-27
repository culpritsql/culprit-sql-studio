use super::*;
use culprit_check_kit::test_support::{FixtureScan, ScanFixture};
use culprit_model::LocalizedText;
use culprit_model::check_evidence::CheckStatus;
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
        recorded_work: None,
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
    let prior =
        DigestBaseline::from_scan(ScanReference::dated("2026-01-01T00:05:00Z"), before.iter().map(projected), &[]);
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

/// Whichever of the checks speaks for it, it is one statement that did much of the work.
#[test]
fn a_statement_is_neither_new_nor_fixed_when_another_check_speaks_for_it() {
    let [share, heavy, other] = ["share", "heavy", "other"].map(evidence);
    let id = |hash: &str| StatementId::HashOnly { hash: hash.into(), schema: None };
    let (known, unknown) = (id("0A"), id("0B"));
    let of = |finding, statement| DigestFindingInput { recorded_work: Some(statement), ..projected(finding) };
    let changes = |before: DigestFindingInput<'_, ()>, now: DigestFindingInput<'_, ()>| {
        let prior = DigestBaseline::from_scan(ScanReference::dated("2026-01-01T00:05:00Z"), [before].into_iter(), &[]);
        let changes = prior.changes(std::slice::from_ref(&now), &[&now], 5, |_| true, |_, _, _| None);
        (changes.new.len(), changes.fixed.len(), changes.worse.len())
    };
    assert_eq!(changes(of(&share, &known), of(&heavy, &known)), (0, 0, 0));
    assert_eq!(changes(of(&heavy, &known), of(&share, &known)), (0, 0, 0));
    let severe = Finding { severity: Severity::High, ..evidence("heavy") };
    assert_eq!(changes(of(&share, &known), of(&severe, &known)), (0, 0, 1));
    assert_eq!(changes(of(&share, &known), of(&other, &unknown)), (1, 1, 0));
}

/// The earlier report found it too, but its list was full. So it isn't new, but the reader hasn't seen it yet.
#[test]
fn a_finding_that_climbs_onto_the_list_is_worse_and_not_new() {
    let [back, new] = [evidence("back"), evidence("new")];
    let assessment = CheckAssessment {
        check: back.check.clone(),
        title: String::new(),
        status: CheckStatus::Findings,
        reason: None,
        reason_about: Vec::new(),
        assessed_queries: Vec::new(),
        unlisted: vec![back.id.clone()],
        limits: Vec::new(),
    };
    let prior =
        DigestBaseline::from_scan(ScanReference::dated("2026-01-01T00:05:00Z"), std::iter::empty(), &[assessment]);
    let inputs = [projected(&back), projected(&new)];
    let changes = prior.changes(&inputs, &inputs.iter().collect::<Vec<_>>(), 3, |_| false, |_, _, _| None);
    assert_eq!(changes.new.iter().map(|row| row.id.as_str()).collect::<Vec<_>>(), ["test:new"]);
    let [climbed] = changes.worse.as_slice() else { panic!("{:?}", changes.worse) };
    assert_eq!((climbed.id.as_str(), climbed.was), ("test:back", None));
    assert!(climbed.note.as_deref().is_some_and(|note| note.contains("didn't list it")), "{climbed:?}");
}

#[test]
fn a_digest_says_when_it_does_not_have_every_finding() {
    let fixture = ScanFixture::healthy().admit();
    let note = |unlisted: &[&str]| {
        let assessment = CheckAssessment {
            check: culprit_model::CheckId::parse("test").unwrap(),
            title: String::new(),
            status: CheckStatus::Findings,
            reason: None,
            reason_about: Vec::new(),
            assessed_queries: Vec::new(),
            unlisted: unlisted.iter().map(|subject| evidence(subject).id).collect(),
            limits: Vec::new(),
        };
        let input = DigestComposeInput::<()> {
            base: fixture.base(),
            findings: &[],
            assessments: &[assessment],
            headline: "",
            measurement: None,
            baseline: None,
            top_queries: Vec::new(),
            index_advice: Default::default(),
            deadlocks: Default::default(),
            top: 3,
        };
        compose(input, |_| false, |_, _, _| None).unlisted_note
    };
    assert_eq!(note(&[]), None);
    assert!(note(&["a", "b"]).is_some_and(|note| note.contains("up to 2 more findings")));
}

#[test]
fn ambiguous_or_imported_event_evidence_cannot_authorize_growth() {
    let repeated = [evidence("same"), evidence("same")];
    let reference = ScanReference::dated("2026-01-01T00:05:00Z");
    let inputs = repeated.each_ref().map(projected);
    for (prior, current) in [
        (DigestBaseline::from_scan(reference.clone(), repeated.iter().map(projected), &[]), &inputs[..1]),
        (DigestBaseline::from_scan(reference.clone(), repeated[..1].iter().map(projected), &[]), &inputs[..]),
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
    let prior = DigestBaseline::from_scan(reference.clone(), before.iter().map(projected), &[]);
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
        note: None,
        also: Vec::new(),
        count: None,
        count_since: None,
        queries: vec!["42".into()],
        plan_baseline: Some(PlanBaseline {
            query: "42".into(),
            mean_ms: 20.0,
            observed_until: "2026-01-01T00:00:00Z".into(),
        }),
        recorded_work: None,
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
        note: Some(LocalizedText::engine("Instance-wide.")),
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
fn deadlock_tables_shown_alike_do_not_merge_independent_patterns() {
    let source = with_deadlocks(vec![
        deadlock("2026-10-11T11:00:00Z", "opposite-order", &["first.orders"]),
        deadlock("2026-10-11T10:00:00Z", "opposite-order", &["second.orders"]),
        deadlock("2026-10-11T09:00:00Z", "opposite-order", &["first.orders"]),
    ]);
    let original = &source;
    let mut displayed = original.clone();
    for deadlock in &mut displayed.deadlocks {
        deadlock.objects = vec!["orders".into()];
    }
    let result = projected_deadlocks(Some(&displayed), Some(original), None, None, 10, str::to_owned);
    assert_eq!(result.count, Some(3));
    assert_eq!(result.patterns.iter().map(|p| p.count).collect::<Vec<_>>(), [2, 1]);
    assert!(result.patterns.iter().all(|pattern| pattern.tables == ["orders"]));
}

#[test]
fn a_day_moves_from_a_tenth_and_from_twice_as_a_factor() {
    let say = |last_ms: f64, before_ms: f64| day_sentence(&DigestDay { last_ms, before_ms: Some(before_ms) });
    let expect = |last: f64, words: &str| assert!(say(last, 10_000.0).contains(words), "{}", say(last, 10_000.0));
    expect(20_000.0, "up 2.0×");
    expect(19_900.0, "up 99%");
    expect(11_001.0, "up 10%");
    expect(10_990.0, "about the same");
    expect(9_010.0, "about the same");
    expect(8_999.0, "down 10%");
    // Under a second in both days a ratio is noise.
    assert!(say(800.0, 200.0).contains("up 4.0×"), "{}", say(800.0, 200.0));
    for small in [say(799.0, 200.0), say(5_000.0, 0.0)] {
        assert!(!small.contains('×') && !small.contains('%') && !small.contains("same"), "{small}");
    }
}

fn changes(
    before: &[Finding<()>],
    now: &[DigestFindingInput<'_, ()>],
    top: usize,
) -> [Vec<(String, Option<Severity>)>; 3] {
    let prior =
        DigestBaseline::from_scan(ScanReference::dated("2026-01-01T00:05:00Z"), before.iter().map(projected), &[]);
    let active: Vec<_> = now.iter().filter(|input| input.evidence.is_actionable()).collect();
    let changes = prior.changes(now, &active, top, |_| true, |_, _, _| None);
    assert!(changes.again.is_empty());
    [changes.new, changes.fixed, changes.worse]
        .map(|findings| findings.into_iter().map(|finding| (finding.id, finding.was)).collect())
}

#[test]
fn a_finding_is_worse_only_when_its_grade_rose_from_one_that_needed_attention() {
    let graded = |severity| Finding { severity, ..evidence("known") };
    let worse = |before: Finding<()>, now: Severity, events: Option<f64>| {
        let now = graded(now);
        changes(&[before], &[DigestFindingInput { event_count: events, ..projected(&now) }], 5)
    };
    use Severity::{High, Low, Medium};
    let known = |was| vec![("test:known".to_owned(), was)];
    assert_eq!(worse(graded(Medium), High, None), [vec![], vec![], known(Some(Medium))]);
    assert_eq!(worse(graded(Medium), Medium, None), [vec![], vec![], vec![]]);
    assert_eq!(worse(graded(Medium), Low, None), [vec![], vec![], vec![]]);
    // How often a counted event came tells its own story.
    assert_eq!(worse(graded(Medium), High, Some(3.0)), [vec![], vec![], vec![]]);
    // What was only information before is new now, and not worse.
    let context = || Finding { actionability: Actionability::Information, ..graded(Medium) };
    assert_eq!(worse(context(), High, None), [known(None), vec![], vec![]]);
    assert_eq!(worse(context(), High, Some(3.0)), [vec![], vec![], vec![]]);
}

#[test]
fn new_and_fixed_findings_are_the_ones_only_one_scan_has() {
    let (before, now) = (["a", "b", "c", "d"].map(evidence), ["c", "d", "e", "f"].map(evidence));
    let now = now.each_ref().map(projected);
    let ids = |names: &[&str]| names.iter().map(|name| (format!("test:{name}"), None)).collect::<Vec<_>>();
    assert_eq!(changes(&before, &now, 5), [ids(&["e", "f"]), ids(&["a", "b"]), vec![]]);
    assert_eq!(changes(&before, &now, 1), [ids(&["e"]), ids(&["a"]), vec![]]);
}

#[test]
fn findings_about_one_subject_share_an_item_and_unnamed_subjects_do_not() {
    let about = |subject: &str, kind: SubjectKind, name: &str| {
        let mut finding = evidence(subject);
        finding.subject = culprit_model::finding::Subject { kind, name: name.into() };
        finding
    };
    let findings = [
        about("a", SubjectKind::Query, "7"),
        about("b", SubjectKind::Table, "7"),
        about("c", SubjectKind::Query, "7"),
        about("d", SubjectKind::Setting, "7"),
        about("e", SubjectKind::Setting, "7"),
        about("f", SubjectKind::Table, "7"),
    ];
    let inputs = findings.each_ref().map(projected);
    let listed = |top: usize| {
        let items = grouped(&inputs.iter().collect::<Vec<_>>(), top);
        items.into_iter().map(|item| (item.id, item.also.len())).collect::<Vec<_>>()
    };
    let item = |name: &str, also: usize| (format!("test:{name}"), also);
    assert_eq!(listed(5), [item("a", 1), item("b", 1), item("d", 0), item("e", 0)]);
    assert_eq!(listed(2), [item("a", 1), item("b", 1)]);
}

/// Three statements of the application, the last one seen `last_seen`.
fn statements(last_seen: &str) -> FixtureScan {
    [("light", 100.0), ("heavy", 300.0), ("unused", 0.0), ("gone", 600.0)]
        .into_iter()
        .fold(ScanFixture::healthy(), |scan, (id, total)| {
            scan.query(id, "SELECT total\nFROM app.orders WHERE id = 7", |query| {
                query.total_time_ms = total;
                query.mean_time_ms = total / query.executions;
                query.last_seen = Some(if id == "gone" { last_seen } else { ScanFixture::TAKEN_AT }.into());
            })
        })
        .admit()
}

fn heaviest(
    scan: &FixtureScan,
    display: Option<&Workload>,
    findings: &[DigestFindingInput<'_, ()>],
) -> culprit_model::Result<Vec<DigestTopQuery>> {
    let fields = scan.base().fields();
    DigestWorkload {
        observed: fields.workload.as_ref(),
        sources: &fields.sources,
        display,
        engine: scan.engine(),
        policies: scan.policies(),
    }
    .heaviest(findings, 5)
}

#[test]
fn the_heaviest_statements_come_first_and_stopped_ones_last() {
    let listed = |last_seen: &str| {
        let scan = statements(last_seen);
        let top = heaviest(&scan, scan.base().fields().workload.as_ref(), &[]).unwrap();
        top.into_iter().map(|query| (query.id, query.db_time_share, query.stopped)).collect::<Vec<_>>()
    };
    let row = |id: &str, share: f64, stopped| (id.to_owned(), Some(share), stopped);
    let running = [row("gone", 0.6, false), row("heavy", 0.3, false), row("light", 0.1, false)];
    assert_eq!(listed(ScanFixture::TAKEN_AT), running);
    let stopped = [row("heavy", 0.3, false), row("light", 0.1, false), row("gone", 0.6, true)];
    assert_eq!(listed("2026-10-08T12:00:00Z"), stopped);
}

#[test]
fn a_statement_lists_the_findings_about_it() {
    let scan = statements(ScanFixture::TAKEN_AT);
    let mut names = evidence("other");
    names.subject.kind = SubjectKind::Table;
    names.queries = vec![QueryRef { id: "heavy".into(), plan_node: None, note: None }];
    let mut table = evidence("heavy");
    table.id = culprit_model::FindingId::parse("test:a-table").unwrap();
    table.subject.kind = SubjectKind::Table;
    let quiet = Finding { inactive: true, ..evidence("light") };
    let findings = [evidence("heavy"), names, table, quiet];
    let inputs = findings.each_ref().map(projected);
    let top = heaviest(&scan, scan.base().fields().workload.as_ref(), &inputs).unwrap();
    let about = |id: &str| top.iter().find(|query| query.id == id).unwrap().findings.clone();
    assert_eq!(about("heavy"), ["test:heavy", "test:other"]);
    assert_eq!(about("light"), [""; 0]);
}

#[test]
fn a_display_of_other_statements_is_refused() {
    let scan = statements(ScanFixture::TAKEN_AT);
    let workload = scan.base().fields().workload.as_ref().unwrap();
    assert!(heaviest(&scan, None, &[]).is_err());
    let mut shorter = workload.clone();
    shorter.queries.pop();
    assert!(heaviest(&scan, Some(&shorter), &[]).is_err());
    let mut renamed = workload.clone();
    renamed.queries[0].id = "another".into();
    assert!(heaviest(&scan, Some(&renamed), &[]).is_err());
    let mut reworded = workload.clone();
    reworded.queries[1].text = "SELECT 1".into();
    assert_eq!(heaviest(&scan, Some(&reworded), &[]).unwrap()[1].statement, "SELECT 1");
}

fn grouped_deadlocks(report: &DeadlockReport, previous: Option<&str>, top: usize) -> DigestDeadlocks {
    deadlocks(Some(report), None, previous, top, str::to_owned)
}

#[test]
fn deadlocks_of_one_pattern_on_the_same_tables_are_one_entry() {
    let report = with_deadlocks(vec![
        deadlock("2026-10-10T20:00:00Z", "key-lookup", &["b"]),
        deadlock("2026-10-11T09:00:00Z", "opposite-order", &["b", "a"]),
        deadlock("2026-10-11T11:00:00Z", "opposite-order", &["a", "b"]),
        deadlock("2026-10-11T10:00:00Z", "opposite-order", &["a", "b"]),
        deadlock("2026-10-11T08:00:00Z", "key-lookup", &["c"]),
    ]);
    let digest = grouped_deadlocks(&report, Some("2026-10-11T09:00:00Z"), 5);
    assert_eq!((digest.count, digest.new_since), (Some(5), Some(2)));
    assert_eq!(digest.latest_at.as_deref(), Some("2026-10-11T11:00:00Z"));
    let groups: Vec<_> = digest
        .patterns
        .iter()
        .map(|group| (group.tables.join(","), group.count, group.latest_at.as_deref().unwrap()))
        .collect();
    assert_eq!(
        groups,
        [
            ("a,b".to_owned(), 3, "2026-10-11T11:00:00Z"),
            ("c".to_owned(), 1, "2026-10-11T08:00:00Z"),
            ("b".to_owned(), 1, "2026-10-10T20:00:00Z"),
        ]
    );
    assert_eq!(digest.patterns[0].lock_modes, ["U", "S"]);
    assert_eq!(grouped_deadlocks(&report, None, 1).patterns.len(), 1);
    assert_eq!(grouped_deadlocks(&report, None, 1).new_since, None);
}

#[test]
fn two_different_statements_of_a_deadlock_are_shown() {
    let shown = |texts: &[&str]| {
        let mut report = with_deadlocks(vec![deadlock("2026-10-11T09:00:00Z", "cycle", &["a"])]);
        let process = report.deadlocks[0].processes[0].clone();
        report.deadlocks[0].processes = texts
            .iter()
            .map(|text| {
                let mut process = process.clone();
                process.statement = Some((*text).into());
                process
            })
            .collect();
        grouped_deadlocks(&report, None, 5).patterns.remove(0).statements
    };
    assert_eq!(shown(&["x", "x", "y"]), ["x", "y"]);
    assert_eq!(shown(&["x", "y", "z"]), ["x", "y"]);
    assert_eq!(shown(&["", "z"]), ["z"]);
}

/// No deadlock in a complete history is none. A counter, a note or a short history may know of others.
#[test]
fn an_empty_history_is_a_zero_only_when_it_is_complete() {
    let count = |change: fn(&mut DeadlockReport)| {
        let mut report = with_deadlocks(Vec::new());
        change(&mut report);
        grouped_deadlocks(&report, None, 5).count
    };
    assert_eq!(count(|_| ()), Some(0));
    assert_eq!(count(|report| report.counted = Some(3.0)), None);
    assert_eq!(count(|report| report.note = Some(LocalizedText::engine("Read in part."))), None);
    assert_eq!(count(|report| report.recent_only = true), None);
    let one = |report: &mut DeadlockReport| report.deadlocks = vec![deadlock("2026-10-11T09:00:00Z", "cycle", &["a"])];
    let mut counted = with_deadlocks(Vec::new());
    one(&mut counted);
    counted.counted = Some(3.0);
    counted.recent_only = true;
    let digest = grouped_deadlocks(&counted, Some("2026-10-11T08:00:00Z"), 5);
    assert_eq!((digest.count, digest.new_since), (Some(1), Some(1)));
}

#[test]
fn a_digest_counts_what_needs_attention_by_grade() {
    let scan = statements(ScanFixture::TAKEN_AT);
    let findings = [
        Finding { severity: Severity::High, ..evidence("a") },
        Finding { severity: Severity::Low, ..evidence("b") },
        Finding { severity: Severity::Low, ..evidence("c") },
        evidence("d"),
        Finding { inactive: true, ..evidence("e") },
        Finding { actionability: Actionability::Information, ..evidence("f") },
    ];
    let inputs = findings.each_ref().map(projected);
    let digest = compose(
        DigestComposeInput {
            base: scan.base(),
            findings: &inputs,
            assessments: &[],
            headline: "One thing to look at.",
            measurement: None,
            baseline: None,
            top_queries: Vec::new(),
            index_advice: Default::default(),
            deadlocks: Default::default(),
            top: 3,
        },
        |_| panic!("no earlier scan"),
        |_, _, _| panic!("no earlier scan"),
    );
    let counts = digest.counts;
    assert_eq!((counts.active, counts.high, counts.medium, counts.low, counts.stopped), (4, 1, 1, 2, 1));
    assert_eq!((digest.top.len(), digest.findings.len()), (3, 5));
    assert!(digest.since.is_none() && digest.day.is_none());
}
