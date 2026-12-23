use super::*;
use culprit_check_kit::test_support::{FixtureScan, ScanFixture, profile::PROFILE};
use culprit_model::{
    LocalizedText, SignalScope,
    profile::{NativeReadingPresentation, ReportingProfile},
    resources::{SignalRule, SignalUnit, signal_id},
    waits::{ActivityEvent, ActivityPeriod, QueryWaitCoverage},
    workload::CounterScope,
};

#[test]
fn mean_recorded_ms_rejects_zero_negative_and_non_finite_values() {
    assert_eq!(mean_recorded_ms(100.0, 0.0), None);
    assert_eq!(mean_recorded_ms(100.0, -5.0), None);
    assert_eq!(mean_recorded_ms(f64::NAN, 10.0), None);
    assert_eq!(mean_recorded_ms(f64::INFINITY, 10.0), None);
    assert_eq!(mean_recorded_ms(250.0, 10.0), Some(25.0));
}

#[test]
fn one_line_collapses_whitespace_and_truncates_with_ellipsis() {
    assert_eq!(one_line("SELECT\n  a,\n  b\nFROM t", 40), "SELECT a, b FROM t");
    assert_eq!(one_line("SELECT long_column_name FROM orders", 12), "SELECT long…");
}

/// Waits are measured since startup, unless statements carry their own.
static MEASURES_WAITS: Profile = Profile {
    reporting: &ReportingProfile {
        native_readings: Some(&NativeReadingPresentation {
            signal_rules: &[SignalRule::new(signal_id::MEMORY_GRANTS_PENDING)],
            constraints: None,
            scoped_signal_label: |_, _| None,
            storage_file_label: |_, _, _| unreachable!(),
            wait_report_scope_and_source: |period, attributed| {
                let scope = if attributed { WaitScope::Window } else { WaitScope::SinceStartup };
                (scope, format!("{:?} hours", period.workload_hours))
            },
            missing_storage_latency_reason: |_, _, _| unreachable!(),
            missing_connection_signal_reason: |_| unreachable!(),
            missing_unfinished_runs_reason: |_, _, _| unreachable!(),
        }),
        wait_not_per_statement: |_, category| format!("{category} isn't kept per statement"),
        ..*PROFILE.reporting
    },
    ..PROFILE
};

const GOVERNED: WaitMechanism =
    WaitMechanism::LogRateGovernance(culprit_model::waits::LogRateGovernanceReason::LogServiceDestage);

fn wait(class: WaitClass, native: &str, ms: f64) -> WaitStat {
    WaitStat { mechanism: None, category: Some(class), wait_type: Some(native.into()), wait_ms: Some(ms), tasks: None }
}

fn waited(waits: Vec<WaitStat>) -> ScanFixture {
    ScanFixture::of(&MEASURES_WAITS).with(|fields| fields.waits = waits)
}

/// 10 runs that waited `ms` in all for `class`.
fn statement(scan: ScanFixture, id: &str, class: WaitClass, ms: f64) -> ScanFixture {
    scan.query(id, "SELECT id FROM app.orders WHERE id = 7", |query| {
        query.executions = 10.0;
        query.waits = vec![wait(class, "native", ms)];
    })
}

fn native(native: &str) -> Option<WaitMechanism> {
    match native {
        "governed" | "governed too" => Some(GOVERNED),
        "output" => Some(WaitMechanism::ClientResultOutput),
        _ => None,
    }
}

fn explained(scan: &FixtureScan, activity: Option<ActivityReport>) -> Option<WaitsReport> {
    let fields = scan.base().fields();
    explain(WaitsInput {
        engine: scan.engine(),
        server: &fields.server,
        waits: &fields.waits,
        workload: fields.workload.as_ref(),
        display_workload: fields.workload.as_ref(),
        pressure: fields.pressure.as_ref(),
        native_wait_mechanism: &native,
        plan_rules: &PlanAnalysisPolicy::DEFAULT,
        activity,
        engine_notes: &|scope| vec![format!("{scope:?}")],
    })
}

fn report(scan: ScanFixture) -> WaitsReport {
    explained(&scan.admit(), None).expect("waits to explain")
}

fn category(scan: ScanFixture, key: WaitClass) -> WaitCategory {
    let mut found = report(scan).categories;
    found.retain(|category| category.key == key);
    assert_eq!(found.len(), 1);
    found.remove(0)
}

fn history(events: Vec<ActivityEvent>) -> ActivityHistory {
    ActivityHistory {
        period: ActivityPeriod {
            source: LocalizedText::engine("Recorded activity"),
            requested_start: ScanFixture::WINDOW_START.into(),
            requested_end: ScanFixture::TAKEN_AT.into(),
            first_sample: None,
            last_sample: Some("the last one".into()),
            scope: CounterScope::Node,
            nodes: Vec::new(),
            observations: 0.0,
            weighted_observations: 0.0,
            partial: false,
            notes: vec![LocalizedText::engine("Sampled every second")],
        },
        events,
    }
}

fn event(category: &str, query: Option<&str>, weight: f64) -> ActivityEvent {
    ActivityEvent {
        category: category.into(),
        component: "node".into(),
        wait_event: "native".into(),
        query_id: query.map(Into::into),
        node: None,
        observations: 1.0,
        weighted_observations: weight,
    }
}

fn sampled(events: Vec<ActivityEvent>) -> ActivityReport {
    activity(&history(events), [("q1", "SELECT  1\n FROM a")].into_iter(), |class| class.key().into())
}

#[test]
fn categories_are_listed_longest_first_with_their_share_and_longest_native_wait() {
    let report = report(waited(vec![
        wait(WaitClass::Lock, "short", 10.0),
        wait(WaitClass::Io, "read", 60.0),
        wait(WaitClass::Lock, "long", 20.0),
        wait(WaitClass::Io, "write", 10.0),
        wait(WaitClass::Cpu, "none", 0.0),
    ]));
    let listed: Vec<_> =
        report.categories.iter().map(|row| (row.key, row.wait_ms, row.share, row.top_wait.as_deref())).collect();
    assert_eq!(listed, [(WaitClass::Io, 70.0, 0.7, Some("read")), (WaitClass::Lock, 30.0, 0.3, Some("long"))]);
    assert_eq!(report.total_ms, Some(100.0));
    assert_eq!(report.scope, WaitScope::SinceStartup);
    assert_eq!(report.notes.last().map(String::as_str), Some("SinceStartup"));
    assert!(report.categories.iter().all(|row| row.queries.is_empty()));
    let attribution = report.categories[1].attribution.as_deref();
    assert_eq!(attribution, Some(format!("{} isn't kept per statement", WaitClass::Lock.key()).as_str()));
}

#[test]
fn an_unmeasured_wait_leaves_the_total_open() {
    let mut unread = wait(WaitClass::Lock, "unread", 0.0);
    unread.wait_ms = None;
    let report = report(waited(vec![wait(WaitClass::Io, "read", 60.0), unread]));
    assert_eq!(report.total_ms, None);
    assert_eq!(report.categories.len(), 1);
}

#[test]
fn without_a_measured_wait_only_sampled_activity_is_left_to_explain() {
    let quiet = waited(vec![wait(WaitClass::Io, "read", 0.0)]).admit();
    assert!(explained(&quiet, None).is_none());
    let report = explained(&quiet, Some(sampled(vec![event("io", None, 3.0)]))).unwrap();
    assert_eq!(report.scope, WaitScope::Sampled);
    assert_eq!(report.total_ms, None);
    assert!(report.categories.is_empty());
    assert_eq!(report.notes, ["Sampled every second"]);
    assert_eq!(report.source, "Recorded activity; retained observations unavailable to the last one");
    assert_eq!(report.activity.unwrap().categories.len(), 1);
    // A statement's own wait is measured, whatever the server's totals say.
    let attributed = statement(waited(Vec::new()), "q1", WaitClass::Io, 5.0).admit();
    let report = explained(&attributed, Some(sampled(vec![event("io", None, 3.0)]))).unwrap();
    assert_eq!(report.scope, WaitScope::Window);
    assert_eq!(report.total_ms, None);
}

#[test]
fn the_scope_follows_the_statements_that_waited() {
    let basis = |scan: ScanFixture| {
        let scan = scan.admit();
        let basis = basis_from_scan(&scan.scan()).unwrap();
        (basis.scope, basis.source, basis.total_ms)
    };
    let server = || waited(vec![wait(WaitClass::Io, "read", 60.0)]);
    let hours = || "Some(240.0) hours".to_owned();
    assert_eq!(basis(statement(server(), "q1", WaitClass::Io, 1.0)), (WaitScope::Window, hours(), Some(60.0)));
    assert_eq!(basis(statement(server(), "q1", WaitClass::Io, 0.0)), (WaitScope::SinceStartup, hours(), Some(60.0)));
    // Asking for a plan isn't the application's work.
    let explained = statement(server(), "q1", WaitClass::Io, 1.0)
        .with(|fields| fields.workload.as_mut().unwrap().queries[0].text = "EXPLAIN SELECT 1".into());
    assert_eq!(basis(explained).0, WaitScope::SinceStartup);
}

#[test]
fn the_heaviest_statements_of_a_category_are_listed_down_to_a_two_hundredth() {
    let listed = |waits: &[f64]| {
        let scan = waits.iter().enumerate().fold(waited(vec![wait(WaitClass::Io, "read", 60.0)]), |scan, (n, ms)| {
            statement(scan, &format!("q{n}"), WaitClass::Io, *ms)
        });
        category(scan, WaitClass::Io).queries.into_iter().map(|query| query.id).collect::<Vec<_>>()
    };
    assert_eq!(listed(&[5.0, 995.0]), ["q1", "q0"]);
    assert_eq!(listed(&[4.9, 995.1]), ["q1"]);
    assert_eq!(listed(&[0.0, 995.0]), ["q1"]);
    assert_eq!(listed(&[10.0; 13]).len(), 12);
    // The heaviest stays even where many statements share the time.
    assert_eq!(listed(&[1.0; 300]), ["q0"]);
}

#[test]
fn a_statement_says_what_one_run_waited_and_returned() {
    let query = |executions: f64, rows: Option<f64>| {
        let scan =
            statement(waited(vec![wait(WaitClass::Io, "read", 60.0)]), "q1", WaitClass::Io, 50.0).with(|fields| {
                let query = &mut fields.workload.as_mut().unwrap().queries[0];
                query.executions = executions;
                query.rows = rows;
            });
        let query = category(scan, WaitClass::Io).queries.remove(0);
        (query.mean_recorded_ms, query.rows_per_run)
    };
    assert_eq!(query(10.0, Some(30.0)), (Some(5.0), Some(3.0)));
    assert_eq!(query(10.0, None), (Some(5.0), None));
    assert_eq!(query(0.0, Some(30.0)), (None, None));
}

#[test]
fn incomplete_attribution_is_said() {
    let noted = |coverage: Option<QueryWaitCoverage>| {
        let scan = statement(waited(Vec::new()), "q1", WaitClass::Io, 5.0)
            .with(|fields| fields.workload.as_mut().unwrap().queries[0].waits_coverage = coverage);
        report(scan).notes.contains(&t!("view.waits.note.observed_attribution"))
    };
    let coverage = |classes: &[WaitClass], complete| Some(QueryWaitCoverage { classes: classes.to_vec(), complete });
    assert!(!noted(coverage(&[WaitClass::Io], true)));
    assert!(noted(coverage(&[WaitClass::Io], false)));
    assert!(noted(coverage(&[WaitClass::Io, WaitClass::Io], true)));
    assert!(noted(None));
    let without = report(waited(vec![wait(WaitClass::Io, "read", 60.0)]));
    assert!(!without.notes.contains(&t!("view.waits.note.observed_attribution")));
    assert!(!without.notes.contains(&t!("view.waits.note.independent_totals")));
}

#[test]
fn a_native_mechanism_counts_only_where_its_wait_and_class_agree() {
    let typed = |class, native: &str, mechanism, ms| WaitStat { mechanism, ..wait(class, native, ms) };
    let governed = |native: &str, ms| typed(WaitClass::LogGovernance, native, Some(GOVERNED), ms);
    let found = category(
        waited(vec![
            governed("governed too", 5.0),
            governed("governed", 10.0),
            governed("governed", 20.0),
            governed("unknown", 100.0),
            governed("output", 100.0),
            governed("governed", 0.0),
            typed(WaitClass::LogGovernance, "governed", None, 100.0),
        ]),
        WaitClass::LogGovernance,
    );
    let [row] = found.mechanisms.as_slice() else { panic!("one mechanism: {:?}", found.mechanisms) };
    assert_eq!((row.mechanism, row.wait_ms), (GOVERNED, 35.0));
    assert_eq!(row.native_types, ["governed", "governed too"]);
    assert!(found.detail.unwrap().contains("(governed, governed too)"));
    // The same wait counted under another class proves no mechanism of it.
    let misfiled = typed(WaitClass::Network, "governed", Some(GOVERNED), 10.0);
    assert!(category(waited(vec![misfiled]), WaitClass::Network).mechanisms.is_empty());
    let output = typed(WaitClass::Network, "output", Some(WaitMechanism::ClientResultOutput), 10.0);
    assert_eq!(category(waited(vec![output]), WaitClass::Network).mechanisms.len(), 1);
}

fn detail_of(class: WaitClass, change: impl FnOnce(&mut QueryStat)) -> String {
    let scan = statement(waited(vec![wait(class, "native", 60.0)]), "q1", class, 50.0)
        .with(|fields| change(&mut fields.workload.as_mut().unwrap().queries[0]));
    category(scan, class).detail.expect("a sentence about the category")
}

#[test]
fn network_waits_name_result_sets_of_ten_thousand_rows() {
    let rows = |rows: Option<f64>| detail_of(WaitClass::Network, |query| query.rows = rows.map(|rows| rows * 10.0));
    assert!(rows(Some(10_000.0)).contains("1 query returns"), "{}", rows(Some(10_000.0)));
    assert!(rows(Some(9_999.0)).contains("rows per call"), "{}", rows(Some(9_999.0)));
    assert!(rows(None).contains("returned ? rows per call"), "{}", rows(None));
    let nobody = category(waited(vec![wait(WaitClass::Network, "native", 60.0)]), WaitClass::Network);
    assert_eq!(nobody.detail, None);
}

#[test]
fn disk_waits_say_the_pages_from_one_a_run() {
    let reads = |pages: Option<f64>| {
        detail_of(WaitClass::Io, |query| query.physical_reads = pages).contains("native page reads per execution")
    };
    assert!(reads(Some(10.0)));
    assert!(!reads(Some(9.0)));
    assert!(!reads(None));
}

#[test]
fn memory_waits_without_a_statement_say_how_many_wait_for_a_grant() {
    let memory = |pending: f64| {
        let scan = waited(vec![wait(WaitClass::Memory, "native", 60.0)])
            .signal(signal_id::MEMORY_GRANTS_PENDING, pending, SignalUnit::Count)
            .pressure(|pressure| {
                let signal = pressure.signals.last_mut().unwrap();
                signal.scope = SignalScope::Now;
                signal.measurement_scope = Some(culprit_model::MeasurementScope::Database);
            });
        category(scan, WaitClass::Memory).detail
    };
    assert_eq!(memory(0.0), None);
    assert!(memory(1.0).unwrap().starts_with("1 query was waiting for memory"));
    assert!(memory(2.0).unwrap().starts_with("2 queries were waiting for memory"));
}

/// A redacted scan may lack the statement: its number stands for it, never its text.
#[test]
fn a_statement_that_may_not_be_shown_is_named_by_its_number() {
    let scan = statement(waited(vec![wait(WaitClass::Lock, "native", 60.0)]), "q1", WaitClass::Lock, 50.0).admit();
    let fields = scan.base().fields();
    let mut hidden = fields.workload.clone().unwrap();
    hidden.queries[0].id = "other".into();
    let shown = |display: Option<&Workload>| {
        let mut report = explain(WaitsInput {
            engine: scan.engine(),
            server: &fields.server,
            waits: &fields.waits,
            workload: fields.workload.as_ref(),
            display_workload: display,
            pressure: None,
            native_wait_mechanism: &native,
            plan_rules: &PlanAnalysisPolicy::DEFAULT,
            activity: None,
            engine_notes: &|_| Vec::new(),
        })
        .unwrap();
        let category = report.categories.remove(0);
        (category.queries[0].text.clone(), category.detail.unwrap())
    };
    for display in [None, Some(&hidden)] {
        let (text, detail) = shown(display);
        assert_eq!(text, "");
        assert!(detail.starts_with("Query q1 "), "{detail}");
    }
    let (text, detail) = shown(fields.workload.as_ref());
    assert!(text.starts_with("SELECT id FROM app.orders"));
    assert!(!detail.starts_with("Query q1 "), "{detail}");
}

#[test]
fn sampled_activity_ranks_categories_and_their_statements_by_weight() {
    let report = sampled(vec![
        event("lock", Some("q1"), 1.0),
        event("io", Some("q2"), 2.0),
        event("io", Some("q1"), 4.0),
        event("io", Some("q1"), 2.0),
        event("io", None, 1.0),
    ]);
    assert_eq!((report.period.observations, report.period.weighted_observations), (5.0, 10.0));
    assert!(!report.period.partial);
    let [io, lock] = report.categories.as_slice() else { panic!("two categories") };
    assert_eq!((io.key, io.share, io.observations), (WaitClass::Io, 0.9, 4.0));
    assert_eq!(lock.key, WaitClass::Lock);
    assert_eq!(io.events.first().map(|event| event.weighted_observations), Some(4.0));
    let queries: Vec<_> = io.queries.iter().map(|query| (query.id.as_str(), query.weighted_observations)).collect();
    assert_eq!(queries, [("q1", 6.0), ("q2", 2.0)]);
    assert_eq!(io.queries[0].share_of_category, 6.0 / 9.0);
    assert_eq!(io.queries[0].text.as_deref(), Some("SELECT 1 FROM a"));
    assert_eq!(io.queries[1].text, None);
}

#[test]
fn a_sample_that_was_not_counted_makes_the_activity_partial() {
    for (observations, weight) in
        [(1.0, 0.0), (1.0, -1.0), (1.0, f64::NAN), (0.0, 1.0), (-1.0, 1.0), (f64::INFINITY, 1.0)]
    {
        let mut unusable = event("lock", None, weight);
        unusable.observations = observations;
        let report = sampled(vec![event("io", None, 1.0), unusable]);
        assert!(report.period.partial, "{observations} seen, weight {weight}");
        assert_eq!(report.categories.len(), 1);
        assert_eq!(report.period.weighted_observations, 1.0);
    }
    // Two huge weights each fit, and their sum doesn't.
    let report = sampled(vec![event("io", None, f64::MAX), event("lock", None, f64::MAX)]);
    assert!(report.period.partial);
    assert_eq!(report.categories.len(), 1);
    let mut often = event("lock", None, 1.0);
    often.observations = f64::MAX;
    let report = sampled(vec![often.clone(), often]);
    assert!(report.period.partial);
    assert_eq!(report.period.observations, f64::MAX);
}

#[test]
fn ten_thousand_samples_are_counted_and_the_rest_make_it_partial() {
    let report = |count: usize| sampled(vec![event("io", None, 1.0); count]).period;
    assert_eq!((report(10_000).observations, report(10_000).partial), (10_000.0, false));
    assert_eq!((report(10_001).observations, report(10_001).partial), (10_000.0, true));
}

#[test]
fn the_twelve_heaviest_sampled_statements_are_kept() {
    let events = (0..13).map(|n| event("io", Some(&format!("q{n}")), f64::from(n) + 1.0)).collect();
    let kept = &sampled(events).categories[0].queries;
    assert_eq!(kept.len(), 12);
    assert_eq!((kept[0].id.as_str(), kept[11].id.as_str()), ("q12", "q1"));
}
