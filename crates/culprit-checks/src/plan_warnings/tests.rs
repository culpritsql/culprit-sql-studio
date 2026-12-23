use culprit_check_kit::{
    plan_warnings::NativeWarning,
    test_support::{ScanFixture, findings, profile::PROFILE},
};
use culprit_model::{
    EngineId,
    finding::Finding,
    i18n::Message,
    message,
    plan::{InsightArea, NoNativePlanFacts, PlanRegistration, PortablePlanRule},
};

use super::*;

/// A value of the wrong type that the engine compares with `column`.
#[derive(EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
struct Mismatch {
    owner: EngineId,
    column: Option<&'static str>,
    stops_seek: bool,
    other_title: bool,
}

impl NativeWarning for Mismatch {
    fn meaning(&self) -> WarningAuthority {
        WarningAuthority {
            warning: PlanWarning::ImplicitConversion,
            subject: self.column.map(Into::into),
            subject_key: self.column.map(|column| format!("conversion:{column}")),
            grades_elapsed: self.stops_seek,
            informational: false,
            confidence: if self.stops_seek { Confidence::High } else { Confidence::Medium },
        }
    }
    fn metrics(&self) -> Vec<MetricEvidence> {
        Vec::new()
    }
    fn alternate_title(&self, subject: &str) -> Option<String> {
        self.other_title.then(|| t!("check.plan_warnings.title.statistics", query = subject))
    }
    fn word(&self, _: &Wording<'_>, query: &str, tense: &str) -> Words {
        Words {
            title: t!("check.plan_warnings.title.join_missing", query = query, tense = tense),
            summary: t!("check.plan_warnings.summary.unicode"),
            fix: Some(Fix { summary: t!("check.plan_warnings.fix.join_missing"), sql: None, cost: None }),
            ..Default::default()
        }
    }
}

fn mismatch(column: Option<&'static str>, stops_seek: bool) -> Mismatch {
    Mismatch { owner: PROFILE.id.clone(), column, stops_seek, other_title: false }
}

fn native(position: usize, warning: Mismatch) -> WarningRead {
    WarningRead { position, step: Some(7), evidence: WarningEvidence::Native(NativeNotice::new(Arc::new(warning))) }
}

/// `count` statements, each of which took `total_ms`.
fn statements(count: usize, total_ms: f64) -> ScanFixture {
    (1..=count).fold(ScanFixture::healthy(), |scan, n| {
        scan.query(&format!("q{n}"), &format!("SELECT total FROM app.orders WHERE id = {n}"), |query| {
            query.total_time_ms = total_ms;
            query.mean_time_ms = total_ms / query.executions;
        })
    })
}

fn reported(scan: ScanFixture, readings: Vec<WarningRead>) -> Vec<Finding> {
    let scan = scan.admit();
    findings(&scan, &PlanWarningsDiagnosis::bind(scan.contributed(readings)))
}

fn only(scan: ScanFixture, readings: Vec<WarningRead>) -> Finding {
    let Ok([finding]) = <[_; 1]>::try_from(reported(scan, readings)) else { panic!("one warning") };
    finding
}

fn insight(rule: culprit_model::plan::PlanRuleId, title: Message) -> PlanInsight {
    PlanInsight {
        rule,
        area: InsightArea::Memory,
        severity: Severity::Low,
        impact: 1.0,
        fixed_weight: false,
        nodes: vec![1],
        title: title.into(),
        detail: message!("check.plan_warnings.summary.unicode").into(),
        fix: message!("check.plan_warnings.fix.statistics").into(),
        fix_sql: None,
        verify: message!("check.plan_warnings.verify.rescan").into(),
        index_hint: None,
        scan_context: None,
    }
}

fn spill(minor: bool, seen: Option<PlanInsight>, feedback: Option<PlanInsight>) -> WarningRead {
    WarningRead { position: 0, step: Some(1), evidence: WarningEvidence::spill(minor, seen, feedback) }
}

#[test]
fn the_text_says_whether_its_tables_are_joined_on_something() {
    use JoinCondition::{CrossJoin, Missing, Present};
    for (text, condition) in [
        ("SELECT * FROM a JOIN b ON a.id = b.id", Present),
        ("SELECT * FROM a JOIN b USING (id)", Present),
        ("SELECT * FROM a JOIN b USING(id) JOIN c ON c.id = 1", Present),
        ("SELECT * FROM a JOIN b ON a.id = 1 JOIN c", Missing),
        ("SELECT * FROM a, b", Missing),
        ("SELECT * FROM a CROSS JOIN b", CrossJoin),
        ("SELECT * FROM a CROSS APPLY f(a.id)", CrossJoin),
        // An old-style join compares one table's column with another's.
        ("SELECT * FROM a, b WHERE a.id = b.a_id", Present),
        ("SELECT * FROM a, b WHERE app.a.id=[app].[b].[a_id]", Present),
        ("SELECT * FROM a, b WHERE _a.id = b._id", Present),
        ("SELECT * FROM a, b WHERE a.id = a.parent", Missing),
        ("SELECT * FROM a, b WHERE a.id = 7", Missing),
        ("SELECT * FROM a, b WHERE a.id = 1.5", Missing),
        ("SELECT * FROM a, b WHERE a.id = @p.x", Missing),
        ("SELECT * FROM a, b WHERE a.id = b.1", Missing),
        ("SELECT * FROM a, b WHERE a.id >= b.id", Missing),
        ("SELECT * FROM a, b WHERE a.id <> b.id", Missing),
        ("SELECT * FROM a, b WHERE a.id != b.id", Missing),
    ] {
        assert_eq!(join_condition(text), condition, "{text}");
    }
}

#[test]
fn a_dropped_join_condition_that_runs_cheaply_is_only_information() {
    let joined = |text: &str, cheap: bool| {
        let scan = ScanFixture::healthy().query("q1", text, |_| {});
        let finding =
            only(scan, vec![WarningRead { position: 0, step: None, evidence: WarningEvidence::Join { cheap } }]);
        (finding.actionability, finding.facts.advice.disposition, finding.title)
    };
    const JOINED: &str = "SELECT * FROM app.orders o JOIN app.customers c ON o.customer_id = c.id";
    let (action, disposition, title) = joined(JOINED, true);
    assert_eq!((action, disposition), (Actionability::Information, AdviceDisposition::NoChange));
    assert!(title.contains("'s plan joins two inputs"), "{title}");
    let (action, disposition, _) = joined(JOINED, false);
    assert_ne!(action, Actionability::Information);
    assert_eq!(disposition, AdviceDisposition::NoChange);
    let (action, disposition, title) = joined("SELECT * FROM app.orders, app.customers", true);
    assert_ne!(action, Actionability::Information);
    assert_ne!(disposition, AdviceDisposition::NoChange);
    assert!(title.contains(" joins tables without a join condition"), "{title}");
    let (action, _, title) = joined("SELECT * FROM app.orders CROSS JOIN app.customers", true);
    assert_ne!(action, Actionability::Information);
    assert!(title.contains(" asks for a cross join"), "{title}");
}

#[test]
fn only_a_spill_of_some_size_is_graded_by_the_time_of_its_statement() {
    let severity = |minor| only(statements(1, 100_000_000.0), vec![spill(minor, None, None)]).severity;
    assert_eq!(severity(false), Severity::High);
    assert_eq!(severity(true), Severity::Low);
}

#[test]
fn a_spill_is_told_by_its_insight_where_the_plan_has_one() {
    let told = |seen, feedback| only(statements(1, 1_000.0), vec![spill(false, seen, feedback)]);
    let seen = || insight(PortablePlanRule::Spill.id(), message!("check.plan_warnings.summary.a_column"));
    let plain = told(None, None);
    assert!(plain.title.ends_with("has a recorded spill warning"), "{}", plain.title);
    let native = told(Some(seen()), None);
    assert!(native.title.ends_with(": a column"), "{}", native.title);
    let detail = t!("check.plan_warnings.summary.unicode");
    assert_eq!(native.summary, detail);
    let fed =
        told(Some(seen()), Some(insight(PortablePlanRule::Spill.id(), message!("check.plan_warnings.metric.column"))));
    assert!(fed.summary.starts_with(&detail) && fed.summary != detail, "{}", fed.summary);
    let metric = "check.plan_warnings.metric.memory_feedback";
    assert!(fed.metrics.iter().any(|reading| reading.is(metric)));
    assert!(!native.metrics.iter().any(|reading| reading.is(metric)));
}

#[test]
fn a_statement_under_half_a_hundredth_of_the_time_is_left_out() {
    let told = |total_ms: f64, others: f64| {
        reported(statements(1, total_ms).other_work(others), vec![native(0, mismatch(None, true))]).len()
    };
    assert_eq!(told(500.0, 99_500.0), 1);
    assert_eq!(told(499.0, 99_501.0), 0);
}

#[test]
fn a_reading_of_a_statement_that_is_not_there_is_refused() {
    let scan = statements(1, 1_000.0).admit();
    let check = PlanWarningsDiagnosis::bind(scan.contributed(vec![native(1, mismatch(None, true))]));
    assert!(check.decide(&scan.scan()).is_err());
}

#[test]
fn statements_with_the_same_mismatch_share_a_finding() {
    let column = Some("app.orders.code");
    let shared = only(
        statements(3, 1_000.0),
        vec![native(0, mismatch(column, true)), native(1, mismatch(column, true)), native(1, mismatch(column, true))],
    );
    assert_eq!(shared.queries.iter().map(|query| query.id.as_str()).collect::<Vec<_>>(), ["q1", "q2"]);
    assert!(shared.title.contains("app.orders.code stops 2 queries from seeking an index"), "{}", shared.title);
    let own = t!("check.plan_warnings.summary.unicode");
    assert!(shared.summary.starts_with(&format!("{own} The same mismatch appears in 2 queries")), "{}", shared.summary);
    assert_eq!(shared.impact.db_time_share, Some(2.0 / 3.0));
    // Different columns, and one statement alone, keep their own.
    let apart = vec![native(0, mismatch(column, true)), native(1, mismatch(Some("app.orders.note"), true))];
    let apart = reported(statements(2, 1_000.0), apart);
    assert_eq!(apart.len(), 2);
    assert!(apart.iter().all(|finding| finding.summary == own && finding.queries.len() == 1));
    let nameless = vec![native(0, mismatch(None, true)), native(1, mismatch(None, true))];
    assert_eq!(reported(statements(2, 1_000.0), nameless).len(), 2);
}

/// What one statement's plan proves speaks for the others, whichever was read first.
#[test]
fn the_plan_that_proves_the_most_speaks_for_a_shared_mismatch() {
    let column = Some("app.orders.code");
    for order in [[true, false], [false, true]] {
        let readings = vec![native(0, mismatch(column, order[0])), native(1, mismatch(column, order[1]))];
        let shared = only(statements(2, 100_000_000.0), readings);
        assert_eq!((shared.confidence, shared.severity), (Confidence::High, Severity::High), "{order:?}");
        assert!(shared.title.contains("stops 2 queries from seeking"), "{}", shared.title);
    }
    let slows = |other_title: bool| {
        let warning = |position| native(position, Mismatch { other_title, ..mismatch(column, false) });
        only(statements(2, 100_000_000.0), vec![warning(0), warning(1)])
    };
    let slowed = slows(false);
    assert_eq!((slowed.confidence, slowed.severity), (Confidence::Medium, Severity::Low));
    assert!(slowed.title.contains("app.orders.code slows down 2 queries"), "{}", slowed.title);
    assert_eq!(slows(true).title, "The captured plan for app.orders.code reported a statistics warning");
}

/// Two statements that take nine minutes a day each take more than ten together.
#[test]
fn a_shared_mismatch_is_graded_by_the_time_of_all_its_statements() {
    let severity = |stops_seek: bool, count: usize| {
        let column = Some("app.orders.code");
        let readings = (0..count).map(|at| native(at, mismatch(column, stops_seek))).collect();
        only(statements(count, 5_400_000.0), readings).severity
    };
    assert_eq!(severity(true, 1), Severity::Medium);
    assert_eq!(severity(true, 2), Severity::High);
    assert_eq!(severity(false, 2), Severity::Low);
}

#[test]
fn statements_that_stopped_are_told_in_the_past() {
    let title = |stopped: &[usize], count: usize| {
        let scan = statements(2, 1_000.0).workload(|workload| {
            for query in &mut workload.queries {
                query.last_seen = Some(ScanFixture::TAKEN_AT.into());
            }
            stopped.iter().for_each(|at| workload.queries[*at].last_seen = Some("2026-10-08T12:00:00Z".into()));
        });
        let readings = (0..count).map(|at| native(at, mismatch(Some("app.orders.code"), true))).collect();
        only(scan, readings).title
    };
    assert!(title(&[0], 1).contains(" joined tables"), "{}", title(&[0], 1));
    assert!(title(&[], 1).contains(" joins tables"), "{}", title(&[], 1));
    assert!(title(&[0, 1], 2).contains(" stopped 2 queries"), "{}", title(&[0, 1], 2));
    assert!(title(&[0], 2).contains(" stops 2 queries"), "{}", title(&[0], 2));
}

#[test]
fn a_slow_log_only_knows_its_own_share() {
    let metrics = |kind: Option<WorkloadKind>, count: usize| {
        let readings = (0..count).map(|at| native(at, mismatch(Some("app.orders.code"), true))).collect();
        let scan = statements(2, 1_000.0).workload(|workload| workload.kind = kind);
        let finding = only(scan, readings);
        (finding.metrics.iter().map(|metric| metric.label.clone()).collect::<Vec<_>>(), finding.impact.label)
    };
    let (database, impact) = metrics(None, 1);
    let (logged, logged_impact) = metrics(Some(WorkloadKind::SlowLog), 1);
    assert_eq!(database.len(), 2);
    assert_ne!(database[0], logged[0]);
    assert_ne!(impact, logged_impact);
    let shared = |kind| metrics(kind, 2).0.len();
    assert_eq!((shared(None), shared(Some(WorkloadKind::SlowLog))), (3, 4));
}

#[test]
fn a_plan_is_read_with_its_owners_own_words() {
    let read = |warnings: Vec<PlanWarning>, on_step: bool, owned: bool| {
        let scan = ScanFixture::healthy()
            .full_scan("q1", "orders", "total > 5", |query| {
                let plan = query.plan.as_mut().unwrap();
                if on_step {
                    plan.root.warnings = warnings;
                } else {
                    plan.warnings = warnings;
                }
            })
            .admit();
        let queries = scan.native_queries::<NoNativePlanFacts>();
        let registrations: &[PlanRegistration<NoNativePlanFacts, EngineId>] = &[];
        let reads = WarningRead::from_query(scan.engine(), 0, &queries[0], scan.plans(), registrations, |_, _| {
            NativeWarnings {
                conversion: owned.then(|| (Some(3), Arc::new(mismatch(None, true)) as Arc<dyn NativeWarning>)),
                statistics: owned.then(|| Arc::new(mismatch(None, false)) as Arc<dyn NativeWarning>),
                feedback: None,
            }
        });
        reads
            .map(|read| {
                let kind = match read.evidence {
                    WarningEvidence::Native(_) => "native",
                    WarningEvidence::Spill(_) => "spill",
                    WarningEvidence::Join { .. } => "join",
                    WarningEvidence::MissingStatistics => "statistics",
                };
                (kind, read.step)
            })
            .collect::<Vec<_>>()
    };
    use PlanWarning::{MissingStatistics, NoJoinPredicate, Spill};
    assert_eq!(read(vec![], true, false), []);
    let all = || vec![Spill, NoJoinPredicate, MissingStatistics];
    assert_eq!(read(all(), true, false), [("spill", Some(1)), ("join", Some(1)), ("statistics", Some(1))]);
    assert_eq!(read(all(), false, false), [("spill", None), ("join", None), ("statistics", None)]);
    assert_eq!(read(vec![MissingStatistics], true, true), [("native", Some(3)), ("native", Some(1))]);
    assert_eq!(read(vec![Spill], true, true), [("native", Some(3)), ("spill", Some(1))]);
}

#[test]
fn missing_statistics_are_information_with_their_own_check() {
    let read = |evidence| only(statements(1, 1_000.0), vec![WarningRead { position: 0, step: None, evidence }]);
    let statistics = read(WarningEvidence::MissingStatistics);
    assert_eq!(statistics.actionability, Actionability::Information);
    assert!(statistics.verify[0].starts_with("Capture a newly compiled plan"), "{}", statistics.verify[0]);
    let join = read(WarningEvidence::Join { cheap: false });
    assert!(join.verify[0].starts_with("Re-scan after the change"), "{}", join.verify[0]);
}
