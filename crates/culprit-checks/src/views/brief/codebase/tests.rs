//! Each test looks for the words that only one piece of guidance has.
use super::*;
use crate::refine::test_support::{finding, subject};
use culprit_check_kit::{
    statement_handle::TableTarget,
    test_support::{ScanFixture, profile::PROFILE},
};
use culprit_model::{
    Metric, Unit,
    finding::{FindingFacts, NothingToCheck, QueryRef},
    plan::deadlock::{DeadlockGroup, DeadlockPattern},
    workload::{Timeline, TimelineSource},
};

/// An owner whose statements say what they do in their first word.
static RULES: BriefRules = BriefRules {
    classify_fix_statement: |words| {
        let mut class = FixStatementClass::default();
        match words[0].as_str() {
            "SERVER" => class.setting = true,
            "DATABASE" => class.database_setting = true,
            "ROLE" => class.role_setting = true,
            "LOCAL" => class.local = true,
            "UPKEEP" => class.upkeep = true,
            "PIN" => class.plan_pin = true,
            "SESSION" => (class.event_session, class.starts_diagnostic_session) = (true, true),
            "ONLINE" => (class.schema, class.index, class.non_transactional_ddl) = (true, true, true),
            _ => return None,
        }
        Some(class)
    },
    diagnostic_session_notice: Some(" Its session is optional."),
    concurrent_ddl_note: Some(" Outside a transaction."),
    ..BriefRules::EMPTY
};

const FIND: &str = "Find where the application sends the statements above";
const PREFERS: &str = "The change the fix prefers is in the application's code";
const FALLBACK: &str = "only the fallback it names";
const SERVER_WHOLE: &str = "The fix is a setting of the database server";
const SERVER_PART: &str = "belongs to the database server";
const DATABASE_WHOLE: &str = "The fix is a setting kept in this database alone";
const DATABASE_PART: &str = "The database setting in the fix's SQL";
const ROLE: &str = "The role setting in the fix's SQL";
const APP_ROLE: &str = "in place of `<app_role>`";
const LOCAL: &str = "lasts only until the end of the transaction";
const UPKEEP_ONLY: &str = "The fix is upkeep of the database";
const UPKEEP_PART: &str = "The upkeep in the fix's SQL";
const PIN: &str = "plan-pinning statement";
const SESSION_ONLY: &str = "The fix's SQL starts an event session";
const SESSION_PART: &str = "The fix's event session runs on the database";
const STOP: &str = "remove it with the DROP";
const READS: &str = "The fix's query only reads";
const INDEX: &str = "Ship the fix's index change";
const SCHEMA: &str = "Ship the fix's schema change";
const ONLINE: &str = "Outside a transaction.";
const OTHER_OPTION: &str = "The fix's other option is a change in the application's code";
const OPTION: &str = "The fix's change is in the application's code";
const GONE: &str = "should be gone";
const TOTALS: &str = "keeps running totals";
const EVERY: [&str; 25] = [
    FIND,
    PREFERS,
    FALLBACK,
    SERVER_WHOLE,
    SERVER_PART,
    DATABASE_WHOLE,
    DATABASE_PART,
    ROLE,
    APP_ROLE,
    LOCAL,
    UPKEEP_ONLY,
    UPKEEP_PART,
    PIN,
    SESSION_ONLY,
    SESSION_PART,
    STOP,
    READS,
    INDEX,
    SCHEMA,
    ONLINE,
    OTHER_OPTION,
    OPTION,
    GONE,
    TOTALS,
    "No statement is listed",
];

/// A finding that needs a change, about a statement that runs a thousand times.
fn case() -> (ScanFixture, Finding<FindingFacts>) {
    let mut finding = finding("a-check", "q", Category::Queries, subject(SubjectKind::Query, "q"));
    finding.queries = vec![QueryRef { id: "q".into(), plan_node: None, note: None }];
    finding.verify = vec!["Look at its time.".into()];
    (ScanFixture::healthy().query("q", "SELECT note FROM app.orders", |_| {}), finding)
}

fn guidance_for(scan: ScanFixture, finding: &Finding<FindingFacts>, sql: &str, idle: Option<IdleKind>) -> String {
    let fixture = scan.admit();
    let fields = fixture.base().fields();
    let target = |schema: &str, table: &str| TableTarget::new("orders", schema, table, true);
    let input = BriefInput {
        connection: "shop",
        product: "fixture",
        database: "orders",
        environment: fields.environment,
        taken_at: fields.taken_at.as_str(),
        workload: fields.workload.as_ref(),
        foreign_keys: &fields.foreign_keys,
        table_target: &target,
        profile: &PROFILE,
        owner: Some(fixture.engine()),
        owner_rules: &RULES,
        all_rules: &[],
        plan_for_query: &|_| None,
        no_share_reason: &|_, _, _| None,
        idle_kind: &|_| idle,
        case: None,
    };
    codebase(&input, finding, Some(sql))
}

fn guidance(change: impl FnOnce(&mut Finding<FindingFacts>), sql: &str) -> String {
    let (scan, mut finding) = case();
    change(&mut finding);
    guidance_for(scan, &finding, sql, None)
}

/// Which pieces of guidance a finding with this fix gets.
fn pieces(change: impl FnOnce(&mut Finding<FindingFacts>), sql: &str) -> Vec<&'static str> {
    let said = guidance(change, sql);
    EVERY.into_iter().filter(|piece| said.contains(piece)).collect()
}

/// What each statement of a fix does decides who makes the change and where.
#[test]
fn a_fix_is_sent_where_its_statements_belong() {
    let query = |sql: &str| pieces(|_| {}, sql);
    assert_eq!(query(""), [FIND]);
    assert_eq!(query("UPDATE app.orders SET note = ''"), [FIND]);
    assert_eq!(query("SET x = 1"), [FIND]);
    assert_eq!(query("SERVER x"), [SERVER_PART]);
    assert_eq!(query("DATABASE x"), [DATABASE_PART]);
    assert_eq!(query("ROLE x"), [ROLE]);
    assert_eq!(query("ROLE <app_role>"), [ROLE, APP_ROLE]);
    assert_eq!(query("LOCAL x"), [FIND, LOCAL]);
    assert_eq!(query("UPKEEP x"), [UPKEEP_ONLY]);
    assert_eq!(query("PIN x"), [PIN]);
    assert_eq!(query("SESSION x"), [SESSION_ONLY]);
    assert_eq!(query("SELECT 1"), [READS]);
    assert_eq!(query("CREATE INDEX ix ON orders (day)"), [FIND, INDEX]);
    assert_eq!(query("DROP INDEX ix"), [FIND, INDEX]);
    assert_eq!(query("ALTER TABLE orders ADD day date"), [FIND, SCHEMA]);
    assert_eq!(query("CREATE VIEW orders AS SELECT 1"), [FIND], "no index and no table");
    assert_eq!(query("ONLINE x"), [FIND, INDEX, ONLINE]);

    assert_eq!(query("UPKEEP x; SERVER x"), [SERVER_PART, UPKEEP_PART]);
    assert_eq!(query("SESSION x; UPDATE app.orders SET note = ''"), [FIND, SESSION_PART]);
    assert_eq!(query("SESSION x; SELECT 1"), [SESSION_ONLY]);
    assert!(guidance(|_| {}, "SESSION x; SELECT 1").contains("and reads what it catches"));
    assert_eq!(query("SERVER x; LOCAL x"), [FIND, SERVER_PART, LOCAL]);
    for alone in ["LOCAL x", "UPDATE app.orders SET note = ''", "SELECT 1", "PIN x", "ROLE x", "DATABASE x"] {
        assert!(!query(&format!("UPKEEP x; {alone}")).contains(&UPKEEP_ONLY), "{alone}");
    }
}

/// A finding about indexes whose fix is an index asks nothing of the statements.
#[test]
fn an_index_alone_leaves_the_statements_as_they_are() {
    let indexes = |sql: &str| pieces(|finding| finding.category = Category::Indexes, sql);
    let create = "CREATE INDEX ix ON orders (day)";
    assert_eq!(indexes(create), [INDEX]);
    for also in ["SERVER x", "LOCAL x", "UPKEEP x", "PIN x", "SELECT 1", "UPDATE app.orders SET note = ''"] {
        assert!(indexes(&format!("{create}; {also}")).contains(&FIND), "{also}");
    }
}

/// A setting that is the whole fix is said as the fix.
#[test]
fn a_configuration_finding_is_its_setting() {
    let configuration = |sql: &str| pieces(|finding| finding.category = Category::Configuration, sql);
    assert_eq!(configuration(""), [FIND, SERVER_WHOLE]);
    assert_eq!(configuration("SERVER x"), [SERVER_WHOLE]);
    assert_eq!(configuration("DATABASE x"), [DATABASE_WHOLE]);
    assert_eq!(configuration("SERVER x; UPKEEP x"), [SERVER_PART, UPKEEP_PART]);
    assert_eq!(configuration("SERVER x; PIN x"), [SERVER_PART, PIN]);
    assert_eq!(configuration("SERVER x; ALTER TABLE orders ADD day date"), [FIND, SERVER_PART, SCHEMA]);
    let by_hand = |sql: &str| guidance(|finding| finding.category = Category::Configuration, sql);
    assert!(by_hand("SERVER x").contains("run the fix's SQL against the server"));
    assert!(by_hand("").contains("make the change by hand"));
}

/// The producer can offer a change in the application besides its SQL, or prefer one.
#[test]
fn a_change_the_producer_wants_in_the_application_is_told() {
    let with = |application, sql: &str| pieces(|finding| finding.facts.advice.application = application, sql);
    let (preferred, alternative) = (ApplicationAdvice::Preferred, ApplicationAdvice::Alternative);
    assert_eq!(with(preferred, ""), [PREFERS]);
    assert_eq!(with(preferred, "SERVER x"), [PREFERS, FALLBACK, SERVER_PART]);
    assert_eq!(with(alternative, ""), [OPTION]);
    for sql in ["SERVER x", "UPKEEP x", "PIN x", "SELECT 1", "ONLINE x", "UPDATE app.orders SET note = ''"] {
        assert!(with(alternative, sql).contains(&OTHER_OPTION), "{sql}");
        assert!(!with(alternative, sql).contains(&UPKEEP_ONLY), "{sql}");
    }
}

/// A fix that the grammar can't read, or that names no known statement, falls back on what kind of fix it is.
#[test]
fn an_unknown_statement_is_judged_by_the_kind_of_fix() {
    let kind = |kind| pieces(|finding| finding.facts.fix_kind = Some(kind), "CALL something(1)");
    assert_eq!(kind(FixActionKind::CreateIndex), [FIND, INDEX]);
    assert_eq!(kind(FixActionKind::DropIndex), [FIND, INDEX]);
    assert_eq!(kind(FixActionKind::RefreshStatistics), [UPKEEP_ONLY]);
    assert_eq!(kind(FixActionKind::Upkeep), [UPKEEP_ONLY]);
    assert_eq!(kind(FixActionKind::ChangeSetting), [SERVER_PART]);
    assert_eq!(kind(FixActionKind::PinPlan), [PIN]);
    assert_eq!(kind(FixActionKind::Diagnostic), [READS]);
    assert_eq!(kind(FixActionKind::EndSession), [FIND]);
}

/// A finding that only informs asks for nothing, unless its statement ran a single time.
#[test]
fn an_observation_asks_for_no_change() {
    let observed = |change: fn(&mut Finding<FindingFacts>), sql: &str| {
        guidance(
            |finding| {
                finding.informational();
                change(finding);
            },
            sql,
        )
    };
    let asks_nothing = "requests no immediate database change";
    assert!(observed(|_| {}, "").contains(asks_nothing));
    assert!(!observed(|_| {}, "").contains("optional"));
    assert!(observed(|_| {}, "SESSION x").contains("Its session is optional."));
    assert!(!observed(|finding| finding.inactive = true, "").contains(asks_nothing));
    assert!(!guidance(|_| {}, "").contains(asks_nothing));
}

#[test]
fn a_statement_that_ran_once_may_never_run_again() {
    let ran = |first: f64, second: f64| {
        let (scan, mut finding) = case();
        finding.queries.push(QueryRef { id: "q2".into(), plan_node: None, note: None });
        let scan = scan.with(|fields| fields.workload.as_mut().unwrap().queries[0].executions = first).query(
            "q2",
            "SELECT id FROM app.orders",
            |query| query.executions = second,
        );
        guidance_for(scan, &finding, "", None)
    };
    assert!(ran(1.0, 1.0).contains("Each statement behind this finding ran once"));
    assert!(ran(1.0, 1.0).contains("If it runs again"));
    assert!(!ran(1.0, 2.0).contains("ran once") && !ran(1.0, 2.0).contains("If it runs again"));

    let (scan, mut finding) = case();
    let once = scan.with(|fields| fields.workload.as_mut().unwrap().queries[0].executions = 1.0);
    let alone = guidance_for(once.clone(), &finding, "", None);
    assert!(alone.contains("The statement behind this finding ran once"), "{alone}");
    finding.inactive = true;
    assert!(!guidance_for(once, &finding, "", None).contains("ran once in"));
}

/// Statements that stopped may have been changed by a deploy already.
#[test]
fn a_finding_whose_statements_stopped_is_looked_up_first() {
    let stopped = |last_seen: Option<&str>, windowed: bool| {
        let (scan, mut finding) = case();
        (finding.inactive, finding.last_seen) =
            (true, last_seen.map(|at| culprit_model::UtcInstant::parse(at).unwrap()));
        let scan = scan.workload(|workload| {
            workload.windowed = windowed;
            let starts = vec![ScanFixture::WINDOW_START.into()];
            workload.timeline = Some(Timeline { source: TimelineSource::Scans, starts, ..Default::default() });
        });
        guidance_for(scan, &finding, "", None)
    };
    let (first, before) = ("since Culprit's first scan", "before the scan's data ends");
    let at_first = stopped(Some(ScanFixture::WINDOW_START), false);
    assert!(at_first.contains(first) && at_first.contains("There is nothing to check unless it runs again"));
    assert!(stopped(Some("2026-10-05T00:00:00Z"), false).contains(before));
    assert!(stopped(None, false).contains(before));

    let request = |role, listed: bool| {
        guidance(
            |finding| {
                (finding.inactive, finding.facts.refine_role) = (true, role);
                if !listed {
                    finding.queries.clear();
                }
            },
            "",
        )
    };
    let nobody = "This scan identifies no statement behind this historical index request";
    assert!(request(Some(FindingRole::MissingIndex), false).contains(nobody));
    assert!(!request(Some(FindingRole::MissingIndex), true).contains(nobody));
    assert!(!request(None, false).contains(nobody));
}

/// Some fixes say first what has to be known or done before anything changes.
#[test]
fn a_fix_that_waits_for_something_says_so() {
    let batch = |batch| {
        guidance(
            |finding| {
                finding.facts.refine_role = Some(FindingRole::TierLimit);
                finding.facts.advice.batch_writes_before_capacity_change = batch;
            },
            "",
        )
    };
    assert!(batch(Some(true)).contains("batch small writes") && batch(Some(false)).contains("First apply the fix's"));
    let evidence = guidance(|finding| finding.facts.advice.disposition = AdviceDisposition::GatherRuntimeEvidence, "");
    assert!(evidence.contains("Gather the runtime evidence") && !evidence.contains(FIND));

    let optional = guidance(|finding| finding.facts.advice.disposition = AdviceDisposition::OptionalUpkeep, "UPKEEP x");
    assert!(optional.contains("The fix's upkeep is optional") && !optional.contains(UPKEEP_ONLY));

    let declined = |sql: &str| guidance(|finding| finding.facts.advice.disposition = AdviceDisposition::NoChange, sql);
    assert!(declined("").contains("The fix asks for no change") && !declined("").contains(FIND));
    assert!(declined("CREATE INDEX ix ON orders (day)").contains("The fix doesn't recommend this change"));
    assert!(declined("").contains("stands: check it the way"));
    let unverified = guidance(
        |finding| {
            finding.facts.nothing_to_check = Some(NothingToCheck::WhileSmall);
            finding.verify.clear();
        },
        "",
    );
    assert!(unverified.contains("still applies"), "{unverified}");
}

/// Upkeep can also run where the application closes its connections.
#[test]
fn upkeep_on_a_closing_connection_is_offered_there() {
    let upkeep = |on_close| guidance(|finding| finding.facts.advice.upkeep_on_connection_close = on_close, "UPKEEP x");
    assert!(upkeep(true).contains("opens and closes its connections") && !upkeep(false).contains("closes"));
}

#[test]
fn an_event_session_is_removed_when_its_sql_says_how() {
    let session = |cleanup| pieces(|finding| finding.facts.advice.diagnostic_cleanup = cleanup, "SESSION x");
    assert_eq!((session(true), session(false)), (vec![SESSION_ONLY, STOP], vec![SESSION_ONLY]));
}

/// A statement that a driver sends isn't in the application's code.
#[test]
fn a_statement_from_the_driver_is_changed_in_the_pool() {
    let (_, finding) = case();
    let said = |texts: &[&str]| {
        let mut finding = finding.clone();
        finding.queries.clear();
        let scan = texts.iter().enumerate().fold(ScanFixture::healthy(), |scan, (at, text)| {
            finding.queries.push(QueryRef { id: format!("q{at}"), plan_node: None, note: None });
            scan.query(&format!("q{at}"), text, |_| {})
        });
        guidance_for(scan, &finding, "", None)
    };
    let pool = "come from the driver or the connection pool";
    assert!(said(&["SET search_path TO app"]).contains(pool), "{}", said(&["SET search_path TO app"]));
    let both = said(&["SET search_path TO app", "SELECT note FROM app.orders"]);
    assert!(!both.contains(pool) && both.contains(FIND));
}

/// Without a listed statement, the brief says what to search for.
#[test]
fn a_finding_without_statements_names_what_to_search_for() {
    let said = |kind, name: &str, change: fn(&mut Finding<FindingFacts>)| {
        guidance(
            |finding| {
                finding.queries.clear();
                finding.subject = subject(kind, name);
                change(finding);
            },
            "",
        )
    };
    assert!(said(SubjectKind::Table, "app.orders", |_| {}).contains("statements that touch it."));
    let index = said(SubjectKind::Index, "app.orders.ix", |_| {});
    assert!(index.contains("reads or writes `app.orders`"), "{index}");
    assert!(said(SubjectKind::Setting, "a_setting", |_| {}).contains("No statement is listed"));
    let quoted = said(SubjectKind::Setting, "a_setting", |finding| {
        finding.facts.advice.statement_quote = Some(StatementQuote::Caveat);
    });
    assert!(quoted.contains("quoted under *Caveats*, as recorded"));
    let deadlock: fn(&mut Finding<FindingFacts>) = |finding| {
        finding.facts.signal_slot = Some(culprit_model::finding::DashboardSignalSlot::Deadlocks);
        finding.facts.deadlock_group = Some(DeadlockGroup {
            pattern: DeadlockPattern::OppositeOrder,
            objects: vec!["app.orders".into(), "app.lines".into()],
        });
    };
    assert!(said(SubjectKind::Table, "app.orders", deadlock).contains("statements that touch them."));
    let summary = said(SubjectKind::Table, "app.orders", |finding| {
        finding.facts.advice.statement_quote = Some(StatementQuote::Summary);
    });
    assert!(summary.contains("quoted under *What's happening*"));
    let prefers = |quote| {
        guidance(
            |finding| {
                finding.queries.clear();
                finding.facts.advice.application = ApplicationAdvice::Preferred;
                finding.facts.advice.statement_quote = quote;
            },
            "",
        )
    };
    assert!(prefers(Some(StatementQuote::Caveat)).contains("the statement quoted under *Caveats*"));
    assert!(prefers(Some(StatementQuote::Summary)).contains("the statements this finding is about"));
}

/// What the database holds now is gone after the change. What a source counts since its reset stays in its totals.
#[test]
fn the_check_after_the_change_fits_what_the_finding_reads() {
    let unverified = |category, kind, sql: &str| {
        guidance(
            |finding| {
                finding.queries.clear();
                finding.verify.clear();
                (finding.category, finding.subject.kind) = (category, kind);
            },
            sql,
        )
        .contains(GONE)
    };
    let (queries, query) = (Category::Queries, SubjectKind::Query);
    assert!(!unverified(queries, query, ""));
    assert!(unverified(Category::Configuration, query, "") && unverified(queries, SubjectKind::Index, ""));
    assert!(unverified(queries, SubjectKind::Setting, "") && !unverified(queries, SubjectKind::Table, ""));
    for sql in ["ONLINE x", "UPKEEP x", "SERVER x", "DATABASE x", "ROLE x"] {
        assert!(unverified(queries, query, sql), "{sql}");
    }
    let verified = guidance(
        |finding| {
            finding.queries.clear();
            finding.category = Category::Configuration;
        },
        "",
    );
    assert!(!verified.contains(GONE) && verified.contains("the way *How to verify* says"));
}

#[test]
fn running_totals_keep_the_runs_from_before_the_change() {
    let checked = |windowed: bool, change: fn(&mut Finding<FindingFacts>)| {
        let (scan, mut finding) = case();
        change(&mut finding);
        guidance_for(scan.workload(|workload| workload.windowed = windowed), &finding, "", None)
    };
    assert!(checked(false, |_| {}).contains(TOTALS) && !checked(true, |_| {}).contains(TOTALS));
    let explained = checked(false, |finding| finding.facts.advice.running_totals_explained = true);
    assert!(!explained.contains(TOTALS));
    assert!(!checked(false, |finding| finding.queries.clear()).contains(TOTALS));
    let window = "once its window covers only runs from after the change";
    assert!(checked(true, |finding| finding.verify.clear()).contains(window));
    assert!(!checked(true, |_| {}).contains(window));
    assert!(!checked(false, |finding| finding.verify.clear()).contains(window));

    let numbers = checked(true, |finding| {
        finding.verify.clear();
        finding.metrics = vec![Metric::new("Count", 3.0, Unit::Count)];
    });
    assert!(numbers.contains("numbers under *Evidence*"));
    assert!(checked(true, |finding| finding.verify.clear()).contains("`a-check:q`'s summary"));
}

/// The slowest run stays in the totals whatever runs after it, so a scan can't show the change.
#[test]
fn an_unstable_statement_is_judged_by_new_samples() {
    let unstable = |windowed: bool, change: fn(&mut Finding<FindingFacts>)| {
        let (scan, mut finding) = case();
        finding.facts.refine_role = Some(FindingRole::UnstableQuery);
        change(&mut finding);
        guidance_for(scan.workload(|workload| workload.windowed = windowed), &finding, "", None)
    };
    let samples = "from the new execution samples";
    assert!(unstable(false, |_| {}).contains(samples) && !unstable(true, |_| {}).contains(samples));
    assert!(unstable(false, |finding| finding.verify.clear()).contains("Catch the next slow runs instead"));
    let stopped = unstable(false, |finding| finding.inactive = true);
    assert!(stopped.contains("There is nothing to check unless it runs again, and even then"));
    let settled = unstable(false, |finding| {
        finding.inactive = true;
        finding.facts.nothing_to_check = Some(NothingToCheck::UntilItReturns);
    });
    assert!(settled.contains("If it runs again, even a later"));
    let heavy = unstable(false, |finding| {
        finding.inactive = true;
        finding.facts.refine_role = None;
        finding.facts.nothing_to_check = Some(NothingToCheck::UntilItReturns);
    });
    assert!(!heavy.contains("culprit scan"), "its own steps already say it");
}

/// Verification expects a finding gone only when its evidence can go.
#[test]
fn a_finding_is_expected_gone_when_its_evidence_can_go() {
    let gone = |has_workload, change: fn(&mut Finding<FindingFacts>)| {
        let (_, mut finding) = case();
        change(&mut finding);
        gone_after_rescan(has_workload, &finding)
    };
    assert!(gone(true, |_| {}));
    assert!(!gone(true, |finding| finding.inactive = true));
    assert!(!gone(true, |finding| finding.verification_basis = VerificationBasis::CounterChange));
    assert!(!gone(true, |finding| finding.facts.advice.running_totals_explained = true));
    assert!(gone(false, |finding| finding.facts.advice.running_totals_explained = true));
    assert!(gone(true, |finding| {
        finding.facts.advice.running_totals_explained = true;
        finding.facts.advice.disappears_after_rescan = true;
    }));
}

const SLOW: &str = "the slow runs may have waited";

/// Time spent waiting is looked for around the statement, not in it.
#[test]
fn a_statement_that_waits_is_looked_at_for_what_it_waits_for() {
    let waited = |role, idle, sql: &str| {
        let (scan, mut finding) = case();
        finding.facts.refine_role = Some(role);
        finding.fix = Some(culprit_model::Fix { summary: "Wait less.".into(), sql: None, cost: None });
        guidance_for(scan, &finding, sql, idle)
    };
    for role in [FindingRole::UnstableQuery, FindingRole::ParameterSensitive] {
        assert!(waited(role, None, "").contains(SLOW));
    }
    assert!(waited(FindingRole::LockTime, None, "").contains("records lock waiting"));
    assert!(waited(FindingRole::HeavyQuery, Some(IdleKind::Locks), "").contains("records lock waiting"));
    assert!(waited(FindingRole::HeavyQuery, Some(IdleKind::AppLock), "").contains("an application lock another"));
    assert!(waited(FindingRole::HeavyQuery, Some(IdleKind::Sleep), "").contains("a pause the statement asks for"));
    assert!(waited(FindingRole::HeavyQuery, Some(IdleKind::Client), "").contains(FIND));
    assert!(waited(FindingRole::HeavyQuery, None, "").contains(FIND));
    for sql in ["UPKEEP x", "ONLINE x", "PIN x", "LOCAL x", "UPDATE app.orders SET note = ''"] {
        assert!(!waited(FindingRole::UnstableQuery, None, sql).contains(SLOW), "{sql}");
    }
    assert!(waited(FindingRole::UnstableQuery, None, "SELECT 1").contains(SLOW));
    let without_fix = guidance(|finding| finding.facts.refine_role = Some(FindingRole::UnstableQuery), "");
    assert!(!without_fix.contains(SLOW));
}

/// A slow write waits for whoever holds its rows, or the rows its foreign keys check.
#[test]
fn a_slow_write_names_the_tables_that_can_hold_it() {
    let named = |texts: &[&str]| {
        let (_, mut finding) = case();
        finding.facts.refine_role = Some(FindingRole::UnstableQuery);
        finding.fix = Some(culprit_model::Fix { summary: "Wait less.".into(), sql: None, cost: None });
        finding.queries.clear();
        let scan = ScanFixture::healthy()
            .table("orders", |_| {})
            .table("lines", |_| {})
            .foreign_key("lines", "order_id", "orders", |_| {})
            .foreign_key("bills", "order_id", "customers", |_| {});
        let scan = texts.iter().enumerate().fold(scan, |scan, (at, text)| {
            finding.queries.push(QueryRef { id: format!("q{at}"), plan_node: None, note: None });
            scan.query(&format!("q{at}"), text, |_| {})
        });
        let said = guidance_for(scan, &finding, "", None);
        let from = said.find("the code that writes to ").unwrap();
        said[from..].split(" inside a transaction").next().unwrap().replacen("the code that writes to ", "", 1)
    };
    let insert = "INSERT INTO app.lines (order_id) VALUES ($1)";
    let inserted = named(&[insert]);
    assert!(inserted.contains("app.lines") && inserted.contains("references in"), "{inserted}");
    assert!(inserted.contains("app.orders") && !inserted.contains("customers"), "{inserted}");
    let updated = named(&["UPDATE app.lines SET order_id = $1"]);
    assert!(updated.contains("app.lines") && !updated.contains("references"), "{updated}");
    assert_eq!(named(&["SELECT id FROM app.orders"]), "the same tables", "a read writes to none");
    let both = named(&["SELECT id FROM app.orders", "UPDATE app.lines SET order_id = $1"]);
    assert!(both.contains("app.lines") && !both.contains("app.orders"), "{both}");
    assert_eq!(named(&[insert, insert]).matches("app.lines").count(), 1);
}
