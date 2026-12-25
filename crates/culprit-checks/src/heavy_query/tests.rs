use super::{
    fix::{Part, RunsLever, rows_a_run},
    shape::calls,
    *,
};
use crate::tests::admitted_catalog;
use culprit_check_kit::{
    engine_policy::PlanAnalysisPolicy,
    test_support::{
        ScanFixture, plan_of,
        profile::{PROFILE, base_grammar},
        step,
    },
};
use culprit_model::{
    GrammarProfile, PlanProfile, SqlIdent,
    catalog::{TableStorage, options::trigger},
    dialect::CounterReturn,
    i18n::ReportText,
    profile::{ReportingProfile, StatementMetricValues},
    statement_metrics::WriteRows,
    waits::{WaitClass, WaitStat},
    workload::QueryCosts,
};

mod family;
mod figures;

/// An engine whose plan does real work from a cost of 100, and which puts no cost on a sort.
static WEIGHS_PLANS: Profile = Profile {
    plan: &PlanProfile {
        plan_work_threshold: |_| Some(100.0),
        has_uncosted_plan_sort_and_temp_steps: true,
        ..*PROFILE.plan
    },
    reporting: &ReportingProfile {
        many_keys_phrase: |verb| format!("{verb} by keys"),
        statement_metrics: StatementMetricValues {
            log: WriteLog::Wal,
            write_rows: Some(WriteRows::Changed),
            ..PROFILE.reporting.statement_metrics
        },
        ..*PROFILE.reporting
    },
    ..PROFILE
};

static COUNTS_ROWS: Profile = Profile {
    reporting: &ReportingProfile {
        statement_metrics: StatementMetricValues {
            reads: ReadUnit::RowsExamined,
            log: WriteLog::TransactionLog,
            write_rows: None,
            ..PROFILE.reporting.statement_metrics
        },
        ..*WEIGHS_PLANS.reporting
    },
    ..WEIGHS_PLANS
};

/// What the owner says of a statement's captured plan.
struct Native {
    policy: PlanPolicy,
    key_lookups: Option<PlanInsight>,
}

impl Observations for Native {
    fn plan(&self, _: usize) -> Option<StatementPlan> {
        Some(StatementPlan { policy: self.policy, key_lookups: self.key_lookups.clone() })
    }
    fn rules(&self) -> &'static PlanAnalysisPolicy {
        &PlanAnalysisPolicy::DEFAULT
    }
    fn permits_table(&self, _: &str, _: &str) -> bool {
        true
    }
    fn lock_holder(&self, _: usize) -> LockHolder {
        LockHolder { lead: "Find the holder.".into(), sql: None }
    }
}

/// The check's decision about the first statement of a scan, and its context.
fn decided<R>(
    scan: ScanFixture,
    key_lookups: Option<PlanInsight>,
    read: impl FnOnce(&Context<'_>, &HeavyCase<'_>) -> R,
) -> R {
    let fixture = scan.admit();
    let native = Native { policy: fixture.engine().plan_policy(), key_lookups };
    let catalog = admitted_catalog(&fixture, 30.0);
    let diagnosis = HeavyDiagnosis::bind(fixture.plans(), catalog, Box::new(native), IntervalHistoryPolicy::NONE);
    let fields = fixture.base().fields();
    let cx = diagnosis.context(fields, fixture.engine().spec(), true);
    let workload = fields.workload.as_ref().unwrap();
    let statement = judged(workload, workload.queries.iter().enumerate()).remove(0);
    let proof = cx.read(statement.position, statement.query);
    let case = decide(&cx, fields, statement, proof);
    read(&cx, &case)
}

const READ: &str = "SELECT note FROM app.orders WHERE id = 7";

fn one(text: &str, change: impl FnOnce(&mut QueryStat)) -> ScanFixture {
    ScanFixture::of(&WEIGHS_PLANS).query("q", text, change)
}

/// What the finding about a statement says.
fn told(scan: ScanFixture) -> Words {
    decided(scan, None, render)
}

fn fix_of(scan: ScanFixture) -> String {
    told(scan).fix.unwrap().summary
}

/// A plan of this total cost whose only step is on `app.orders`.
fn plan(kind: NodeKind, cost: f64, change: impl FnOnce(&mut PlanNode)) -> Plan {
    let mut root = step(kind, 1.0);
    (root.self_cost, root.subtree_cost) = (cost, cost);
    change(&mut root);
    let mut plan = plan_of(WEIGHS_PLANS.id.clone(), root, "app", "orders");
    plan.total_cost = cost;
    plan
}

/// Under another step, the plan's first one.
fn under(mut plan: Plan, kind: NodeKind, change: impl FnOnce(&mut PlanNode)) -> Plan {
    let mut root = step(kind, 1.0);
    (root.id, root.self_cost, root.subtree_cost) = (100, 0.0, plan.total_cost);
    root.children = vec![plan.root];
    change(&mut root);
    plan.root = root;
    plan
}

/// Runs that read a page and return a row by a plan that costs next to nothing.
fn cheap(query: &mut QueryStat) {
    (query.rows, query.logical_reads) = (Some(query.executions), Some(query.executions));
    query.plan = Some(plan(NodeKind::Seek, 1.0, |_| {}));
}

fn waited(query: &mut QueryStat, class: WaitClass, share: f64) {
    let wait_ms = Some(query.total_time_ms * share);
    query.waits.push(WaitStat { mechanism: None, category: Some(class), wait_type: None, wait_ms, tasks: None });
}

/// A title speaks of the reads only when a run reads much for what it returns.
#[test]
fn a_title_names_reads_that_find_little() {
    let title = |text: &str, reads: f64, rows: f64| {
        decided(one(text, |q| (q.logical_reads, q.rows) = (Some(reads * 1e3), Some(rows * 1e3))), None, |_, case| {
            case.title
        })
    };
    let returns = |returns, reads| TitleForm::ReadsForNothing { reads, returns };
    assert_eq!(title(READ, 99.0, 0.0), TitleForm::Share);
    assert_eq!(title(READ, 100.0, 0.0), returns(Returns::Nothing, 100.0));
    assert_eq!(title(READ, 100.0, 0.5), returns(Returns::LessThanARow, 100.0));
    assert_eq!(title(READ, 100.0, 1.0), TitleForm::Share);
    assert_eq!(title(READ, 999.0, 1.0), TitleForm::Share);
    assert_eq!(title(READ, 1_000.0, 1.0), TitleForm::ManyReadsPerRow(1_000.0));
    assert_eq!(title(READ, 3_000.0, 2.0), TitleForm::ManyReadsPerRow(1_500.0));
    assert_eq!(title("SELECT count(*) FROM app.orders", 5_000.0, 1.0), TitleForm::Share);
    assert_eq!(title("SELECT pg_sleep(1)", 5_000.0, 1.0), TitleForm::Share);
    let unread = decided(one(READ, |q| q.rows = Some(0.0)), None, |_, case| case.title);
    assert_eq!(unread, TitleForm::Share);
}

#[test]
fn a_title_counts_reads_in_the_engines_own_unit() {
    let title = |profile, reads: f64, rows: f64| {
        told(ScanFixture::of(profile).query("q", READ, |q| {
            (q.logical_reads, q.rows) = (Some(reads * 1e3), Some(rows * 1e3));
        }))
        .title
    };
    assert!(title(&WEIGHS_PLANS, 200.0, 0.0).contains("reads 200 pages a run to return nothing"));
    assert!(title(&COUNTS_ROWS, 200.0, 0.5).contains("examines 200 rows a run to return less than a row"));
    assert!(title(&WEIGHS_PLANS, 2_000.0, 1.0).contains("pages for every row"));
    assert!(title(&COUNTS_ROWS, 2_000.0, 1.0).contains("rows for every row"));
}

/// What explains the time is the step that does the work, a cheap plan, or nothing.
#[test]
fn the_lead_is_what_the_plan_shows() {
    let lead = |text: &str, change: fn(&mut QueryStat)| {
        decided(one(text, change), None, |_, case| match &case.lead {
            Lead::Idle(_) => "idle",
            Lead::Step { share: Some(_), .. } => "step with a share",
            Lead::Step { share: None, .. } => "step",
            Lead::Lookups(_) => "lookups",
            Lead::CheapWrite => "cheap write",
            Lead::CheapPlan { storage_reads: Some(_) } => "cheap plan from storage",
            Lead::CheapPlan { storage_reads: None } => "cheap plan",
            Lead::WholeScan { .. } => "whole scan",
            Lead::Unexplained => "unexplained",
        })
    };
    let update = "UPDATE app.orders SET note = $1 WHERE id = $2";
    assert_eq!(lead(READ, |_| {}), "unexplained");
    assert_eq!(lead(READ, cheap), "cheap plan");
    assert_eq!(lead(update, cheap), "cheap write");
    let from_storage: fn(&mut QueryStat) = |q| {
        cheap(q);
        waited(q, WaitClass::Io, 0.5);
    };
    assert_eq!(lead(READ, from_storage), "cheap plan from storage");
    let locked: fn(&mut QueryStat) = |q| {
        cheap(q);
        waited(q, WaitClass::Lock, 0.5);
    };
    assert_eq!(lead(READ, locked), "cheap plan");
    assert_eq!(lead(READ, |q| q.plan = Some(plan(NodeKind::Seek, 100.0, |_| {}))), "step with a share");
    assert_eq!(lead(READ, |q| q.plan = Some(plan(NodeKind::Seek, 99.0, |_| {}))), "unexplained", "not known cheap");
    assert_eq!(lead(READ, |q| q.plan = Some(plan(NodeKind::Scan, 99.0, |_| {}))), "whole scan");
    let stops_early: fn(&mut QueryStat) = |q| {
        q.plan = Some(plan(NodeKind::Scan, 99.0, |scan| (scan.rows_read, scan.table_rows) = (Some(1.0), Some(100.0))));
    };
    assert_eq!(lead(READ, stops_early), "unexplained");
    let sorted: fn(&mut QueryStat) =
        |q| q.plan = Some(under(plan(NodeKind::Scan, 100.0, |_| {}), NodeKind::Sort, |_| {}));
    assert_eq!(lead(READ, sorted), "step", "no cost on the sort");
    assert_eq!(lead("SELECT pg_sleep(1)", cheap), "idle");
}

/// Only a statement with a plan that does no work is told to run less often. Without a plan, many fast runs say it.
#[test]
fn fewer_runs_are_asked_for_when_each_run_is_fast() {
    let remedy = |a_day: f64, mean_ms: f64, planned: bool| {
        let scan = one(READ, |q| {
            (q.executions, q.mean_time_ms) = (a_day * 10.0, mean_ms);
            q.total_time_ms = q.executions * mean_ms;
            if planned {
                q.plan = Some(plan(NodeKind::Seek, 99.0, |_| {}));
            }
        });
        decided(scan, None, |_, case| matches!(case.remedy, Remedy::FewerRuns { cheap_plan: false, .. }))
    };
    assert!(remedy(100_000.0, 4.9, false));
    assert!(!remedy(99_999.0, 4.9, false));
    assert!(!remedy(100_000.0, 5.0, false));
    assert!(!remedy(100_000.0, 4.9, true), "its plan says how its runs do");
    let measured = decided(one(READ, cheap), None, |_, case| {
        matches!(case.remedy, Remedy::FewerRuns { cheap_plan: true, lever: RunsLever::Cache })
            && matches!(case.verify, Verify::Scan(Expect::FewerRuns))
    });
    assert!(measured);
}

/// A check whether a row exists goes stale when one is written, so its answer isn't cached.
#[test]
fn a_read_that_finds_nothing_leaves_the_check_to_the_write() {
    let finds = |rows: f64, index: Option<fn(&mut IndexStat)>| {
        let mut scan = one(READ, |q| {
            cheap(q);
            q.rows = Some(rows * q.executions);
            let seek = &mut q.plan.as_mut().unwrap().root;
            seek.names.index = Some(SqlIdent::new("orders_key").unwrap());
        })
        .table("orders", |_| {});
        if let Some(change) = index {
            scan = scan.index("orders", "ORDERS_KEY", &["id"], change);
        }
        fix_of(scan)
    };
    let nothing = "Most of its runs find nothing";
    assert!(finds(0.49, None).contains(nothing) && finds(0.49, None).contains("with a unique index on those columns"));
    assert!(finds(0.5, None).contains("cache the result"));
    let seeks = "this plan seeks ORDERS_KEY on app.orders";
    assert!(finds(0.0, Some(|index| index.is_unique = true)).contains(seeks));
    assert!(finds(0.0, Some(|index| (index.is_unique, index.is_primary_key) = (false, true))).contains(seeks));
    assert!(!finds(0.0, Some(|index| (index.is_unique, index.is_primary_key) = (false, false))).contains(seeks));
    assert!(!finds(0.0, Some(|index| (index.is_unique, index.is_disabled) = (true, true))).contains(seeks));
    let partial = finds(0.0, Some(|index| (index.is_unique, index.filter) = (true, Some("open".into()))));
    assert!(partial.contains("open"), "{partial}");
}

/// A scan's filter gets an index only when it keeps few rows. What it keeps can also be what the caller asked for.
#[test]
fn a_scan_is_fixed_by_what_it_keeps_and_what_the_runs_return() {
    let fix = |kept: f64, returned: Option<f64>, above: Option<&str>, text: &str| {
        let scan = one(text, |q| {
            let scan = plan(NodeKind::Scan, 500.0, |scan| {
                (scan.predicate, scan.table_rows) = (Some("day > 7".into()), Some(100_000.0));
                scan.est_rows = kept * 100_000.0;
            });
            let above = above.map(str::to_owned);
            q.plan = Some(under(scan, NodeKind::Join, |join| join.predicate = above));
            q.rows = returned.map(|rows| rows * q.executions);
        });
        decided(scan.table("orders", |table| table.rows = Some(100_000.0)), None, |cx, case| {
            (matches!(case.remedy, Remedy::ScanStep(_)), render(cx, case).fix.unwrap().summary)
        })
    };
    let whole = INDEX_KEEPS_AT_MOST * 2.0;
    let kept = whole * 100_000.0;
    let (index, less, later) = ("An index on the filtered columns", "too many for an index", "narrowed later");
    assert!(fix(0.01, Some(1.0), None, READ).1.contains(index));
    assert!(fix(INDEX_KEEPS_AT_MOST, Some(1.0), None, READ).1.contains(index));
    assert!(fix(whole, Some(kept), None, READ).1.contains(less));
    assert!(fix(whole, Some(kept / MISESTIMATE_FACTOR), None, READ).1.contains(less));
    assert!(fix(whole, Some(kept / MISESTIMATE_FACTOR - 1.0), None, READ).1.contains(later));
    assert!(!fix(whole, None, None, READ).0, "nothing says what the caller needs");
    let count = "SELECT count(*) FROM app.orders WHERE day > 7";
    assert!(fix(whole, Some(1.0), None, count).1.contains(less), "one row for each group");
    assert!(fix(whole, Some(1.0), Some("orders.state = 'open'"), count).1.contains(later));
    assert!(fix(whole, Some(1.0), Some("orders.state = 'open'"), READ).1.contains("orders.state = 'open'"));
    let unfiltered = one(READ, |q| q.plan = Some(plan(NodeKind::Scan, 500.0, |_| {})));
    assert!(!decided(unfiltered, None, |_, case| matches!(case.remedy, Remedy::ScanStep(_))));
}

/// A whole table read is the reason only in a plan too cheap to have a costliest step. Beside one, the fix is not
/// about the scan.
#[test]
fn a_scan_beside_a_costlier_step_is_not_the_reason() {
    let found = |join_cost: f64, scan_cost: f64| {
        let kept = INDEX_KEEPS_AT_MOST * 2.0 * 100_000.0;
        let scan = one(READ, |q| {
            let scan = plan(NodeKind::Scan, scan_cost, |scan| {
                (scan.predicate, scan.table_rows, scan.est_rows) = (Some("day > 7".into()), Some(100_000.0), kept);
            });
            let mut joined = under(scan, NodeKind::Join, |join| {
                (join.self_cost, join.subtree_cost) = (join_cost, join_cost + scan_cost);
            });
            joined.total_cost = join_cost + scan_cost;
            q.plan = Some(joined);
            q.rows = Some(kept * q.executions);
        });
        decided(scan.table("orders", |table| table.rows = Some(100_000.0)), None, |_, case| {
            (matches!(case.remedy, Remedy::ScanStep(_)), case.plan_node)
        })
    };
    assert_eq!(found(60.0, 39.0), (true, Some(1)));
    assert_eq!(found(60.0, 40.0), (false, Some(100)));
}

/// The plan's own advice for its costliest step comes before the general one.
#[test]
fn the_costliest_step_brings_its_own_advice() {
    let advice = |nodes: Vec<u32>| PlanInsight {
        scan_context: None,
        rule: PortablePlanRule::BigSort.id(),
        area: culprit_plans::insights::InsightArea::Index,
        severity: Severity::Low,
        impact: 0.0,
        fixed_weight: false,
        nodes,
        title: ReportText::display_only(""),
        detail: ReportText::display_only(""),
        fix: ReportText::display_only("Cover the lookup."),
        fix_sql: None,
        verify: ReportText::display_only(""),
        index_hint: None,
    };
    let seek = || one(READ, |q| q.plan = Some(plan(NodeKind::Seek, 500.0, |_| {})));
    let quoted = |nodes| decided(seek(), Some(advice(nodes)), |_, case| matches!(case.remedy, Remedy::KeyLookups(_)));
    assert!(quoted(vec![1]) && !quoted(vec![2]));

    let sort = |share: f64, rows: f64| {
        let scan = one(READ, |q| {
            let mut sorted = under(
                plan(NodeKind::Seek, 1_000.0 * (1.0 - share), |seek| seek.est_rows = rows),
                NodeKind::Sort,
                |sort| {
                    (sort.self_cost, sort.subtree_cost, sort.est_rows) = (1_000.0 * share, 1_000.0, rows);
                },
            );
            sorted.total_cost = 1_000.0;
            q.plan = Some(sorted);
        });
        decided(scan, None, |_, case| match case.remedy {
            Remedy::BigSort(part) => Some(part),
            _ => None,
        })
    };
    assert_eq!(sort(0.51, 50_000.0), Some(Part::Most));
    assert_eq!(sort(0.51, 49_999.0), None);
}

/// Recorded waiting for storage doesn't say why, so its fix is to compare before changing anything.
#[test]
fn waiting_for_storage_is_compared_before_it_is_fixed() {
    let read = |text: &str, change: fn(&mut QueryStat)| {
        let scan = one(text, |q| {
            waited(q, WaitClass::Io, 0.5);
            change(q);
        });
        decided(scan, None, |cx, case| {
            let storage = matches!(case.verify, Verify::Scan(Expect::Storage));
            (storage, render(cx, case).fix.unwrap().summary)
        })
    };
    let compare = "compare physical reads and storage latency";
    let (storage, unread) = read(READ, |_| {});
    assert!(storage && unread.contains(compare) && unread.starts_with("Recorded I/O waiting"), "{unread}");
    let few = read(READ, |q| q.logical_reads = Some(400.0)).1;
    assert!(few.starts_with("Each run reads about 1 page in total") && few.contains("unnecessary rows"), "{few}");
    let count = read("SELECT count(*) FROM app.orders", |_| {});
    assert!(count.0 && count.1.contains(compare));
    let write = read("DELETE FROM app.orders WHERE id = 7", |_| {});
    assert!(!write.0 && !write.1.contains(compare));
    let cheap_runs = read(READ, cheap).1;
    assert!(cheap_runs.contains("also save the reads") && !cheap_runs.contains("unnecessary rows"), "{cheap_runs}");
    let nothing = read(READ, |q| {
        cheap(q);
        q.rows = Some(0.0);
    });
    assert!(nothing.1.contains("Most of its runs find nothing") && !nothing.1.contains("also save"));
}

/// Without a better clue the fix says what to check of a statement of its kind.
#[test]
fn each_kind_of_statement_has_its_own_question() {
    let fix = |text: &str, reads: f64| {
        fix_of(one(text, |q| (q.logical_reads, q.rows) = (Some(reads * q.executions), Some(q.executions))))
    };
    assert!(fix(READ, 1.0).contains("reads more rows or columns"));
    assert!(fix("DELETE FROM app.orders WHERE id = 7", 1.0).contains("split large updates"));
    let count = "SELECT count(*) FROM app.orders";
    assert!(!fix(count, 999.0).contains("kept up to date") && fix(count, 1_000.0).contains("kept up to date"));
    assert!(!fix_of(one(count, |q| q.rows = Some(1.0))).contains("kept up to date"), "its reads weren't measured");
    let ping = |text: &str| fix_of(one(text, |_| {}));
    assert!(ping("/* pool */ -- ping\nSELECT 1").contains("still alive"));
    assert!(ping("COMMIT").contains("a transaction of its own"));
    assert!(ping("SET search_path TO app").contains("session settings"));
}

/// A statement that sleeps or waits for an application lock holds a connection, not the server's resources.
#[test]
fn a_deliberate_pause_is_graded_low() {
    let graded = |text: &str| {
        let scan = one(text, |q| (q.total_time_ms, q.mean_time_ms) = (1e8, 1e5));
        decided(scan, None, |cx, case| (case.severity, case.ranked_low, case.confidence, render(cx, case)))
    };
    let (severity, low, confidence, said) = graded("SELECT pg_sleep(100)");
    assert_eq!((severity, low, confidence), (Severity::Low, true, Confidence::High));
    assert!(said.title.ends_with("sleeping") && said.verify[0].contains("stops running"));
    let (severity, low, ..) = graded("SELECT get_lock('orders', 10)");
    assert_eq!((severity, low), (Severity::Low, true));
    let (severity, low, ..) = graded(READ);
    assert_eq!((severity, low), (Severity::High, false));
}

/// A write whose runs are cheap is told what a run changes and writes to the log.
#[test]
fn a_cheap_write_says_what_each_run_costs() {
    let cost = |text: &str, rows: Option<f64>, costs: QueryCosts| {
        let scan = one(text, |q| {
            cheap(q);
            q.rows = rows.map(|rows| rows * q.executions);
            q.logical_reads = Some(q.executions);
            q.costs = Some(costs);
        });
        decided(scan, None, |cx, case| write_cost(cx, case.statement.query, &case.proof))
    };
    let update = "UPDATE app.orders SET note = $1 WHERE id = $2";
    let none = QueryCosts::default;
    let logged = |bytes: f64, share, pages| QueryCosts {
        log_bytes: Some(bytes * 1e3),
        log_share: Some(share),
        log_full_pages: pages,
        ..Default::default()
    };
    assert!(!cost(update, None, none()).contains("Each run"));
    let one_row = cost(update, Some(1.0), none());
    assert!(one_row.contains("the write itself") && one_row.contains("updates 1 row"), "{one_row}");
    assert!(!one_row.contains("nothing)"), "{one_row}");
    let half = cost(update, Some(0.5), none());
    assert!(half.contains("0.5 rows") && !half.contains("its runs"), "{half}");
    let quarter = cost(update, Some(0.25), none());
    assert!(quarter.contains("checking for rows") && quarter.contains("at least 75% of its runs"), "{quarter}");
    let insert = cost("INSERT INTO app.orders (id) VALUES ($1) ON CONFLICT DO NOTHING", Some(0.25), none());
    assert!(insert.contains("(75% of its runs insert nothing"), "one row of values: {insert}");

    let shared = cost(update, Some(1.0), logged(2_048.0, 0.5, None));
    assert!(shared.contains("writes 2.0 KB of WAL") && shared.contains("50% of all the WAL"), "{shared}");
    assert!(!shared.contains("for each row") && !shared.contains("full-page"), "{shared}");
    let small = cost(update, Some(2.0), logged(2_048.0, 0.49, Some(0.0)));
    assert!(!small.contains("of all the WAL") && small.contains("1.0 KB for each row"), "{small}");
    assert!(!small.contains("full-page"), "{small}");
    let images = cost(update, Some(2.0), logged(2_048.0, 0.1, Some(4_000.0)));
    assert!(images.contains("2 full-page images"), "for each of two rows: {images}");
    let each_run = cost(update, Some(1.0), logged(2_048.0, 0.1, Some(4_000.0)));
    assert!(each_run.contains("4 full-page images"), "{each_run}");
    let rowless = cost(update, None, logged(2_048.0, 0.1, Some(4_000.0)));
    assert!(rowless.contains("Each run writes") && rowless.contains("4 full-page"), "{rowless}");
    let few = cost(update, Some(0.0005), logged(2_048.0, 0.1, None));
    assert!(!few.contains("for each row"), "no whole row changed: {few}");
    assert!(!cost(update, Some(1.0), logged(0.0, 0.1, None)).contains("WAL"));
}

#[test]
fn full_page_images_belong_to_a_write_ahead_log() {
    let said = |profile| {
        let scan = ScanFixture::of(profile).query("q", "UPDATE app.orders SET note = $1 WHERE id = $2", |q| {
            cheap(q);
            q.costs = Some(QueryCosts { log_bytes: Some(1e6), log_full_pages: Some(5e3), ..Default::default() });
        });
        decided(scan, None, |cx, case| write_cost(cx, case.statement.query, &case.proof))
    };
    assert!(said(&WEIGHS_PLANS).contains("full-page images"));
    let other = said(&COUNTS_ROWS);
    assert!(!other.contains("full-page") && other.contains("transaction log"), "{other}");
}

/// How a cheap write runs less: don't send what changes nothing, or send more rows at once.
#[test]
fn a_cheap_write_is_sent_less_often_or_with_more_rows() {
    let fix = |text: &str, rows: f64| {
        fix_of(
            one(text, |q| {
                cheap(q);
                q.rows = Some(rows * q.executions);
            })
            .table("orders", |_| {})
            .index("orders", "orders_pkey", &["id"], |index| index.is_primary_key = true),
        )
    };
    let update = "UPDATE app.orders SET note = $1 WHERE id = $2";
    assert!(fix(update, 0.49).contains("At least 51% of its runs update nothing"), "{}", fix(update, 0.49));
    assert!(
        fix(update, 0.5).contains("UPDATE by keys") && fix(update, 0.5).contains("plan has nothing to make faster")
    );
    assert!(fix("DELETE FROM app.orders WHERE id = $1", 1.0).contains("DELETE by keys"));
    let skipped = fix("INSERT INTO app.orders (id) VALUES ($1) ON CONFLICT DO NOTHING", 0.2);
    assert!(skipped.contains("80% of its runs insert nothing") && !skipped.contains("At least"), "{skipped}");
    let upsert =
        "INSERT INTO app.orders (id, note) VALUES ($1, $2) ON CONFLICT (id) DO UPDATE SET note = EXCLUDED.note";
    assert!(fix(upsert, 1.0).contains("IS DISTINCT FROM"));
    let known =
        "INSERT INTO app.orders (id, note) VALUES ($1, $2) ON CONFLICT (id) DO UPDATE SET id = orders.id RETURNING id";
    assert!(fix(known, 1.0).contains("get-or-create"), "{}", fix(known, 1.0));
    assert!(fix(update, 1.0).contains(", in one transaction"));
    let repeats = fix("INSERT INTO app.orders (id) VALUES ($1)", 1.0);
    assert!(repeats.contains("Insert several rows") && !repeats.contains(", in one transaction"), "{repeats}");
}

/// Every write keeps an index that no read uses up to date.
#[test]
fn a_cheap_write_names_the_unused_indexes_it_maintains() {
    let fix = |reads: f64, text: &str| {
        let scan = one(text, cheap)
            .table("orders", |_| {})
            .index("orders", "orders_note", &["note"], |index| {
                (index.reads, index.size_bytes) = (Some(reads), Some(1.0e6));
            })
            .table("lines", |_| {})
            .index("lines", "lines_note", &["note"], |index| {
                (index.reads, index.size_bytes) = (Some(0.0), Some(1.0e6));
            });
        fix_of(scan)
    };
    let update = "UPDATE app.orders SET note = $1 WHERE id = $2";
    let unused = fix(0.0, update);
    assert!(unused.contains("orders_note has had no reads") && !unused.contains("lines_note"), "{unused}");
    assert!(!fix(1.0, update).contains("no reads"));
}

#[test]
fn a_writes_triggers_are_part_of_its_time() {
    let summary = |text: &str, events: &str| {
        let events = events.to_owned();
        let said = told(one(text, cheap).table("orders", |table| {
            table.storage = Some(TableStorage { options: vec![trigger("audit", &events)], ..TableStorage::default() });
        }));
        (said.summary.contains("(audit)"), said.metric_labels.iter().any(|label| label == "Triggers on table"))
    };
    let (yes, no) = ((true, true), (false, false));
    assert_eq!(summary("UPDATE app.orders SET note = $1 WHERE id = $2", "U"), yes);
    assert_eq!(summary("UPDATE app.orders SET note = $1 WHERE id = $2", "ID"), no);
    assert_eq!(summary("DELETE FROM app.orders WHERE id = $2", "D"), yes);
    assert_eq!(summary("INSERT INTO app.orders (id) VALUES ($1)", "I"), yes);
    assert_eq!(summary(READ, "IUD"), no);
}

#[test]
fn the_verification_expects_what_the_fix_moves() {
    static COUNTS: Profile = Profile {
        grammar: &GrammarProfile {
            counter_return: Some(CounterReturn::Projection {
                clause: "returning",
                updated_row: None,
                add_assignment: false,
            }),
            ..base_grammar()
        },
        ..WEIGHS_PLANS
    };
    let expected = |text: &str, change: fn(&mut QueryStat)| {
        decided(one(text, change), None, |_, case| match case.verify {
            Verify::Scan(expect) => Some(expect),
            _ => None,
        })
    };
    assert_eq!(expected(READ, |_| {}), Some(Expect::CheaperRuns));
    assert_eq!(expected("COMMIT", |_| {}), Some(Expect::Session));
    let locked: fn(&mut QueryStat) = |q| waited(q, WaitClass::Lock, 0.5);
    assert_eq!(expected(READ, locked), Some(Expect::CheaperRuns));
    let number = "UPDATE app.numbers SET last = last + 1 WHERE id = 7 RETURNING last";
    let counter = ScanFixture::of(&COUNTS).query("q", number, |_| {});
    let expect = decided(counter, None, |_, case| match case.verify {
        Verify::Scan(expect) => Some(expect),
        _ => None,
    });
    assert_eq!(expect, Some(Expect::Counter));

    let line = |windowed: bool, expect| {
        let scan = one(READ, |_| {}).workload(|workload| workload.windowed = windowed);
        decided(scan, None, |cx, _| verify_line(cx, expect, false))
    };
    for expect in [
        Expect::Storage,
        Expect::RecordedWait,
        Expect::CheaperRuns,
        Expect::FewerRuns,
        Expect::Counter,
        Expect::Session,
        Expect::Average,
        Expect::TimeOrStops,
    ] {
        let (totals, window) = (line(false, expect), line(true, expect));
        assert!(totals.contains("culprit") && !window.contains("culprit"), "{expect:?}: {totals} | {window}");
    }
    assert_eq!(line(false, Expect::Measure), line(true, Expect::Measure));
}

/// An average says nothing about one run, and little about two that differ.
#[test]
fn a_summary_opens_with_how_often_it_ran() {
    let summary = |change: fn(&mut QueryStat)| told(one(READ, change)).summary;
    assert!(summary(|_| {}).contains("on average"));
    let once = summary(|q| (q.executions, q.total_time_ms, q.mean_time_ms) = (1.0, 700.0, 700.0));
    assert!(!once.contains("on average") && once.contains("700 ms"), "{once}");
    let two = summary(|q| {
        (q.executions, q.total_time_ms, q.mean_time_ms) = (2.0, 1_010.0, 505.0);
        q.max_time_ms = Some(1_000.0);
    });
    assert!(two.contains("taking") && !two.contains("on average"), "{two}");
}

/// Two steps without a cost of their own are named, and the costliest one stands alone only if no other has a cost.
#[test]
fn a_plan_that_leaves_steps_without_a_cost_says_which() {
    let summary = |other_cost: f64, kind| {
        told(one(READ, |q| {
            let mut plan = under(plan(NodeKind::Seek, 500.0, |_| {}), kind, |_| {});
            let mut other = step(NodeKind::Seek, 1.0);
            (other.id, other.self_cost, other.subtree_cost) = (7, other_cost, other_cost);
            plan.root.children.push(other);
            q.plan = Some(plan);
        }))
        .summary
    };
    let only = summary(0.0, NodeKind::Sort);
    assert!(only.contains("only step with a cost") && only.contains("the sort"), "{only}");
    assert!(summary(1.0, NodeKind::Sort).contains("the costliest is"));
    assert!(summary(0.0, NodeKind::Aggregate).contains("the grouping"));
    assert!(summary(0.0, NodeKind::Spool).contains("the spool"));
    assert!(summary(0.0, NodeKind::Join).contains("of its estimated cost is"));
}

/// The words for a step say what it reads only as far as the plan or the runs know it.
#[test]
fn a_step_is_described_by_the_best_count_of_its_rows() {
    let said = |examined: Option<f64>, change: fn(&mut PlanNode)| {
        let plan = plan(NodeKind::Scan, 1.0, |node| {
            node.op = "Index Scan".into();
            change(node);
        });
        let mut plan = plan;
        if plan.root.children.is_empty() && plan.root.table_rows == Some(1.0) {
            plan.root.object = None;
        }
        describe_node(&plan, &plan.root, examined)
    };
    let table: fn(&mut PlanNode) = |node| node.table_rows = Some(500.0);
    assert!(said(None, |_| {}).starts_with("an index scan of app.orders"));
    assert!(said(Some(70.0), table).contains("examines 70 rows"));
    let full = said(None, table);
    let estimated = said(None, |node| (node.table_rows, node.rows_read) = (Some(500.0), Some(400.0)));
    assert!(full.contains("500") && estimated.contains("400"));
    assert_ne!(full.replace("500", "400"), estimated, "a table's size is known, and a part of it is estimated");
    let actual = said(None, |node| {
        (node.table_rows, node.rows_read, node.act_rows) = (Some(500.0), Some(400.0), Some(1.0));
    });
    assert_eq!(full.replace("500", "400"), actual);
    let many = said(None, |node| (node.table_rows, node.est_executions) = (Some(500.0), 2.0));
    assert_eq!(many, estimated.replace("400", "1.0K"));
    let seek = said(None, |node| (node.kind, node.rows_read) = (NodeKind::Seek, Some(400.0)));
    assert_eq!(seek, estimated);
    assert!(!said(None, |node| node.table_rows = Some(1.0)).contains("app.orders"));
}

#[test]
fn rows_a_run_keep_two_decimals_under_one() {
    for (rows, said) in [(0.0, "0"), (0.25, "0.25"), (0.5, "0.5"), (0.996, "1"), (1.0, "1"), (1_500.0, "1.5K")] {
        assert_eq!(rows_a_run(rows), said);
    }
}

/// A statement is told by its first word, and a read by what it computes.
#[test]
fn a_statement_is_told_apart_by_what_it_does() {
    let kind = |text: &str| statement_kind(text, &WEIGHS_PLANS, None);
    for write in ["insert into t values (1)", "UPDATE t SET a = 1", "DELETE FROM t", "MERGE INTO t", "REPLACE INTO t"] {
        assert_eq!(kind(write), StatementKind::Write, "{write}");
    }
    assert_eq!(kind("WITH x AS (SELECT 1 /* it's */) DELETE FROM t"), StatementKind::Write);
    assert_eq!(kind("VACUUM t"), StatementKind::Other);
    assert_eq!(kind("SELECT a FROM t"), StatementKind::Read);
    assert_eq!(kind("WITH x AS (SELECT 1) SELECT a FROM x"), StatementKind::Read);
    for aggregate in
        ["SELECT COUNT (*) FROM t", "SELECT a FROM t GROUP BY a", "SELECT DISTINCT a FROM t", "SELECT max(a)"]
    {
        assert_eq!(kind(aggregate), StatementKind::Aggregate, "{aggregate}");
    }
    assert_eq!(kind("SELECT discount(a) FROM t"), StatementKind::Read);
    assert_eq!(kind("SELECT 'count(a)' /* group by b */ FROM t"), StatementKind::Read);
    assert!(calls("select sum(a)", "sum(") && calls("sum(a)", "sum("));
    for longer in ["checksum(a)", "x_sum(a)", "app.sum(a)", "2sum(a)"] {
        assert!(!calls(longer, "sum("), "{longer}");
    }
}

#[test]
fn a_write_has_rows_only_where_the_engine_counts_them() {
    let labels = |profile, kind| rows_labels(profile, kind).is_some();
    assert!(labels(&WEIGHS_PLANS, StatementKind::Write) && !labels(&COUNTS_ROWS, StatementKind::Write));
    assert!(labels(&COUNTS_ROWS, StatementKind::Read));
    let rows = |profile| {
        let scan = ScanFixture::of(profile).query("q", "DELETE FROM app.orders WHERE id = 7", cheap);
        told(scan).metric_labels.iter().filter(|label| label.to_lowercase().contains("rows")).count()
    };
    assert_eq!((rows(&WEIGHS_PLANS), rows(&COUNTS_ROWS)), (1, 1), "rows examined, not rows changed");
}

/// A seek that checks each row it finds may explain reads that return nothing. The plan can't say how many rows.
#[test]
fn a_seek_that_checks_each_row_is_measured_first() {
    let measured = |seek: &str, check: Option<&str>, lookup: bool| {
        let scan = one(READ, |q| {
            (q.logical_reads, q.rows) = (Some(500_000.0), Some(0.0));
            let named = |node: &mut PlanNode| node.names.index = Some(SqlIdent::new("orders_day").unwrap());
            let mut found = plan(NodeKind::Seek, 1.0, |node| {
                named(node);
                node.seek_predicate = Some(seek.into());
                if !lookup {
                    node.predicate = check.map(Into::into);
                }
            });
            if lookup {
                let mut row = found.root.clone();
                (row.id, row.kind, row.seek_predicate) = (2, NodeKind::Lookup, None);
                row.names.index = None;
                row.predicate = check.map(Into::into);
                found = under(found, NodeKind::Join, |join| join.children.push(row));
            }
            q.plan = Some(found);
        });
        decided(scan, None, |cx, case| {
            let lookups = matches!(case.lead, Lead::Lookups(_));
            assert_eq!(lookups, matches!(case.remedy, Remedy::Measure { .. }));
            (lookups, case.plan_node, render(cx, case).summary)
        })
    };
    let (lookups, node, said) = measured("day = 7", Some("state = 'open'"), false);
    assert!(lookups && said.contains("checks each row it finds for state"), "{said}");
    assert_eq!(node, Some(1));
    let (lookups, node, said) = measured("day = 7", Some("state = 'open'"), true);
    assert!(lookups && said.contains("looks up each row it finds"), "{said}");
    assert_eq!(node, Some(2));
    assert!(!measured("day = 7", None, false).0 && !measured("day = 7", None, true).0);
    assert!(!measured("day = 7", Some("DAY = 8"), false).0, "it checks the column it seeks on");
    assert!(measured("day > 7", Some("state = 'open'"), false).0);
}

/// The check takes the largest shares first, and lists the statements that stopped after the ones that run.
#[test]
fn the_largest_statements_are_reported_first() {
    use culprit_check_kit::test_support::findings_prepared;
    let scan = (0..9).fold(ScanFixture::of(&WEIGHS_PLANS), |scan, at| {
        let text = format!("SELECT c{at} FROM app.orders");
        scan.query(&format!("q{at}"), &text, |query| {
            query.total_time_ms = 1e7 * f64::from(at + 1);
            query.mean_time_ms = query.total_time_ms / query.executions;
        })
    });
    let found = findings_prepared(&scan.admit(), |fixture| {
        let native = Native { policy: fixture.engine().plan_policy(), key_lookups: None };
        let catalog = admitted_catalog(fixture, 30.0);
        let diagnosis = HeavyDiagnosis::bind(fixture.plans(), catalog, Box::new(native), IntervalHistoryPolicy::NONE);
        culprit_check_kit::test_support::run(fixture, &diagnosis)
    });
    let ids: Vec<_> = found.iter().map(|finding| finding.id.as_str()).collect();
    assert_eq!(ids, ["q8", "q7", "q6", "q5", "q4", "q3"].map(|id| format!("heavy-query:{id}")));
}
