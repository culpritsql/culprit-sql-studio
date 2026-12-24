//! Which scans in the captured plans an index would replace, and with which columns.
use super::*;
use crate::tests::{COUNTS_ROWS_EXAMINED, prepared_scans};
use culprit_check_kit::test_support::{self, ScanFixture};

type Change = fn(&mut PlanNode);

const FILTER: &str = "status = 'open'";
const TABLE_ROWS: f64 = 100_000.0;

fn step(kind: NodeKind, est_rows: f64) -> PlanNode {
    PlanNode { predicate: Some(FILTER.into()), ..test_support::step(kind, est_rows) }
}

fn keeps_few(node: &PlanNode, counts_examined_rows: bool) -> Option<bool> {
    plan_keeps_few(node, None, FILTER, TABLE_ROWS, counts_examined_rows)
}

#[test]
fn a_guess_about_what_a_filter_keeps_proves_nothing() {
    let mut scan = step(NodeKind::Scan, 100.0);
    assert_eq!(keeps_few(&scan, false), Some(true));
    assert_eq!(keeps_few(&step(NodeKind::Scan, 50_000.0), false), Some(false));

    scan.facts_mut().selectivity_guess = Some("a default".into());
    assert_eq!(keeps_few(&scan, false), None);
    scan.act_rows = Some(50_000.0);
    scan.rows_read = Some(TABLE_ROWS);
    scan.facts_mut().selectivity_guess = None;
    assert_eq!(keeps_few(&scan, false), Some(false), "what the run counted outweighs the estimate");
}

#[test]
fn mysql_says_how_much_a_filter_keeps_or_nothing_does() {
    let mut scan = step(NodeKind::Scan, 100.0);
    assert_eq!(keeps_few(&scan, true), None, "without its share, the estimate could be a fixed guess");
    for (percent, expected) in [(10.0, None), (0.5, Some(true))] {
        scan.facts_mut().estimated_filtered_percent = Some(percent);
        assert_eq!(keeps_few(&scan, true), expected, "{percent}");
    }
}

#[test]
fn an_index_search_needs_the_rows_it_read_before_its_filter() {
    let mut search = step(NodeKind::Seek, 100.0);
    assert_eq!(keeps_few(&search, false), None);
    for (read, expected) in [(TABLE_ROWS, true), (200.0, false)] {
        search.rows_read = Some(read);
        assert_eq!(keeps_few(&search, false), Some(expected), "{read}");
    }
    search.act_rows = Some(0.0);
    search.rows_read = Some(0.0);
    assert_eq!(keeps_few(&search, false), Some(false), "a search that read nothing has nothing to save");
}

/// `orders` has 100,000 rows, and a statement's plan reads it all for the row that passes `filter`.
fn full_read(filter: &str, change: impl FnOnce(&mut PlanNode)) -> ScanFixture {
    ScanFixture::healthy().table("orders", |table| table.rows = Some(TABLE_ROWS)).full_scan(
        "q1",
        "orders",
        filter,
        |query| change(&mut query.plan.as_mut().unwrap().root),
    )
}

/// The keys of each index to consider.
fn keys(scan: ScanFixture) -> Vec<Vec<String>> {
    prepared_scans(&scan.admit()).groups().iter().map(|group| group.keys.clone()).collect()
}

fn reported(scan: ScanFixture) -> bool {
    !keys(scan).is_empty()
}

#[test]
fn a_statement_matters_from_half_a_percent_of_the_time() {
    let share = |of_a_thousand: f64| {
        let scan = full_read(FILTER, |_| {}).other_work(1_000.0 - of_a_thousand);
        reported(scan.workload(|workload| {
            workload.queries[0].total_time_ms = of_a_thousand;
            workload.total_time_ms = 1_000.0;
        }))
    };
    assert!(share(5.0));
    assert!(!share(4.9));
}

#[test]
fn a_table_is_large_enough_from_ten_thousand_rows() {
    let rows = |rows| reported(full_read(FILTER, |_| {}).with(|fields| fields.tables[0].rows = Some(rows)));
    assert!(rows(10_000.0));
    assert!(!rows(9_999.0));
}

#[test]
fn a_step_that_an_index_would_not_replace_is_left_alone() {
    let steps: [(&str, Change); 9] = [
        ("another kind of step", |step| step.kind = NodeKind::Lookup),
        ("a search without its condition", |step| step.kind = NodeKind::Seek),
        ("no filter", |step| step.predicate = None),
        ("a partition that a run would skip", |step| step.facts_mut().partition_pruning = Some("day".into())),
        ("a columnstore", |step| step.facts_mut().storage = Some("columnstore".into())),
        ("a view kept as a table", |step| {
            step.facts_mut().relation_kind = Some(culprit_model::plan::PlanRelationKind::IndexedView);
        }),
        ("another database", |step| {
            step.names.relation.as_mut().unwrap().catalog = Some(culprit_model::SqlIdent::new("archive").unwrap());
        }),
        ("no column to look up", |step| step.predicate = Some("status <> 'open'".into())),
        ("most rows pass", |step| step.est_rows = 10_001.0),
    ];
    assert!(reported(full_read(FILTER, |_| {})));
    for (step, change) in steps {
        assert!(!reported(full_read(FILTER, change)), "{step}");
    }
    let refused = full_read(FILTER, |_| {}).admit();
    let catalog = crate::tests::admitted_catalog(&refused, 10.0);
    let prepared = PreparedScans::admit(catalog, &refused.scan(), refused.roster(), |_, table| table != "orders");
    assert!(prepared.unwrap().groups().is_empty(), "the caller leaves this table out");
}

/// Some engines read in one step and filter in the next.
#[test]
fn the_filter_may_be_the_step_above_the_read() {
    let above = |op: &str, change: fn(&mut PlanNode)| {
        full_read(FILTER, |root| {
            let mut read = PlanNode { id: 2, predicate: None, ..root.clone() };
            change(&mut read);
            (root.op, root.kind) = (op.into(), NodeKind::Other);
            root.names = Default::default();
            root.children = vec![read];
        })
    };
    assert_eq!(keys(above("Filter", |_| {})), [["status"]]);
    assert!(!reported(above("Sort", |_| {})));

    // Without the table's size, what the read returned to the filter is what it read.
    let unsized_read = |rows: f64| {
        let scan = above("Filter", |read| (read.act_rows, read.act_executions) = (Some(1.0), Some(1.0)));
        reported(scan.with(|fields| fields.tables[0].rows = None).workload(|workload| {
            let root = &mut workload.queries[0].plan.as_mut().unwrap().root;
            (root.act_rows, root.act_executions) = (Some(1.0), Some(1.0));
            root.children[0].act_rows = Some(rows);
        }))
    };
    assert!(unsized_read(10_000.0));
    assert!(!unsized_read(9_999.0));
}

#[test]
fn an_index_gets_every_equality_and_the_first_range() {
    let of = |filter: &str| keys(full_read(filter, |_| {})).pop();
    assert_eq!(of("status = 'open' AND customer_id = 7").unwrap(), ["status", "customer_id"]);
    assert_eq!(of("status = 'open' AND day > 3 AND total > 4").unwrap(), ["status", "day"]);
    assert_eq!(of("day > 3 AND total > 4").unwrap(), ["day"]);
}

#[test]
fn an_index_that_starts_with_the_filter_is_enough() {
    let beside = |filter: &str, columns: &[&str], change: fn(&mut culprit_model::catalog::IndexStat)| {
        reported(full_read(filter, |_| {}).index("orders", "ix", columns, change))
    };
    const BOTH: &str = "status = 'open' AND customer_id = 7";
    assert!(!beside(BOTH, &["customer_id", "status", "day"], |_| {}));
    assert!(beside(BOTH, &["customer_id", "day", "status"], |_| {}));
    assert!(beside(BOTH, &["customer_id"], |_| {}));
    assert!(!beside("status = 'open' AND day > 3", &["status"], |_| {}), "the equality alone finds few rows");
    assert!(!beside("day > 3 AND total > 4", &["day"], |_| {}));
    assert!(beside("day > 3 AND total > 4", &["total"], |_| {}));
    let others: [fn(&mut culprit_model::catalog::IndexStat); 3] = [
        |index| index.is_disabled = true,
        |index| index.schema = "archive".into(),
        |index| index.table = "invoices".into(),
    ];
    for change in others {
        assert!(beside(BOTH, &["customer_id", "status"], change));
    }
    assert!(!beside(BOTH, &["customer_id", "status"], |index| {
        (index.schema, index.table) = ("APP".into(), "ORDERS".into());
    }));
}

/// A search that reads many rows and drops most of them needs its filter in the index too.
#[test]
fn an_index_search_gains_the_columns_of_its_filter() {
    let search = |found: &'static str, filter: &str, read: f64| {
        full_read(filter, |step| {
            (step.kind, step.seek_predicate, step.rows_read) = (NodeKind::Seek, Some(found.into()), Some(read));
        })
    };
    assert_eq!(keys(search("customer_id = 7", FILTER, 10_000.0)), [["customer_id", "status"]]);
    assert!(!reported(search("customer_id = 7", FILTER, 9_999.0)));
    assert!(!reported(search("status = 'open' AND customer_id = 7", "STATUS = 'open'", 1.0e5)), "it has them all");
    assert_eq!(keys(search("day > 3", "day < 9 AND status = 'open'", 1.0e5)), [["status", "day"]]);
    assert!(!reported(search("customer_id = 7", "status <> 'open'", 1.0e5)));
    assert!(!reported(search("customer_id <> 7", FILTER, 1.0e5)));
    let served = search("customer_id = 7", FILTER, 1.0e5).index("orders", "ix", &["status", "customer_id"], |_| {});
    assert!(!reported(served));
    let partly = search("customer_id = 7", FILTER, 1.0e5).index("orders", "ix", &["customer_id"], |_| {});
    assert!(reported(partly));
}

#[test]
fn statements_that_want_the_same_index_share_one_group() {
    let positions = |scan: ScanFixture| {
        let fixture = scan.admit();
        let positions = |group: &ScanGroup<'_>| group.positions().collect::<Vec<_>>();
        prepared_scans(&fixture).groups().iter().map(positions).collect::<Vec<_>>()
    };
    let second = |table: &str, filter: &str| {
        let scan = full_read(FILTER, |_| {}).table("invoices", |table| table.rows = Some(TABLE_ROWS));
        positions(scan.full_scan("q2", table, filter, |_| {}))
    };
    assert_eq!(second("orders", "Status = 'closed'"), [[0, 1]]);
    assert_eq!(second("orders", "customer_id = 7"), [[0], [1]]);
    assert_eq!(second("invoices", FILTER), [[0], [1]]);

    let twice = full_read(FILTER, |root| {
        let again = PlanNode { id: 2, ..root.clone() };
        root.children = vec![again];
    });
    assert_eq!(positions(twice), [[0]], "a plan that reads the table twice is one statement");
    let schemas = full_read(FILTER, |_| {}).full_scan("q2", "orders", FILTER, |query| {
        let relation = query.plan.as_mut().unwrap().root.names.relation.as_mut().unwrap();
        relation.schema = Some(culprit_model::SqlIdent::new("archive").unwrap());
    });
    assert_eq!(positions(schemas), [[0]], "nothing says how large the other schema's table is");
}

/// Whether every filter without an index could be judged.
#[test]
fn a_filter_nobody_measured_leaves_the_plan_unjudged() {
    let measured = |scan: ScanFixture| {
        let fixture = scan.admit();
        let catalog = crate::tests::admitted_catalog(&fixture, 10.0);
        let query = &fixture.base().queries()[0];
        let policy = fixture.engine().plan_policy();
        let input = culprit_plans::insights::PlanInput::for_policy(query.plan.as_ref().unwrap(), policy).unwrap();
        let reading = PlanReading::application(0, query, input).unwrap();
        let workload = fixture.base().fields().workload.as_ref();
        reading.scans_are_measured(workload, fixture.engine().spec(), &catalog, |_, _| true)
    };
    assert!(measured(full_read(FILTER, |_| {})));
    assert!(!measured(full_read(FILTER, |step| step.facts_mut().selectivity_guess = Some("a default".into()))));
    assert!(!measured(full_read(FILTER, |_| {}).with(|fields| fields.tables[0].rows = None)));
    let small = full_read(FILTER, |step| step.facts_mut().selectivity_guess = Some("a default".into()))
        .with(|fields| fields.tables[0].rows = Some(9_999.0));
    assert!(measured(small), "a small table costs little either way");
}

/// Where the engine counts the rows a statement examined and returned, its runs say more than its plan.
#[test]
fn what_the_runs_kept_outweighs_the_plan() {
    let kept = |rows: f64, text: &str| {
        let scan = ScanFixture::of(&COUNTS_ROWS_EXAMINED)
            .table("orders", |table| table.rows = Some(TABLE_ROWS))
            .full_scan("q1", "orders", FILTER, |query| {
                query.text = text.into();
                (query.executions, query.logical_reads, query.rows) =
                    (10.0, Some(10.0 * TABLE_ROWS), Some(10.0 * rows));
            });
        reported(scan)
    };
    const ALL: &str = "SELECT id FROM app.orders WHERE status = 'open'";
    assert!(kept(10_000.0, ALL));
    assert!(!kept(10_001.0, ALL));
    assert!(!kept(10.0, "SELECT COUNT(*) FROM app.orders WHERE status = 'open'"), "a count returns one row");
}

#[test]
fn the_estimate_is_judged_at_a_tenth_of_the_rows_read() {
    let estimate = |rows, runs: f64| {
        let step = PlanNode { est_executions: runs, ..step(NodeKind::Scan, rows) };
        keeps_few(&step, false)
    };
    assert_eq!(estimate(10_000.0, 1.0), Some(true));
    assert_eq!(estimate(10_001.0, 1.0), Some(false));
    assert_eq!(estimate(10_000.0, 5.0), Some(true), "as many rows on each of five runs");
    let mut unavailable = step(NodeKind::Scan, 100.0);
    unavailable.facts_mut().estimated_rows_unavailable = true;
    assert_eq!(keeps_few(&unavailable, false), None);

    let search = |rows: f64| keeps_few(&PlanNode { rows_read: Some(1_000.0), ..step(NodeKind::Seek, rows) }, false);
    assert_eq!(search(100.0), Some(true));
    assert_eq!(search(101.0), Some(false));
}

#[test]
fn a_run_says_what_it_read_and_what_it_kept() {
    let ran = |read: Option<f64>, kept: f64| {
        let mut read_step = step(NodeKind::Seek, 1.0);
        (read_step.act_rows, read_step.rows_read) = (Some(kept), read);
        keeps_few(&read_step, false)
    };
    assert_eq!(ran(Some(1_000.0), 100.0), Some(true));
    assert_eq!(ran(Some(1_000.0), 101.0), Some(false));
    assert_eq!(ran(None, 100.0), None);

    let filtered = |own_read: Option<f64>, kept: Option<f64>| {
        let read = PlanNode { act_rows: Some(1_000.0), rows_read: own_read, ..step(NodeKind::Seek, 1.0) };
        let above = PlanNode { act_rows: kept, ..step(NodeKind::Other, 1.0) };
        plan_keeps_few(&read, Some(&above), FILTER, TABLE_ROWS, false)
    };
    assert_eq!(filtered(None, Some(100.0)), Some(true));
    assert_eq!(filtered(None, Some(101.0)), Some(false));
    assert_eq!(filtered(None, None), None);
    assert_eq!(filtered(Some(10_000.0), Some(1.0)), Some(true), "the search itself kept a tenth");
    assert_eq!(filtered(Some(9_999.0), Some(1.0)), Some(false));
}

/// A statement whose plan wasn't captured may still read a table in full.
#[test]
fn full_reads_are_collected_for_the_checks_that_run() {
    use culprit_check_kit::SharedCheck;
    let fixture = full_read(FILTER, |_| {}).query("q2", "SELECT id FROM app.orders", |_| {}).admit();
    let of = |checks: &'static [SharedCheck]| {
        let scan = fixture.scan_opted_in(checks);
        let catalog = crate::tests::admitted_catalog(&fixture, 10.0);
        let prepared = PreparedScans::admit(catalog, &scan, fixture.roster(), |_, _| true).unwrap();
        (prepared.groups().len(), prepared.full_scan_queries().map(|query| query.id.clone()).collect::<Vec<_>>())
    };
    assert_eq!(of(&[SharedCheck::FilteredScan]), (1, vec![]));
    assert_eq!(of(&[SharedCheck::ScanHeavy]), (0, vec!["q1".into(), "q2".into()]));
    assert_eq!(of(&[]), (0, vec![]));
}

#[test]
fn a_group_covers_its_own_table() {
    let fixture = full_read(FILTER, |_| {}).admit();
    let prepared = prepared_scans(&fixture);
    assert!(prepared.covers_table("APP", "Orders"));
    assert!(!prepared.covers_table("archive", "orders"));
    assert!(!prepared.covers_table("app", "invoices"));
}

/// The unused-index check leaves out an index that another finding already says to drop or rebuild.
#[test]
fn an_index_to_rebuild_or_drop_is_named_once() {
    let covered = |scan: ScanFixture| prepared_scans(&scan.admit()).covered_or_rebuilt().unwrap();
    let disabled = |columns: &[&str]| {
        full_read(FILTER, |_| {}).index("orders", "other", &["day"], |_| {}).index("orders", "ix", columns, |index| {
            index.is_disabled = true;
        })
    };
    assert_eq!(covered(disabled(&["status"])), [1]);
    assert_eq!(covered(disabled(&["customer_id"])), [0usize; 0]);
    let twice = disabled(&["status"]).index("orders", "z", &["day"], |_| {});
    assert_eq!(covered(twice), [1, 2]);
}
