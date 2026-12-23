//! What a filter without an index costs, what to do about it, and what a statement's own runs say.
use super::*;
use crate::tests::{COUNTS_ROWS_EXAMINED, admitted_catalog, prepared_scans};
use culprit_check_kit::test_support::{ScanFixture, findings_prepared, profile::PROFILE, run};
use culprit_model::{PlanRelationName, SqlIdent, finding::Finding, plan::PlanIndexHint};

const TABLE_ROWS: f64 = 100_000.0;

/// Leaves out a column named `payload`, and rebuilds a disabled index in so many words.
struct Host;

impl Measurements for Host {
    fn omit_large(&self, _: &str, _: &str, include: &mut Vec<String>) -> Option<Message> {
        include.retain(|column| column != "payload");
        None
    }

    fn restore(&self, position: usize, include: &[String]) -> Fix {
        Fix { summary: rebuilt(position, &include.join(", ")), sql: None, cost: None }
    }
}

/// What the host says of the disabled index and the columns it gets.
fn rebuilt(position: usize, include: &str) -> String {
    t!("common.widen_index.held", index = format!("ix_{position}"), columns = include)
}

/// A statement whose plan reads all 100,000 rows of `orders` for the few that match both columns.
fn full_read() -> ScanFixture {
    ScanFixture::healthy().table("orders", |table| table.rows = Some(TABLE_ROWS)).full_scan(
        "q1",
        "orders",
        "customer_id = 7 AND status = 'open'",
        |_| {},
    )
}

fn found(scan: ScanFixture) -> Vec<Finding> {
    findings_prepared(&scan.admit(), |fixture| {
        run(fixture, &FilteredCheck::bind(&prepared_scans(fixture), fixture.policies(), Host))
    })
}

fn finding(scan: ScanFixture) -> Finding {
    let mut found = found(scan);
    assert_eq!(found.len(), 1);
    found.remove(0)
}

/// The part of a statement spent in the scan, by the plan's own costs.
#[test]
fn a_scan_costs_its_part_of_the_statement() {
    let severity = |change: fn(&mut culprit_model::plan::PortablePlan)| {
        let scan = full_read().workload(|workload| {
            // Ten minutes of database time a day, where the scan is the whole statement.
            (workload.queries[0].total_time_ms, workload.total_time_ms) = (6_000_000.0, 6_000_000.0);
            change(workload.queries[0].plan.as_mut().unwrap());
        });
        finding(scan).severity
    };
    assert_eq!(severity(|_| {}), Severity::High);
    assert_eq!(severity(|plan| plan.total_cost = 1.1), Severity::Medium);
    assert_eq!(severity(|plan| (plan.total_cost, plan.root.subtree_cost) = (1.1, 1.1)), Severity::High);
    assert_eq!(severity(|plan| (plan.total_cost, plan.root.subtree_cost) = (0.0, 0.0)), Severity::High);
    assert_eq!(
        severity(|plan| (plan.total_cost, plan.root.subtree_cost, plan.root.self_cost) = (0.0, 0.0, 0.0)),
        Severity::High,
        "a plan without costs says nothing about the part"
    );
}

#[test]
fn the_foreign_key_on_the_same_columns_is_named() {
    let named = |column: &str, change: fn(&mut ForeignKey)| {
        let summary = finding(full_read().foreign_key("orders", column, "customers", change)).summary;
        summary.contains("is also the foreign key to customers")
    };
    assert!(named("Customer_ID", |_| {}));
    assert!(named("customer_id", |key| (key.schema, key.table) = ("APP".into(), "ORDERS".into())));
    assert!(named("customer_id", |key| key.columns.push("status".into())));
    assert!(!named("region", |_| {}));
    assert!(!named("customer_id", |key| key.columns.push("region".into())));
    assert!(!named("customer_id", |key| key.columns.clear()));
    assert!(!named("customer_id", |key| key.schema = "archive".into()));
    assert!(!named("customer_id", |key| key.table = "invoices".into()));
}

#[test]
fn a_disabled_index_that_would_serve_the_filter_is_rebuilt() {
    let summary = |columns: &[&str], change: fn(&mut culprit_model::catalog::IndexStat)| {
        let scan = full_read().index("orders", "ix_off", columns, |index| {
            index.is_disabled = true;
            change(index);
        });
        let finding = finding(scan);
        (
            finding.fix.unwrap().summary.starts_with("ix_0 already has these keys"),
            finding.summary.contains("Only ix_off"),
        )
    };
    assert_eq!(summary(&["status", "customer_id", "day"], |_| {}), (true, true));
    assert_eq!(summary(&["customer_id", "status"], |index| index.table = "ORDERS".into()), (true, true));
    assert_eq!(summary(&["customer_id"], |_| {}), (false, false));
    assert_eq!(summary(&["customer_id", "status"], |index| index.schema = "archive".into()), (false, false));
    assert_eq!(summary(&["customer_id", "status"], |index| index.table = "invoices".into()), (false, false));
}

/// The filter of a search leaves out the columns the search already finds.
#[test]
fn a_disabled_index_serves_a_search_only_with_all_its_columns() {
    let position = |keys: &[&str], predicate: &str, columns: &[&str]| {
        let fixture = full_read().index("orders", "ix_off", columns, |index| index.is_disabled = true).admit();
        let catalog = admitted_catalog(&fixture, 10.0);
        let group = ScanGroup {
            schema: "app".into(),
            table: "orders".into(),
            keys: keys.iter().map(|&key| key.into()).collect(),
            predicate: predicate.into(),
            rows: TABLE_ROWS,
            queries: Vec::new(),
        };
        disabled_leading_index(&catalog, &group)
    };
    assert_eq!(position(&["customer_id", "status"], "status = 'open'", &["status"]), None);
    assert_eq!(position(&["customer_id", "status"], "status = 'open'", &["status", "customer_id"]), Some(0));
    assert_eq!(position(&["status", "day"], "status = 'open' AND day > 3", &["status"]), Some(0));
    assert_eq!(position(&["day"], "day > 3 AND total > 4", &["day"]), Some(0));
    assert_eq!(position(&["day"], "day > 3 AND total > 4", &["total"]), None);
}

/// Every statement on it stopped, and the catalog no longer lists the table.
#[test]
fn a_table_that_is_gone_needs_no_index() {
    let gone = |table: &str, runs: f64| {
        let scan = ScanFixture::healthy().table(table, |table| table.rows = Some(TABLE_ROWS)).full_scan(
            "q1",
            "orders",
            "customer_id = 7",
            |query| {
                query.executions = runs;
                query.plan.as_mut().unwrap().root.table_rows = Some(TABLE_ROWS);
            },
        );
        let finding = finding(scan);
        (finding.actionability == Actionability::History, finding.summary.contains("isn't in the database's catalog"))
    };
    assert_eq!(gone("customers", 1.0), (true, true));
    assert_eq!(gone("customers", 1_000.0), (false, false), "it still runs, so the table may only be hidden");
    assert_eq!(gone("ORDERS", 1.0).1, false);
}

/// The columns a plan asks to carry along join the index only when the request is about these very keys.
#[test]
fn an_index_request_for_the_same_keys_adds_its_columns() {
    let ident = |name: &str| SqlIdent::new(name).unwrap();
    let carried = |change: &dyn Fn(&mut PlanIndexHint)| {
        let mut hint = PlanIndexHint {
            target: Some(PlanRelationName { catalog: None, schema: Some(ident("APP")), relation: ident("Orders") }),
            equality: vec![ident("Status")],
            inequality: vec![ident("customer_id")],
            include: vec![ident("total"), ident("payload"), ident("STATUS"), ident("Total")],
            impact_pct: 90.0,
        };
        change(&mut hint);
        let off = full_read().index("orders", "ix_off", &["customer_id", "status"], |index| index.is_disabled = true);
        let scan = off.workload(|workload| {
            workload.queries[0].plan.as_mut().unwrap().index_hints = vec![hint];
        });
        finding(scan).fix.unwrap().summary
    };
    assert_eq!(carried(&|_| {}), rebuilt(0, "total"), "neither a key, nor twice, nor too large");
    assert_eq!(carried(&|hint| hint.inequality.clear()), rebuilt(0, ""));
    assert_eq!(carried(&|hint| hint.target = None), rebuilt(0, ""));
    assert_eq!(carried(&|hint| hint.target.as_mut().unwrap().relation = ident("invoices")), rebuilt(0, ""));
    assert_eq!(carried(&|hint| hint.target.as_mut().unwrap().schema = Some(ident("archive"))), rebuilt(0, ""));
}

/// The workload still remembers who created the index the catalog no longer has.
#[test]
fn an_index_that_was_dropped_is_recalled() {
    let recalled = |statement: &str| {
        let scan = full_read().query("ddl", statement, |query| query.total_time_ms = 1.0);
        let fixture = scan.index("orders", "ix_kept", &["day"], |_| {}).admit();
        dropped_index(fixture.base(), "app", "orders", "Customer_ID").map(|dropped| dropped.name)
    };
    let named = |statement: &str| recalled(statement).as_deref() == Some("ix_customer");
    assert!(named("CREATE INDEX ix_customer ON app.orders (customer_id)"));
    assert!(named(
        "create unique index concurrently if not exists [ix_customer] on only [App].[Orders] ([customer_id] desc, day)"
    ));
    assert!(named("CREATE INDEX ix_customer ON orders (customer_id)"));
    assert!(named("CREATE INDEX ix_customer ON sales.app.orders (customer_id)"));
    assert_eq!(recalled("CREATE INDEX ix_customer ON archive.orders (customer_id)"), None);
    assert_eq!(recalled("CREATE INDEX ix_customer ON app.invoices (customer_id)"), None);
    assert_eq!(recalled("CREATE INDEX ix_customer ON app.orders (day, customer_id)"), None);
    assert_eq!(recalled("CREATE INDEX ix_kept ON app.orders (customer_id)"), None, "it is still there");
    assert_eq!(recalled("CREATE INDEX ON app.orders (customer_id)"), None);
    assert_eq!(recalled("ALTER INDEX ix_customer ON app.orders REBUILD (customer_id)"), None);
    assert_eq!(recalled("CREATE STATISTICS ix_customer ON app.orders (customer_id)"), None);
}

/// Rows returned measure the filter only where each row that passes it comes back.
#[test]
fn a_statement_returns_every_kept_row_when_nothing_folds_them() {
    let every = |text: &str| returns_every_kept_row(text, PROFILE.grammar());
    assert!(every("SELECT id FROM app.orders WHERE status = 'open'"));
    assert!(every("SELECT o.count, account(id) FROM app.orders o WHERE status = 'open'"));
    for folded in [
        "UPDATE app.orders SET status = 'open'",
        "SELECT id FROM app.orders WHERE id IN (SELECT 1)",
        "SELECT status FROM app.orders GROUP BY status",
        "SELECT DISTINCT status FROM app.orders",
        "SELECT TOP 5 id FROM app.orders",
        "SELECT id FROM app.orders FETCH FIRST 5 ROWS ONLY",
        "SELECT COUNT(*) FROM app.orders",
        "SELECT max (id) FROM app.orders",
        "SELECT id FROM app.orders o, app.customers c",
        "SELECT 1",
    ] {
        assert!(!every(folded), "{folded}");
    }
}

/// A statement that read `examined` rows on each run and returned `returned` of a table of 100,000.
fn measured(examined: Option<f64>, returned: Option<f64>, change: fn(&mut QueryStat)) -> Option<bool> {
    let fixture = ScanFixture::healthy()
        .query("q1", "SELECT id FROM app.orders WHERE status = 'open'", |query| {
            query.executions = 10.0;
            query.logical_reads = examined.map(|rows| rows * 10.0);
            query.rows = returned.map(|rows| rows * 10.0);
            change(query);
        })
        .admit();
    measured_keeps_few_in(&COUNTS_ROWS_EXAMINED, &fixture.base().queries()[0], TABLE_ROWS)
}

#[test]
fn runs_that_read_half_the_table_say_what_the_filter_keeps() {
    assert_eq!(measured(Some(50_000.0), Some(10_000.0), |_| {}), Some(true));
    assert_eq!(measured(Some(50_000.0), Some(10_001.0), |_| {}), Some(false));
    assert_eq!(measured(Some(49_999.0), Some(10.0), |_| {}), None, "an index already found most of them");
    assert_eq!(measured(None, Some(10.0), |_| {}), None);
    assert_eq!(measured(Some(50_000.0), None, |_| {}), None);
    assert_eq!(measured(Some(50_000.0), Some(10.0), |query| query.executions = 0.0), None);
    assert_eq!(measured(Some(50_000.0), Some(10.0), |query| query.text.push_str(" LIMIT 10")), None);
    let fixture = full_read().admit();
    let pages = measured_keeps_few_in(&PROFILE, &fixture.base().queries()[0], TABLE_ROWS);
    assert_eq!(pages, None, "pages read aren't rows examined");
}

/// The share the runs measured, on the one scan of a plan it can belong to.
#[test]
fn the_measured_share_belongs_to_the_only_scan_of_the_plan() {
    let share = |profile, change: fn(&mut PlanNode)| {
        let fixture = full_read()
            .workload(|workload| {
                let query = &mut workload.queries[0];
                query.text = "SELECT id FROM app.orders WHERE status = 'open'".into();
                (query.executions, query.logical_reads, query.rows) = (10.0, Some(1.0e6), Some(50_000.0));
                change(&mut query.plan.as_mut().unwrap().root);
            })
            .admit();
        let catalog = admitted_catalog(&fixture, 10.0);
        let mut queries = fixture.native_queries::<culprit_model::plan::NoNativePlanFacts>();
        mark_measured_kept_plans(&mut queries, &catalog, profile);
        let root = &queries[0].plan.as_ref().unwrap().root;
        assert_eq!(root.facts().measured_kept_share.is_some(), root.props.contains_key(MEASURED_KEPT));
        root.facts().measured_kept_share
    };
    assert_eq!(share(&COUNTS_ROWS_EXAMINED, |_| {}), Some(0.05));
    assert_eq!(share(&PROFILE, |_| {}), None);
    assert_eq!(share(&COUNTS_ROWS_EXAMINED, |scan| scan.kind = NodeKind::Seek), None);
    assert_eq!(share(&COUNTS_ROWS_EXAMINED, |scan| scan.act_rows = Some(5.0)), None, "the plan has its own count");
    assert_eq!(share(&COUNTS_ROWS_EXAMINED, |scan| scan.predicate = None), None);
    let second = |scan: &mut PlanNode| scan.children = vec![PlanNode { id: 2, ..scan.clone() }];
    assert_eq!(share(&COUNTS_ROWS_EXAMINED, second), None);
    let nameless = |scan: &mut PlanNode| {
        scan.children = vec![PlanNode { id: 2, names: Default::default(), ..scan.clone() }];
    };
    assert_eq!(share(&COUNTS_ROWS_EXAMINED, nameless), Some(0.05), "a step without a table reads none");
    let stale = |scan: &mut PlanNode| {
        scan.kind = NodeKind::Seek;
        scan.facts_mut().measured_kept_share = Some(0.5);
        scan.props.insert(MEASURED_KEPT.into(), "0.5".into());
    };
    assert_eq!(share(&COUNTS_ROWS_EXAMINED, stale), None, "what an earlier scan measured goes");
}

#[test]
fn a_step_that_covers_part_of_a_table_counts_its_own_rows() {
    let fixture = full_read()
        .index("orders", "ix_open", &["customer_id"], |index| index.filter = Some("status = 'open'".into()))
        .index("orders", "ix_all", &["customer_id"], |_| {})
        .admit();
    let catalog = admitted_catalog(&fixture, 10.0);
    let rows = |change: fn(&mut PlanNode)| {
        let mut scan = fixture.base().queries()[0].plan.as_ref().unwrap().root.clone();
        scan.rows_read = Some(500.0);
        change(&mut scan);
        scan_rows_in(&catalog, &scan, "app", "orders")
    };
    assert_eq!(rows(|_| {}), Some(TABLE_ROWS));
    assert_eq!(rows(|scan| scan.table_rows = Some(7.0)), Some(7.0), "what the plan was made for");
    assert_eq!(rows(|scan| scan.kind = NodeKind::Seek), Some(500.0));
    assert_eq!(rows(|scan| scan.names.index = Some(SqlIdent::new("ix_open").unwrap())), Some(500.0));
    assert_eq!(rows(|scan| scan.names.index = Some(SqlIdent::new("ix_all").unwrap())), Some(TABLE_ROWS));
    assert_eq!(rows(|scan| scan.names.index = Some(SqlIdent::new("ix_gone").unwrap())), None);
    assert_eq!(rows(|scan| scan.index = Some("a label".into())), None);
}
