use super::*;
use crate::refine::RefinePlan;
use culprit_check_kit::test_support::{ScanFixture, plan_of, profile::PROFILE, step};
use culprit_model::SqlIdent;

/// An index on the scan's own filter helps while it keeps a tenth of the table. Past that only the later condition
/// narrows the rows.
#[test]
fn a_rewrite_is_offered_only_where_an_index_on_the_scan_would_not_help() {
    let rewritten = |kept: f64| {
        let fixture = ScanFixture::healthy()
            .full_scan("orders", "orders", "state = 'open'", |query| {
                let root = &mut query.plan.as_mut().unwrap().root;
                let mut scan = std::mem::replace(root, step(NodeKind::Join, 1.0));
                scan.id = 2;
                (scan.est_rows, scan.table_rows) = (kept, Some(100_000.0));
                root.predicate = Some("orders.total > 100 OR customers.name = 'Ada'".into());
                root.children = vec![scan];
            })
            .admit();
        let query = &fixture.base().queries()[0];
        let input = query.plan.as_ref().unwrap().admitted_input(Some(fixture.plans())).unwrap();
        let indexes = std::iter::empty();
        let catalog = RewriteCatalog { plan: input.policy().plan, database: "orders", indexes, qualified: true };
        catalog.late_filter_rewrite(query, input, StatementKind::Read).is_some()
    };
    assert!(!rewritten(100_000.0 * INDEX_KEEPS_AT_MOST));
    assert!(rewritten(100_000.0 * INDEX_KEEPS_AT_MOST + 1.0));
}

/// A plan of a join above a scan of `app.orders` (`o`) and one of `app.customers`, with this condition on the join.
fn joined(condition: &str) -> Plan {
    let mut join = step(NodeKind::Join, 1.0);
    join.predicate = Some(condition.into());
    for (id, table, alias) in [(2, "orders", Some("o")), (3, "customers", None)] {
        let mut scan = step(NodeKind::Scan, 90_000.0);
        (scan.id, scan.table_rows) = (id, Some(100_000.0));
        let mut scan = plan_of(PROFILE.id.clone(), scan, "app", table).root;
        scan.names.alias = alias.map(|alias| SqlIdent::new(alias).unwrap());
        join.children.push(scan);
    }
    let mut plan = plan_of(PROFILE.id.clone(), join, "app", "none");
    (plan.root.object, plan.root.names.relation) = (None, None);
    plan
}

/// The advice for that plan, in a catalog with these indexes.
fn advice_for(
    condition: &str,
    qualified: bool,
    returned: Option<f64>,
    indexes: impl FnOnce(ScanFixture) -> ScanFixture,
) -> Option<PlanInsight> {
    let scan = ScanFixture::healthy().query("q", "SELECT o.id FROM app.orders o, app.customers", |query| {
        query.plan = Some(joined(condition));
        query.rows = returned.map(|rows| rows * query.executions);
    });
    let fixture = indexes(scan.table("orders", |_| {}).table("customers", |_| {})).admit();
    let admitted = crate::tests::admitted_catalog(&fixture, 10.0);
    let query = &fixture.base().queries()[0];
    let input = query.plan.as_ref().unwrap().admitted_input(Some(fixture.plans())).unwrap();
    let catalog =
        RewriteCatalog { plan: input.policy().plan, database: "orders", indexes: admitted.search_indexes(), qualified };
    catalog.late_filter_rewrite(query, input, StatementKind::Read)
}

const ACROSS: &str = "((o.state = 'open') OR (customers.name = 'Ada'))";

/// Each side of the OR can use an index of its own. The advice says which side has one.
#[test]
fn the_advice_names_the_index_each_side_has() {
    let fix =
        |indexes: fn(ScanFixture) -> ScanFixture| advice_for(ACROSS, true, None, indexes).unwrap().fix.to_string();
    let none = fix(|scan| scan);
    assert!(none.contains("app.orders has no index that leads with state"), "{none}");
    assert!(none.contains("app.customers has no index that leads with name"), "{none}");
    let one = fix(|scan| scan.index("orders", "orders_state", &["STATE", "day"], |_| {}));
    assert!(one.contains("orders_state on app.orders leads with state"), "{one}");
    assert!(one.contains("app.customers has no index"), "{one}");
    for unusable in [
        fix(|scan| scan.index("orders", "orders_day", &["day", "state"], |_| {})),
        fix(|scan| scan.index("orders", "orders_state", &["state"], |index| index.is_disabled = true)),
        fix(|scan| scan.index("lines", "lines_state", &["state"], |_| {})),
        fix(|scan| scan.index("orders", "orders_state", &["state"], |index| index.schema = "archive".into())),
    ] {
        assert!(unusable.contains("app.orders has no index that leads with state"), "{unusable}");
    }
    let partial: fn(ScanFixture) -> ScanFixture =
        |scan| scan.index("orders", "open_state", &["state"], |index| index.filter = Some("total > 0".into()));
    assert!(fix(partial).contains("partial index: verify the branch implies total > 0"));
    let whole = fix(|scan| {
        let partial = |index: &mut IndexStat| index.filter = Some("total > 0".into());
        scan.index("orders", "open_state", &["state"], partial).index("orders", "orders_state", &["state"], |_| {})
    });
    assert!(whole.contains("orders_state on app.orders") && !whole.contains("open_state"), "{whole}");
}

/// Coverage is claimed only for a catalog read in full and branches that each compare one table's columns.
#[test]
fn coverage_is_left_out_where_nobody_can_say_it() {
    let covers = |condition: &str, qualified| {
        advice_for(condition, qualified, None, |scan| scan).unwrap().fix.to_string().contains("Existing coverage")
    };
    assert!(covers(ACROSS, true) && !covers(ACROSS, false));
    assert!(!covers("(customers.name = o.state) OR (customers.name = 'Ada')", true));
    assert!(!covers("(o.state = 'open') OR (missing.name = 'Ada')", true));
    assert!(covers("(o.total > 7) OR (customers.name = 'Ada')", true), "a range can lead an index too");
}

/// How many rows the runs return is said when it was measured.
#[test]
fn the_advice_opens_with_what_the_runs_return() {
    let fix = |returned| advice_for(ACROSS, true, returned, |scan| scan).unwrap().fix.to_string();
    assert!(fix(None).contains("before a filter across tables"));
    assert!(fix(Some(0.9)).contains("returns less than a row a run"));
    assert!(fix(Some(1.0)).contains("returns about 1 row a run"));
    assert!(fix(Some(2.54)).contains("about 2.5 rows a run"));
    assert!(fix(Some(250.0)).contains("about 250 rows a run"));
}

/// The rewrite is about the largest table the plan reads whole before the OR.
#[test]
fn a_rewrite_needs_an_application_read_of_a_whole_table() {
    let rewritten = |text: &str, change: fn(&mut Plan)| {
        let fixture = ScanFixture::healthy()
            .query("q", text, |query| {
                let mut plan = joined(ACROSS);
                change(&mut plan);
                query.plan = Some(plan);
            })
            .admit();
        let query = &fixture.base().queries()[0];
        let input = query.plan.as_ref().unwrap().admitted_input(Some(fixture.plans())).unwrap();
        let indexes = std::iter::empty();
        let catalog = RewriteCatalog { plan: input.policy().plan, database: "orders", indexes, qualified: true };
        catalog.statement_rewrite(query, input).map(|rewrite| rewrite.nodes[0])
    };
    let read = "SELECT o.id FROM app.orders o, app.customers";
    assert_eq!(rewritten(read, |_| {}), Some(2));
    assert_eq!(rewritten(read, |plan| plan.root.children[1].table_rows = Some(100_001.0)), Some(3));
    assert_eq!(rewritten("SELECT count(*) FROM app.orders o, app.customers", |_| {}), Some(2));
    assert_eq!(rewritten("DELETE FROM app.orders", |_| {}), None);
    assert_eq!(rewritten(read, |plan| plan.root.kind = NodeKind::Modify), None);
    let seeks: fn(&mut Plan) = |plan| plan.root.children.iter_mut().for_each(|node| node.kind = NodeKind::Seek);
    assert_eq!(rewritten(read, seeks), None);
    let unnamed: fn(&mut Plan) = |plan| plan.root.children.iter_mut().for_each(|node| node.object = None);
    assert_eq!(rewritten(read, unnamed), None);
    let partly: fn(&mut Plan) = |plan| plan.root.children.iter_mut().for_each(|node| node.rows_read = Some(100.0));
    assert_eq!(rewritten(read, partly), None);
    assert_eq!(rewritten(read, |plan| plan.root.predicate = Some("o.a = 1 OR o.b = 2".into())), None);
}

/// The nearest condition above a scan is what narrows its rows.
#[test]
fn a_condition_above_the_scan_is_the_one_that_narrows_it() {
    let mut plan = joined("o.state = 'open'");
    assert!(matches!(narrowing_above(&plan, 2), Narrowing::Condition("o.state = 'open'")));
    assert!(matches!(narrowing_above(&plan, 1), Narrowing::Unseen));
    assert!(matches!(narrowing_above(&plan, 9), Narrowing::Unseen));
    plan.root.predicate = Some(ACROSS.into());
    assert!(matches!(narrowing_above(&plan, 2), Narrowing::OrAcrossTables(ACROSS)));
    let mut top = step(NodeKind::Compute, 1.0);
    (top.id, top.predicate, top.children) = (10, Some("total > 1".into()), vec![plan.root]);
    plan.root = top;
    assert!(matches!(narrowing_above(&plan, 2), Narrowing::OrAcrossTables(ACROSS)));
}

#[test]
fn the_branches_of_an_or_are_split_outside_quotes_and_parentheses() {
    for (condition, branches) in [
        ("((a.x = $1) OR (s.y = $2))", &["(a.x = $1)", "(s.y = $2)"][..]),
        ("a.x = 1 or b.y = 2 Or c.z = 3", &["a.x = 1", "b.y = 2", "c.z = 3"]),
        ("a.x = 'this or that' OR b.y = ')'", &["a.x = 'this or that'", "b.y = ')'"]),
        ("a.x = 1 AND (b.y = 2 OR c.z = 3)", &["a.x = 1 AND (b.y = 2 OR c.z = 3)"]),
        ("a.major = 1 AND b.order_id = 2 AND a.x_or = 3", &["a.major = 1 AND b.order_id = 2 AND a.x_or = 3"]),
        ("(a.x = 1) OR (b.y = 2)", &["(a.x = 1)", "(b.y = 2)"]),
        ("(a.x = ')')", &["a.x = ')'"]),
        ("or a.x = 1", &["", "a.x = 1"]),
    ] {
        assert_eq!(or_branches(condition), branches, "{condition}");
    }
}

#[test]
fn an_or_counts_only_between_columns_of_two_tables() {
    for across in [
        "a.x = 1 OR b.y = 2",
        "([a].[x] = 1 OR `b`.`y` = 2)",
        "a.x = 'c.z or d.w' OR b.y = 2",
        "db.app.a.x = 1 or db.app.b.y = 2",
        "_a.x = 1 OR b._y = 2",
    ] {
        assert!(or_across_tables(across), "{across}");
    }
    for same in [
        "a.x = 1 OR a.y = 2",
        "a.x = 1 AND b.y = 2",
        "x = 1 OR b.y = 2",
        "a.x = 'or' AND b.y = 2",
        "a.x = 1.5 AND b.major = 2",
        "a.x = 1 AND a.flavor = b.y",
        "a.x_or = 1 AND b.y = 2",
        "1.5 = 1 OR b.y = 2",
        "a.x = 1 OR",
        "",
    ] {
        assert!(!or_across_tables(same), "{same}");
    }
}

/// A name that two tables of a plan share says nothing about either.
#[test]
fn a_table_is_found_by_its_alias_or_its_name() {
    let mut plan = joined(ACROSS);
    let found = |plan: &Plan, name: &str| table_named(plan, name).map(|node| node.id);
    assert_eq!((found(&plan, "O"), found(&plan, "orders"), found(&plan, "customers")), (Some(2), Some(2), Some(3)));
    assert_eq!(found(&plan, "lines"), None);
    plan.root.children[1].names.alias = Some(SqlIdent::new("o").unwrap());
    assert_eq!(found(&plan, "o"), None);
}

#[test]
fn an_or_across_tables_is_told_from_one_within_a_table() {
    assert!(or_across_tables("(((a.owner_id)::text = $1) OR ((s.email)::text = $2))"));
    assert!(or_across_tables(
        "[db].[app].[messages].[tenant_id]=[@par0] OR [db].[app].[conversations].[account_id]=[@par1]"
    ));
    assert!(!or_across_tables("((a.status = 1) OR (a.status = 2)) AND b.id = a.owner_id"));
    assert!(!or_across_tables("(s.label = 'black or white') AND (a.id = s.app_id)"));
    assert!(!or_across_tables("(a.deleted_at IS NULL)"));
}
