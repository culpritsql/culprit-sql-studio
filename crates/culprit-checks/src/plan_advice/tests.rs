//! What a plan's advice may take from a step, and how it says a statement no longer matters.
use super::*;
use culprit_check_kit::test_support::{
    ScanFixture, plan_of,
    profile::{PROFILE, base_grammar},
    step,
};
use culprit_model::plan::NoNativePlanFacts;

fn scan_of(rows: Option<f64>, change: fn(&mut PlanNode)) -> PlanWire<NoNativePlanFacts> {
    let mut node = step(NodeKind::Scan, 10.0);
    node.predicate = Some("status = 7".into());
    node.table_rows = rows;
    change(&mut node);
    PlanWire::new(plan_of(PROFILE.id.clone(), node, "app", "orders")).unwrap()
}

/// A small table read whole is fine until it grows.
#[test]
fn a_filtered_scan_of_a_small_table_is_worth_watching() {
    let noted = |rows, change| growth_note(&scan_of(rows, change)).is_some();
    assert!(noted(Some(1.0), |_| ()));
    assert!(noted(Some(SCAN_ROWS - 1.0), |_| ()));
    assert!(!noted(Some(SCAN_ROWS), |_| ()), "it is large already");
    assert!(!noted(Some(0.0), |_| ()));
    assert!(!noted(None, |_| ()));
    assert!(!noted(Some(1.0), |node| node.predicate = None), "all of its rows were wanted");
    assert!(!noted(Some(1.0), |node| node.kind = NodeKind::Seek));
    assert!(!noted(Some(1.0), |node| node.facts_mut().partition_pruning = Some("one of 12".into())));
}

#[test]
fn a_seeks_own_filter_counts_with_the_range_it_read() {
    let read = |kind, seek: Option<&str>, filter: Option<&str>| {
        let mut node = step(kind, 10.0);
        (node.seek_predicate, node.predicate) = (seek.map(Into::into), filter.map(Into::into));
        scan_filter_predicate(&node)
    };
    assert_eq!(read(NodeKind::Seek, Some("id = 1"), Some("status = 7")).as_deref(), Some("id = 1 AND status = 7"));
    assert_eq!(read(NodeKind::Scan, Some("id = 1"), Some("status = 7")).as_deref(), Some("status = 7"));
    assert_eq!(read(NodeKind::Seek, None, Some("status = 7")).as_deref(), Some("status = 7"));
    assert_eq!(read(NodeKind::Seek, Some("id = 1"), None), None);
}

/// A name that two columns could answer to is nobody's.
#[test]
fn a_lookups_columns_are_the_catalogs_own() {
    let grammar = base_grammar();
    let columns = |catalog: &[&str], output: &[&str]| {
        let output: Vec<_> = output.iter().map(|name| (*name).to_owned()).collect();
        lookup_output_columns(&grammar, catalog, &output, &["Expr"])
    };
    let owned = |names: &[&str]| names.iter().map(|name| (*name).to_owned()).collect::<Vec<_>>();
    assert_eq!(columns(&["total", "note"], &["total", "", "Expr1003", "note"]), (owned(&["total", "note"]), false));
    assert_eq!(columns(&["total"], &["total", "missing"]), (owned(&["total", "missing"]), true));
    assert_eq!(columns(&["total", "total"], &["total"]), (owned(&["total"]), true));
    assert_eq!(columns(&["order total"], &["\"order total\""]), (owned(&["order total"]), false));
    assert_eq!(columns(&["order total", "order total"], &["\"order total\""]).1, true);
    assert_eq!(columns(&["order total"], &["\"another\""]).1, true);
}

/// A statement that is over or that costs little keeps its diagnosis, not its change.
#[test]
fn advice_steps_back_when_the_statement_doesnt_need_it() {
    let scan = ScanFixture::healthy().full_scan("read", "orders", "status = 7", |_| ()).admit();
    let queries = scan.native_queries::<NoNativePlanFacts>();
    let plan = queries[0].plan.as_ref().unwrap();
    let input = culprit_plans::insights::PlanInput::for_policy(plan, scan.engine().plan_policy()).unwrap();
    let rule = PlanRuleId::parse("a-rule").unwrap();
    let said = |text: &str| culprit_model::i18n::ReportText::display_only(text);
    let told = |items: usize, history: bool, material: bool, downgraded: &[PlanRuleId]| {
        let mut statement = culprit_model::AdviceSql::builder();
        statement.number(7);
        let item = PlanInsight {
            rule: rule.clone(),
            area: culprit_plans::insights::InsightArea::Index,
            severity: Severity::High,
            impact: 0.5,
            fixed_weight: false,
            nodes: vec![1],
            title: "Reads all of it".into(),
            detail: said(""),
            fix: said("Add an index."),
            fix_sql: Some(statement.build()),
            verify: said(""),
            index_hint: None,
            scan_context: None,
        };
        compose_plan_insights(input, plan, vec![item; items], history, material, downgraded)
    };
    let current = told(1, false, true, &[]);
    assert_eq!((current.items[0].severity, current.items[0].fix_sql.is_some()), (Severity::High, true));
    assert_eq!(current.items[0].scan_context, None);
    for (history, material, says) in
        [(true, true, "ran once or stopped running"), (false, false, "does not establish material execution cost")]
    {
        let past = told(1, history, material, &[]);
        assert_eq!((past.items[0].severity, past.items[0].fix_sql.is_some()), (Severity::Low, false));
        assert_eq!(past.items[0].scan_context, Some(true));
        assert!(past.items[0].fix.as_str().contains(says) && past.items[0].fix.as_str().contains("Add an index."));
        assert!(past.note.unwrap().contains(says));
    }
    let nothing = told(0, false, false, &[]);
    assert!(nothing.note.is_none_or(|note| !note.contains("material execution cost")), "there is no advice to weigh");
    let downgraded = told(1, false, true, std::slice::from_ref(&rule));
    assert_eq!((downgraded.items[0].severity, downgraded.items[0].fix_sql.is_some()), (Severity::Low, false));
    assert_eq!(downgraded.items[0].fix.as_str(), "Add an index.");
}
