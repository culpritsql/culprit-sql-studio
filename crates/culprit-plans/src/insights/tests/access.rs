use super::*;

fn with_actual<T>(root: PlanNode, ask: impl FnOnce(&Cx) -> T) -> T {
    let plan = plan_of(PlanKind::Actual, root);
    let input = PlanInput::for_policy(&plan, crate::redact::test_plan_policy()).unwrap();
    ask(&Cx::from_input(input))
}

#[test]
fn the_table_size_or_total_work_can_make_a_whole_scan_matter() {
    let matters = |size, read| {
        let mut scan = reads(1, "orders", 150.0, 150.0, 1.0);
        scan.table_rows = size;
        scan.rows_read = read;
        with_actual(scan, |cx| whole_read_matters_in(cx.input, &cx.plan.root))
    };
    assert!(matters(Some(10_000.0), Some(7_500.0)));
    assert!(matters(None, Some(10_000.0)));
    assert!(!matters(Some(9_999.0), Some(9_999.0)));
    assert!(!matters(None, None));
    // A row goal can stop a scan before it reads much of a large table.
    assert!(!matters(Some(100_000.0), Some(10_000.0)));
}

#[test]
fn only_enough_discarded_work_supports_a_new_or_broader_index() {
    let advice = |kind, read, kept, key: Option<&str>| {
        let mut access = reads(1, "orders", kept, kept, 1.0);
        access.kind = kind;
        access.rows_read = Some(read);
        access.predicate = Some("status = 3".into());
        access.seek_predicate = key.map(str::to_owned);
        with_actual(access, |cx| {
            let node = &cx.plan.root;
            (predicates::index_could_pay(cx, node), predicates::seek_filter_could_pay(cx, node))
        })
    };
    let key = Some("tenant_id = 42");
    let neither = (false, false);
    assert_eq!(advice(NodeKind::Scan, 10_000.0, 1_000.0, None), (true, false));
    assert_eq!(advice(NodeKind::Seek, 10_000.0, 1_000.0, key), (false, true));
    assert_eq!(advice(NodeKind::Seek, 10_000.0, 100.0, None), neither);
    for (kind, key) in [(NodeKind::Scan, None), (NodeKind::Seek, key)] {
        assert_eq!(advice(kind, 9_999.0, 100.0, key), neither);
        assert_eq!(advice(kind, 10_000.0, 1_001.0, key), neither);
    }
}

#[test]
fn explicit_inner_executions_take_precedence_over_the_outer_row_count() {
    let repeated = |actual, estimated| {
        let outer = reads(2, "orders", 10.0, 20_000.0, 1.0);
        let mut inner = reads(3, "items", 1.0, 20_000.0, 1.0);
        inner.act_executions = actual;
        inner.est_executions = estimated;
        let join = step(1, "Nested loop", NodeKind::Join, Some(20_000.0), vec![outer, inner]);
        with_actual(join, |cx| query::nested_loops(cx).len())
    };
    assert_eq!(repeated(None, 1.0), 1);
    assert_eq!(repeated(Some(1.0), 1.0), 0);
    assert_eq!(repeated(None, 2.0), 0);
    assert_eq!(repeated(Some(1.0), 20_000.0), 0);
}

#[test]
fn an_unconditional_buffered_join_multiplies_the_preceding_input_only_when_both_have_many_rows() {
    let found = |preceding: Option<f64>| {
        let mut inner = reads(3, "items", 100.0, 100.0, 1.0);
        inner.facts_mut().join_buffer = Some("Block Nested Loop".into());
        let mut tables = Vec::new();
        if let Some(rows) = preceding {
            tables.push(reads(2, "orders", rows, rows, 1.0));
        }
        tables.push(inner);
        let block = step(1, "Query block", NodeKind::Other, None, tables);
        with_actual(block, |cx| query::no_join_predicate(cx).into_iter().flat_map(|d| d.nodes).collect::<Vec<_>>())
    };
    assert_eq!(found(Some(2.0)), [3]);
    assert!(found(Some(1.0)).is_empty());
    assert!(found(None).is_empty());
}

#[test]
fn correlation_advice_names_the_columns_that_were_combined() {
    let detail = |predicate: &str| {
        let mut scan = reads(1, "orders", 10.0, 20_000.0, 1.0);
        scan.predicate = Some(predicate.into());
        with_actual(scan, |cx| {
            let found = statistics::misestimate(cx);
            assert_eq!(found.len(), 1);
            found[0].detail.render()
        })
    };
    let together = detail("region = 1 AND city = 2");
    assert!(together.contains("region") && together.contains("city"), "{together}");
    assert!(!detail("region = 1").contains("independent"));
}
