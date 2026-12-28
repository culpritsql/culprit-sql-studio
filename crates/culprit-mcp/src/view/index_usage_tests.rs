use super::*;
use culprit_model::finding::PlanIndexUse;
use culprit_portable_roster::engine_ids;

fn report() -> Report {
    serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/mssql-demo.report.json")))
        .unwrap()
}

fn owner() -> culprit_model::Engine {
    culprit_portable_roster::builtin_roster().require(&engine_ids::MSSQL).unwrap()
}

#[test]
fn an_empty_usage_summary_never_reinterprets_display_labels_or_an_unknown_query() {
    let mut report = report();
    let policy = test_policy(owner(), AgentAccess::Query);
    let table = report.snapshot.tables.iter().find(|table| table.name == "orders").unwrap();
    assert!(report.snapshot.queries().iter().any(|query| query.plan.is_some()));
    report.summary.index_usage.clear();
    assert!(index_usage(&report, table, policy).is_empty());
    report.summary.index_usage.push(PlanIndexUse {
        schema: table.schema.clone(),
        table: table.name.clone(),
        index: "pk_orders".into(),
        query_id: "missing-usage-query".into(),
        ops: vec!["Seek".into()],
    });
    assert!(index_usage(&report, table, policy).is_empty());
}

#[test]
fn imported_index_usage_cannot_claim_a_blank_or_repeated_query_id() {
    let mut report = report();
    let table = report.snapshot.tables[0].clone();
    let queries = &mut report.snapshot.workload.as_mut().unwrap().queries;
    let planned = queries.iter().find(|query| query.plan.is_some()).unwrap().clone();
    queries.clear();
    report.summary.index_usage.clear();
    for id in ["", "  ", "dup", "DUP"] {
        let mut query = planned.clone();
        query.id = id.into();
        queries.push(query);
        report.summary.index_usage.push(PlanIndexUse {
            schema: table.schema.clone(),
            table: table.name.clone(),
            index: "ix".into(),
            query_id: id.into(),
            ops: vec!["Seek".into()],
        });
    }
    let mut unplanned = planned;
    unplanned.id = "dup".into();
    unplanned.plan = None;
    queries.push(unplanned);
    for _ in 0..2 {
        let uses = index_usage(&report, &table, test_policy(owner(), AgentAccess::Query));
        assert_eq!(uses["ix"].len(), 1);
        assert_eq!(uses["ix"][0]["query_id"], "DUP");
        report.snapshot.workload.as_mut().unwrap().queries.reverse();
    }
}

#[test]
fn only_the_exact_schema_table_and_index_keep_their_own_captured_operators() {
    let mut report = report();
    let query_id = report.snapshot.queries()[0].id.clone();
    let mut selected = report.snapshot.tables[0].clone();
    selected.base.schema = "a.b".into();
    selected.base.name = "c".into();
    report.summary.index_usage = [
        ("a.b", "c", "d", "Index Seek"),
        ("a", "b.c", "d", "other table"),
        ("a", "b", "c.d", "other index"),
        ("A.b", "c", "d", "other schema"),
        ("a.b", "C", "d", "other case"),
        ("a.b", "c", "D", "uppercase"),
        ("a.b", "c", "[d]", "brackets"),
        ("a.b", "c", "\"d\"", "quotes"),
    ]
    .into_iter()
    .map(|(schema, table, index, op)| PlanIndexUse {
        schema: schema.into(),
        table: table.into(),
        index: index.into(),
        query_id: query_id.clone(),
        ops: vec![op.into()],
    })
    .collect();
    let uses = index_usage(&report, &selected, test_policy(owner(), AgentAccess::Query));
    assert_eq!(uses.len(), 4);
    for (index, op) in [("d", "Index Seek"), ("D", "uppercase"), ("[d]", "brackets"), ("\"d\"", "quotes")] {
        assert_eq!(uses[index].len(), 1);
        assert_eq!(uses[index][0]["ops"], json!([op]));
        assert_eq!(uses[index][0]["query_id"], query_id);
    }
    let hidden = index_usage(&report, &selected, test_policy(owner(), AgentAccess::Stats));
    assert_eq!(hidden["d"][0]["ops"], json!(["Index Seek"]));
    assert_eq!(hidden["D"][0]["ops"], json!(["…"]), "the engine declares no operator of that name");
}

#[test]
fn listed_table_names_select_exact_indexes_even_when_flattened_spellings_collide() {
    let mut report = report();
    let sample_table = report.snapshot.tables[0].clone();
    let sample_index = report.snapshot.indexes[0].clone();
    report.snapshot.tables.clear();
    report.snapshot.indexes.clear();
    report.summary.index_usage.clear();
    let query_id = report.snapshot.queries()[0].id.clone();
    for (schema, name, index) in [("a.b", "c", "ix"), ("a", "b.c", "ix"), ("a.b", "C", "IX")] {
        let mut table = sample_table.clone();
        table.base.schema = schema.into();
        table.base.name = name.into();
        table.native = None;
        report.snapshot.tables.push(table);
        let mut stat = sample_index.clone();
        stat.base.schema = schema.into();
        stat.base.table = name.into();
        stat.base.name = index.into();
        stat.native = None;
        report.snapshot.indexes.push(stat);
    }
    report.summary.index_usage.push(PlanIndexUse {
        schema: "a.b".into(),
        table: "c".into(),
        index: "ix".into(),
        query_id,
        ops: vec!["Seek".into()],
    });
    let roster = culprit_portable_roster::builtin_roster();
    let source = culprit_workspace::resolve_report(&report, &roster).unwrap();
    let list = schema(&source, None, &owner().id(), test_policy(owner(), AgentAccess::Query)).unwrap();
    let names = list["tables"].as_array().unwrap();
    assert_eq!(names.len(), 3);
    for name in names {
        assert_eq!(name["indexes"], 1);
        let selector = name["table"].as_str().unwrap();
        let data = table(&report, selector).unwrap();
        assert_eq!(data["table"], selector);
        let indexes = data["indexes"].as_array().unwrap();
        assert_eq!(indexes.len(), 1);
        assert_eq!(
            indexes[0]["used_by_captured_plans"].as_array().unwrap().len(),
            usize::from(selector == r#""a.b".c"#)
        );
    }
    assert!(table(&report, "a.b.c").is_err());
}

#[test]
fn quoted_table_selectors_use_the_selected_engine_grammar() {
    let mut stat = report().snapshot.tables[0].clone();
    stat.base.schema = "dbo".into();
    stat.base.name = "Orders".into();
    let tables = [stat];
    assert_eq!(selected_tables(&tables, "[dbo].[Orders]", owner()).len(), 1);
    let mysql = culprit_portable_roster::builtin_roster().require(&engine_ids::MYSQL).unwrap();
    assert_eq!(selected_tables(&tables, "`dbo`.`Orders`", mysql).len(), 1);
}
