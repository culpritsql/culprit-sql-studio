use super::*;
use crate::value::{Rec, Val};
use culprit_model::workload::StatementOrigin;

#[test]
fn each_complete_dynamic_select_has_real_monitoring_provenance_before_literal_escaping() {
    let statements = std::cell::RefCell::new(Vec::new());
    let ordinary = options::query("", "", super::super::layout::COLUMNS, |statement| {
        let marked = crate::statement_origin::monitoring_batch(statement);
        statements.borrow_mut().push(marked.clone());
        marked
    });
    assert_eq!(ordinary, query("", ""));
    let native_flags = Rec::of(&[("engine_internal", Val::Int(0)), ("cloud_internal", Val::Int(0))]);
    let statements = statements.into_inner();
    assert_eq!(statements.len(), 4);
    for inner in statements {
        assert!(ordinary.contains(&format!("N'{}'", inner.replace('\'', "''"))));
        let provenance = culprit_mssql_knowledge::statement_origin::fixture::read(&native_flags, Some(&inner));
        assert_eq!(provenance.origin, StatementOrigin::CulpritMonitoring);
        assert!(provenance.template_id.is_some());
        let comments = culprit_model::sql::lexer::block_comments_for_grammar(&inner, crate::DRIVER.owner().grammar())
            .unwrap()
            .unwrap();
        assert!(comments.contains(&crate::statement_origin::MONITORING_QUERY_MARKER));
    }
    // The outer builder cannot grant inner ownership: quoted markers are not comments in the outer batch.
    assert_eq!(
        culprit_mssql_knowledge::statement_origin::fixture::read(&native_flags, Some(&ordinary)).origin,
        StatementOrigin::Culprit
    );
}
