//! Native EXPLAIN ownership remains in the provider; supplied rows use the shared source-free parser.
use crate::{native::CatalogReader, read::FileAccounting};
use culprit_model::dialect::GrammarProfile;
use culprit_model::{Result, plan::PortablePlan};
use culprit_protocol::CollectionBudget;
use culprit_sqlite_knowledge::file::{
    decode_explain_rows, enrich_live_plan_catalog, explain_statement, record_explain_parameters,
};
use culprit_sqlite_portable::plan::plan_from_rows_for_grammar;
use rusqlite::Connection;

/// The plan of a statement, never run. A statement with placeholders (`?`, as logs and fingerprints write it) is planned
/// with NULL in each: EXPLAIN QUERY PLAN still runs nothing, and the plan says it had no values.
pub fn explain(conn: &Connection, statement: &str, grammar: &'static GrammarProfile) -> Result<PortablePlan> {
    let plan_budget = CollectionBudget::upper_limits();
    let mut plan_reader = CatalogReader::new(conn, &plan_budget, FileAccounting::with_grammar(1, grammar));
    let (parameters, raw_rows) = plan_reader.query_with_null_parameters(&explain_statement(statement))?;
    let rows = decode_explain_rows(&raw_rows)?;
    let mut plan = plan_from_rows_for_grammar(statement, &rows, grammar)?;
    let catalog_budget = CollectionBudget::ordinary_read();
    let catalog_accounting = FileAccounting::with_grammar(catalog_budget.max_queries, grammar);
    let mut catalog_reader = CatalogReader::new(conn, &catalog_budget, catalog_accounting);
    enrich_live_plan_catalog(&mut catalog_reader, &mut plan, grammar);
    record_explain_parameters(&mut plan, parameters);
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explain_routes_through_bounded_catalog_reader_and_accounts_enrichment_queries() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            r#"
            CREATE TABLE "Orders" ("Id" INTEGER PRIMARY KEY, "CustomerId" INTEGER);
            CREATE INDEX "ix_Orders_CustomerId" ON "Orders" ("CustomerId");
            ATTACH ':memory:' AS aux;
            CREATE TABLE aux."Customers" ("Id" INTEGER PRIMARY KEY);
            "#,
        )
        .unwrap();
        let grammar = crate::DRIVER.owner().grammar();
        let plan = explain(&conn, "SELECT * FROM orders WHERE customerid = ?", grammar).unwrap();
        let step = &plan.root.children[0];
        let rel = step.names.relation.as_ref().unwrap();
        assert_eq!(rel.schema.as_ref().map(|s| s.as_str()), Some("main"));
        assert_eq!(rel.relation.as_str(), "Orders");
        assert_eq!(step.names.index.as_ref().map(|i| i.as_str()), Some("ix_Orders_CustomerId"));
        assert!(plan.facts.generic_plan_reason.is_some());

        // Bounded catalog budget exhaustion skips enrichment without failing EXPLAIN itself.
        let tight = CollectionBudget { max_queries: 1, ..CollectionBudget::ordinary_read() };
        let accounting = FileAccounting::with_grammar(tight.max_queries, grammar);
        let mut reader = CatalogReader::new(&conn, &tight, accounting.clone());
        let mut unenriched =
            plan_from_rows_for_grammar("SELECT * FROM orders", &[(2, 0, "SCAN orders".into())], grammar).unwrap();
        enrich_live_plan_catalog(&mut reader, &mut unenriched, grammar);
        assert_eq!(unenriched.root.children[0].names.relation.as_ref().unwrap().schema, None);
        assert_eq!(accounting.snapshot().0, 1);
    }
}
