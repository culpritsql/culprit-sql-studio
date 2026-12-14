//! Native EXPLAIN ownership remains in the provider; supplied rows use the shared source-free parser.
use crate::map_error;
use culprit_model::dialect::GrammarProfile;
use culprit_model::{Result, plan::PortablePlan};
use culprit_sqlite_knowledge::file::{
    LIVE_PLAN_RELATIONS_SQL, bind_catalog_names, explain_statement, live_plan_indexes_sql, record_explain_parameters,
};
use culprit_sqlite_portable::plan::plan_from_rows_for_grammar;
use rusqlite::Connection;

/// The plan of a statement, never run. A statement with placeholders (`?`, as logs and fingerprints write it) is planned
/// with NULL in each: EXPLAIN QUERY PLAN still runs nothing, and the plan says it had no values.
pub fn explain(conn: &Connection, statement: &str, grammar: &GrammarProfile) -> Result<PortablePlan> {
    let mut stmt = conn.prepare(&explain_statement(statement)).map_err(|e| map_error(&e))?;
    let parameters = stmt.parameter_count();
    let nulls = std::iter::repeat_n(rusqlite::types::Null, parameters);
    let rows: Vec<(i64, i64, String)> = stmt
        .query_map(rusqlite::params_from_iter(nulls), |r| Ok((r.get(0)?, r.get(1)?, r.get(3)?)))
        .map_err(|e| map_error(&e))?
        .collect::<rusqlite::Result<_>>()
        .map_err(|e| map_error(&e))?;
    let mut plan = plan_from_rows_for_grammar(statement, &rows, grammar)?;
    if let Some(catalog) = read_live_catalog_names(conn) {
        let relation_refs: Vec<(&str, &str)> =
            catalog.relations.iter().map(|(schema, name)| (schema.as_str(), name.as_str())).collect();
        let index_refs: Vec<(&str, &str, &str)> = catalog
            .indexes
            .iter()
            .map(|(schema, table, name)| (schema.as_str(), table.as_str(), name.as_str()))
            .collect();
        bind_catalog_names(&mut plan, grammar, &relation_refs, &index_refs);
    }
    record_explain_parameters(&mut plan, parameters);
    Ok(plan)
}

struct LiveCatalogNames {
    relations: Vec<(String, String)>,
    indexes: Vec<(String, String, String)>,
}

fn read_live_catalog_names(conn: &Connection) -> Option<LiveCatalogNames> {
    let mut rel_stmt = conn.prepare(LIVE_PLAN_RELATIONS_SQL).ok()?;
    let relations: Vec<(String, String)> = rel_stmt
        .query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)))
        .ok()?
        .collect::<rusqlite::Result<_>>()
        .ok()?;
    let mut schemas: Vec<&str> = Vec::new();
    for (schema, _) in &relations {
        if !schemas.contains(&schema.as_str()) {
            schemas.push(schema.as_str());
        }
    }
    let mut indexes = Vec::new();
    for schema in schemas {
        let Some(sql) = live_plan_indexes_sql(schema) else { continue };
        let Ok(mut idx_stmt) = conn.prepare(&sql) else { continue };
        let Ok(mapped) = idx_stmt.query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))) else {
            continue;
        };
        for (tbl_name, idx_name) in mapped.flatten() {
            let canonical_table =
                relations.iter().filter(|(s, t)| s == schema && t.eq_ignore_ascii_case(&tbl_name)).collect::<Vec<_>>();
            let table_name = match canonical_table.as_slice() {
                [(_, t)] => t.clone(),
                _ => tbl_name,
            };
            indexes.push((schema.to_owned(), table_name, idx_name));
        }
    }
    Some(LiveCatalogNames { relations, indexes })
}
