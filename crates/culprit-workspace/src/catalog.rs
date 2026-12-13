//! The live catalog for editor completion: databases, tables and views with their columns, read using the provider's
//! catalog queries through the read-only run path. Cheap, and it works on connections that were never scanned.

use culprit_core::Provider;
use culprit_model::{error::Result, interactive::ResultSet};
use culprit_protocol::editor::EditorCatalogQueries;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq)]
pub struct Catalog {
    /// Other databases on the server (schemas, for MySQL), for `database.` completion.
    pub databases: Vec<String>,
    pub tables: Vec<CatalogTable>,
    /// The catalog reached its collection limit; completion may omit tables or columns.
    pub truncated: bool,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq)]
pub struct CatalogTable {
    pub schema: String,
    pub name: String,
    pub view: bool,
    pub columns: Vec<CatalogColumn>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq)]
pub struct CatalogColumn {
    pub name: String,
    pub data_type: String,
}

/// Virtual tables can need modules linked only into the application. Read their columns separately so one missing
/// module cannot lose completion for the rest of the file. Both the result size and the time spent listing them are
/// bounded; every call goes through the provider's read-only, timed path.
pub(crate) async fn columns(provider: &dyn Provider, queries: EditorCatalogQueries) -> Result<ResultSet> {
    const LIMIT: usize = 50_000;
    let mut columns = provider.run(queries.columns, LIMIT).await?;
    let Some(supplement) = queries.supplemental else { return Ok(columns) };
    let started = std::time::Instant::now();
    let tables = match provider.run(supplement.list_tables, LIMIT).await {
        Ok(tables) => tables,
        Err(error) if crate::source_operation::native_shutdown_uncertain(&error) => return Err(error),
        Err(_) => {
            columns.truncated = true;
            return Ok(columns);
        }
    };
    columns.truncated |= tables.truncated;
    for row in tables.rows {
        if columns.rows.len() >= LIMIT || started.elapsed() >= std::time::Duration::from_secs(2) {
            columns.truncated = true;
            break;
        }
        let Some(name) = row.first().and_then(serde_json::Value::as_str) else {
            columns.truncated = true;
            continue;
        };
        let sql = (supplement.columns_for)(name);
        match provider.run(&sql, LIMIT - columns.rows.len()).await {
            Ok(part) => {
                columns.rows.extend(part.rows);
                columns.truncated |= part.truncated;
            }
            Err(error) if crate::source_operation::native_shutdown_uncertain(&error) => return Err(error),
            Err(_) => columns.truncated = true,
        }
    }
    // Folding expects all of a table's columns together, as the single catalog query returns on server engines.
    fn table_name(row: &[serde_json::Value]) -> (Option<&str>, Option<&str>) {
        (row.first().and_then(serde_json::Value::as_str), row.get(1).and_then(serde_json::Value::as_str))
    }
    columns.rows.sort_by(|a, b| table_name(a).cmp(&table_name(b)));
    Ok(columns)
}

fn text(value: Option<&serde_json::Value>) -> String {
    match value {
        Some(serde_json::Value::String(s)) => s.clone(),
        Some(serde_json::Value::Null) | None => String::new(),
        Some(other) => other.to_string(),
    }
}

/// Fold column rows (schema, table, type, column, data type) into tables.
pub(crate) fn fold(columns: ResultSet, databases: Option<ResultSet>) -> Catalog {
    let mut tables: Vec<CatalogTable> = Vec::new();
    for row in &columns.rows {
        let (schema, name) = (text(row.first()), text(row.get(1)));
        let column = CatalogColumn { name: text(row.get(3)), data_type: text(row.get(4)) };
        match tables.last_mut() {
            Some(last) if last.schema == schema && last.name == name => last.columns.push(column),
            _ => tables.push(CatalogTable {
                schema,
                name,
                view: text(row.get(2)).to_ascii_uppercase().contains("VIEW"),
                columns: vec![column],
            }),
        }
    }
    let databases = databases.map(|d| d.rows.iter().map(|r| text(r.first())).collect()).unwrap_or_default();
    Catalog { databases, tables, truncated: columns.truncated }
}

#[cfg(test)]
mod tests {
    use culprit_model::interactive::ResultSet;

    use super::*;
    use serde_json::json;

    #[test]
    fn rows_fold_into_tables() {
        let columns = ResultSet {
            columns: vec![],
            rows: vec![
                vec![json!("shop"), json!("orders"), json!("BASE TABLE"), json!("id"), json!("int")],
                vec![json!("shop"), json!("orders"), json!("BASE TABLE"), json!("note"), json!("text")],
                vec![json!("shop"), json!("open_orders"), json!("VIEW"), json!("id"), json!("int")],
            ],
            truncated: false,
            elapsed_ms: 0.0,
            messages: vec![],
        };
        let catalog = fold(columns, None);
        assert_eq!(catalog.tables.len(), 2);
        assert_eq!(catalog.tables[0].columns.len(), 2);
        assert!(catalog.tables[1].view);
    }
}

#[cfg(test)]
#[test]
fn export_types() {
    if let Some(dir) = std::env::var_os("TS_RS_EXPORT_DIR") {
        let config = ts_rs::Config::new().with_out_dir(dir);
        <Catalog as ts_rs::TS>::export(&config).unwrap();
        <CatalogTable as ts_rs::TS>::export(&config).unwrap();
        <CatalogColumn as ts_rs::TS>::export(&config).unwrap();
    }
}
