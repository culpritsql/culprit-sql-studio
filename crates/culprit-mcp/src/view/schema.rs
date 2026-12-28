//! One admitted scan supplies both the portable schema and the engine's native fields.
use super::STATEMENT;
use culprit_core::{Report, ResolvedReport, TableStat};
use culprit_model::{EngineId, Error, Result, disclosure::SqlDisclosure, events::qualified_subject};
use culprit_workspace::presentation::records::{self, Published};
use serde_json::{Value, json};
use std::collections::BTreeMap;

/// The connection must own the scan, including when the caller only lists tables.
pub fn schema(
    source: &ResolvedReport<'_>,
    wanted: Option<&str>,
    connection: &EngineId,
    policy: SqlDisclosure,
) -> Result<Value> {
    let owner = source.snapshot().engine();
    if &owner.id() != connection {
        return Err(invalid_catalog());
    }
    let published = records::published(source, policy)?;
    let Some(wanted) = wanted else { return tables(&published) };
    let matches = selected_tables(&published.snapshot.tables, wanted, owner);
    let named = || published.policy().object_name(wanted).unwrap_or_else(|| "…".into());
    match matches.as_slice() {
        [one] => table(source, &published, one),
        [] => Err(Error::not_found(culprit_model::t!("mcp.error.no_table", wanted = named()))
            .with_hint(culprit_model::t!("mcp.error.no_table_hint"))),
        many => {
            let names: Vec<_> = many.iter().map(|t| qualified_subject(&t.schema, &t.name)).collect();
            Err(Error::invalid(culprit_model::t!(
                "mcp.error.ambiguous_table",
                wanted = named(),
                tables = names.join(", ")
            )))
        }
    }
}

fn invalid_catalog() -> Error {
    Error::invalid(culprit_model::t!("collection.invalid_source"))
}

/// A user may select a table using a name from the list or SQL identifier syntax.
/// Resolve that selector once. The returned catalog spelling owns every evidence join.
pub(super) fn selected_tables<'a>(
    tables: &'a [culprit_core::TableStat],
    wanted: &str,
    owner: culprit_model::Engine,
) -> Vec<&'a culprit_core::TableStat> {
    culprit_model::catalog::select_tables_by(tables, wanted, owner.grammar(), |table| (&table.schema, &table.name))
}

const TABLE_LIMIT: usize = 300;

fn tables(published: &Published<'_>) -> Result<Value> {
    let snapshot = &published.snapshot;
    let mut indexes: BTreeMap<(&str, &str), usize> = BTreeMap::new();
    for index in &snapshot.indexes {
        *indexes.entry((&index.schema, &index.table)).or_default() += 1;
    }
    let mut tables: Vec<_> = snapshot.tables.iter().collect();
    tables.sort_by(|a, b| b.total_bytes.unwrap_or(0.0).total_cmp(&a.total_bytes.unwrap_or(0.0)));
    let total = tables.len();
    let rows = tables
        .into_iter()
        .take(TABLE_LIMIT)
        .map(|table| {
            let mut row = records::table(table, false)?;
            row["table"] = json!(qualified_subject(&table.schema, &table.name));
            row["indexes"] = json!(indexes.get(&(table.schema.as_str(), table.name.as_str())).copied().unwrap_or(0));
            Ok(row)
        })
        .collect::<Result<_>>()?;
    let mut answer = json!({});
    answer["scan"] = records::scan(published)?;
    answer["tables"] = Value::Array(rows);
    if total > TABLE_LIMIT {
        answer["tables_total"] = json!(total);
    }
    Ok(answer)
}

/// Use the scan's identity for joins and its original position for native fields.
/// The published identity can be different from the one the database supplied.
#[derive(Debug)]
struct PublishedRow<'a, T> {
    position: usize,
    original: &'a T,
    shown: &'a T,
}

fn published_rows<'a, T>(
    scan: &'a [T],
    published: &'a [T],
    belongs: impl Fn(&T) -> bool,
) -> Result<Vec<PublishedRow<'a, T>>> {
    if scan.len() != published.len() {
        return Err(invalid_catalog());
    }
    Ok(scan
        .iter()
        .zip(published)
        .enumerate()
        .filter(|(_, (original, _))| belongs(original))
        .map(|(position, (original, shown))| PublishedRow { position, original, shown })
        .collect())
}

fn table(source: &ResolvedReport<'_>, published: &Published<'_>, selected: &TableStat) -> Result<Value> {
    let scan = source.snapshot().wire();
    let shown = &published.snapshot;
    if scan.tables.len() != shown.tables.len() {
        return Err(invalid_catalog());
    }
    // The selector borrows the published row. Join by its position, never by a redacted name.
    let position = shown.tables.iter().position(|table| std::ptr::eq(table, selected)).ok_or_else(invalid_catalog)?;
    let original = &scan.tables[position];
    let mine = |schema: &str, table: &str| schema == original.schema && table == original.name;
    let catalog = source.snapshot().native_catalog(published.policy());
    let fields = catalog.table(position)?;
    let mut out = records::table(selected, true)?;
    out["scan"] = records::scan(published)?;
    out["table"] = json!(qualified_subject(&selected.schema, &selected.name));
    for (name, value) in [
        ("storage_configuration", fields.storage_configuration),
        ("change_data_capture", fields.change_data_capture),
        ("heap_configuration", fields.heap_configuration),
        ("temporal_configuration", fields.temporal_configuration),
        ("full_text", fields.full_text),
    ] {
        if let Some(value) = value {
            out[name] = value;
        }
    }
    let mut columns = published_rows(&scan.columns, &shown.columns, |c| mine(&c.schema, &c.table))?;
    columns.sort_by_key(|row| row.shown.ordinal);
    out["columns"] = Value::Array(columns.into_iter().map(|row| records::column(row.shown)).collect::<Result<_>>()?);

    let indexes = published_rows(&scan.indexes, &shown.indexes, |i| mine(&i.schema, &i.table))?;
    let usage = index_usage(source.wire(), original, published.policy());
    let mut projected = Vec::with_capacity(indexes.len());
    for index in indexes {
        let fields = catalog.index(index.position)?;
        let mut record = records::index(index.shown)?;
        record["persisted_configuration"] = fields.persisted_configuration.unwrap_or(Value::Null);
        record["columnstore_configuration"] = fields.columnstore_configuration.unwrap_or(Value::Null);
        record["used_by_captured_plans"] =
            json!(usage.get(index.original.name.as_str()).map(Vec::as_slice).unwrap_or_default());
        projected.push(record);
    }
    out["indexes"] = Value::Array(projected);
    let planned = scan.workload.as_ref().map(|w| w.queries.iter().filter(|q| q.plan.is_some()).count()).unwrap_or(0);
    out["note"] = json!(culprit_model::t!("mcp.table.captured_plans_note", planned = planned.to_string()));

    let foreign_keys = |of: &dyn Fn(&culprit_model::catalog::ForeignKey) -> bool| {
        let keys = published_rows(&scan.foreign_keys, &shown.foreign_keys, of)?;
        keys.into_iter().map(|row| records::foreign_key(row.shown)).collect::<Result<Vec<_>>>()
    };
    out["foreign_keys"] = Value::Array(foreign_keys(&|key| mine(&key.schema, &key.table))?);
    let referenced_by = foreign_keys(&|key| mine(&key.ref_schema, &key.ref_table))?;
    if !referenced_by.is_empty() {
        out["referenced_by"] = Value::Array(referenced_by);
    }
    add_storage_options(&mut out, selected);
    Ok(out)
}

fn add_storage_options(out: &mut Value, table: &TableStat) {
    let Some(storage) = &table.storage else { return };
    let options = storage.parsed_options();
    let triggers: Vec<_> = options.triggers().map(|(name, events)| json!({ "name": name, "events": events })).collect();
    if !triggers.is_empty() {
        out["triggers"] = Value::Array(triggers);
    }
    let partition_bounds: Vec<_> = options.partition_bounds().map(Value::from).collect();
    if !partition_bounds.is_empty() {
        out["partition_bounds"] = Value::Array(partition_bounds);
    }
}

/// For each index on the table: which captured query plans read it, and with which operators.
pub(super) fn index_usage<'a>(
    report: &'a Report,
    table: &culprit_core::TableStat,
    policy: SqlDisclosure,
) -> BTreeMap<&'a str, Vec<Value>> {
    let mut out: BTreeMap<&str, Vec<Value>> = BTreeMap::new();
    let Some(workload) = report.snapshot.workload.as_ref() else { return out };
    if report.summary.index_usage.is_empty() {
        return out;
    }
    let lookup = culprit_checks::summary::index_usage_lookup(&workload.queries);
    for item in &report.summary.index_usage {
        if item.schema != table.schema || item.table != table.name {
            continue;
        }
        let Some(query) = lookup(&item.query_id) else { continue };
        let mut usage = json!({
            "query_id": item.query_id,
            "db_time_share": workload.statement_share(query),
            "ops": item.ops.iter().map(|op| policy.operator_name(op).unwrap_or("…")).collect::<Vec<_>>(),
        });
        records::shorten(&mut usage, policy, STATEMENT);
        out.entry(&item.index).or_default().push(usage);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn published_rows_preserve_original_positions_and_refuse_missing_rows() {
        let rows = [1, 2, 3];
        let shown = [10, 20, 30];
        let selected = published_rows(&rows, &shown, |row| *row > 1).unwrap();
        assert_eq!(
            selected.iter().map(|row| (row.position, *row.original, *row.shown)).collect::<Vec<_>>(),
            [(1, 2, 20), (2, 3, 30)]
        );
        let error = published_rows(&rows, &shown[..2], |row| *row > 1).unwrap_err();
        assert_eq!(error.message, culprit_model::t!("collection.invalid_source"));
    }
}
