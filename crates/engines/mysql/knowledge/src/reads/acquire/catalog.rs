//! Database catalog, usage counters, configuration and replication role. No plan capture or scan orchestration.
use crate::catalog::{
    CatalogRow, INDEX_USAGE_SQL, INNODB_PAGE_SIZE_SQL, IndexPages, InnoDbDictionary, InnoDbLeaf, TABLE_ENGINES,
    TABLE_FULL_SCAN_SQL, TABLE_IO_SUMMARY_SQL, USERSTAT_INDEX_SQL, USERSTAT_TABLE_SQL, WARNING_COUNT_SQL,
    index_definition_sql, innodb_analyze_times_query, innodb_dictionary_limited_query, innodb_index_pages_query,
    innodb_leaves_query, innodb_schema_path, schema_parameters,
};
use crate::reads::session::Value;
use crate::{
    names::CountedTables,
    operations::ReplicationStatusQuery,
    probe::{GrantSource, Probe},
    reads::Flavor,
    reads::native::catalog::{self, HeldTables, Kind},
    reads::session::{QueryRead, SameConnection},
    reads::session::{Rec, query, query_one, query_with},
    reads::sources,
    reads::variables as vars,
};
use culprit_model::{
    Capability, Coverage, ErrorCode, MissingCapability, Result,
    catalog::{ColumnInfo, ForeignKey, IndexStat, Setting, TableStat},
    coverage::UnopenedTables,
    message,
};
use culprit_protocol::CollectionStop;
use std::collections::{BTreeMap, HashMap};
use std::hash::Hash;

/// A second row for the same catalog identity makes the measurement ambiguous.
fn unique_measurements<K: Eq + Hash, V>(rows: impl Iterator<Item = (K, Option<V>)>) -> HashMap<K, Option<V>> {
    let mut measurements = HashMap::new();
    for (key, value) in rows {
        measurements.entry(key).and_modify(|entry| *entry = None).or_insert(value);
    }
    measurements
}

/// The rows of a statement for which MySQL 8 opens the tables. A login that may not see who holds one gets them too, but the
/// server waits for each table that somebody holds.
pub(super) async fn numbers_of_tables(
    conn: &mut impl QueryRead,
    db: &str,
    (flavor, version): (Flavor, &str),
    statement: impl Fn(HeldTables) -> String,
) -> Result<Vec<Rec>> {
    let without_held = statement(HeldTables::LeftOut);
    let answer = query_with(conn, &without_held, schema_parameters(&without_held, db)).await;
    let may_see_them = !matches!(&answer, Err(error) if error.code == ErrorCode::PermissionDenied);
    if may_see_them || !HeldTables::exist_on(flavor, version) {
        return answer;
    }
    let every = statement(HeldTables::Asked);
    query_with(conn, &every, schema_parameters(&every, db)).await
}

async fn counters_of(conn: &mut impl QueryRead, probe: &Probe, sql: &str) -> Result<Vec<Rec>> {
    query_with(conn, sql, vec![Value::from(probe.names().listed()?)]).await
}

/// The counters come from performance_schema. A table without them is still listed, and `coverage` says why.
pub async fn tables(conn: &mut impl QueryRead, probe: &Probe, coverage: &mut Coverage) -> Result<Vec<TableStat>> {
    let db = probe.database.as_str();
    let server = (probe.flavor, probe.version.as_str());
    let mut rows = numbers_of_tables(conn, db, server, |held| catalog::tables_query(server.0, server.1, held)).await?;
    // Such a row says nothing more than the name. Without this the table would seem to have no primary key.
    let mut unopened = vec![];
    rows.retain(|row| match catalog::unopened(Kind::Tables, row, db) {
        Ok(Some(table)) => {
            unopened.push(table);
            false
        }
        _ => true,
    });
    if !unopened.is_empty() {
        let tables = UnopenedTables::new(unopened.len() as u64, unopened);
        coverage.partial(&sources::TABLES, tables.message(Kind::Tables.source()));
    }
    let counted = probe.names().tables(rows.iter().map(|row| row.string("name")));
    let io = counters_of(conn, probe, TABLE_IO_SUMMARY_SQL).await;
    let io = unique_measurements(
        coverage
            .read_rows(&sources::TABLE_WRITES, io)
            .unwrap_or_default()
            .into_iter()
            .filter_map(|r| Some((counted.in_the_catalog(&r.string("name"))?, Some(r)))),
    );
    // Rows read without any index: performance_schema files full scans under a NULL index name.
    let scans = counters_of(conn, probe, TABLE_FULL_SCAN_SQL).await;
    let scans = unique_measurements(
        coverage
            .read_rows(&sources::FULL_SCANS, scans)
            .unwrap_or_default()
            .into_iter()
            .filter_map(|r| Some((counted.in_the_catalog(&r.string("name"))?, r.number("read_rows")))),
    );
    rows.iter()
        .map(|r| {
            let CatalogRow::Table { name, row_estimate, data_bytes, index_bytes, has_pk, .. } =
                catalog::decode_declared(Kind::Tables, r)?
            else {
                return Err(crate::reads::native::invalid());
            };
            let io = io.get(&name).and_then(Option::as_ref);
            let data = data_bytes.map(|value| value.get() as f64);
            let index = index_bytes.map(|value| value.get() as f64);
            Ok(TableStat {
                schema: db.to_string(),
                kind: None,
                definition: None,
                rows: row_estimate.map(|value| value.get() as f64),
                total_bytes: match (data, index) {
                    (None, None) => None,
                    (d, i) => Some(d.unwrap_or(0.0) + i.unwrap_or(0.0)),
                },
                data_bytes: data,
                index_bytes: index,
                has_primary_key: has_pk.unwrap_or_default(),
                is_heap: None,
                seq_scans: None,
                seq_rows_read: scans.get(&name).copied().flatten(),
                index_scans: None,
                inserts: io.and_then(|r| r.number("inserts")),
                updates: io.and_then(|r| r.number("updates")),
                deletes: io.and_then(|r| r.number("deletes")),
                dead_rows: None,
                modifications_since_analyze: None,
                last_vacuum: None,
                last_analyze: None,
                forwarded_records: None,
                forwarded_fetches: None,
                xid_age: None,
                name,
                storage: None,
                in_row_bytes: None,
                lob_bytes: None,
                overflow_bytes: None,
                partition_of: None,
                counters_since: None,
                counted_from: None,
                unfinished_index_operation: None,
            })
        })
        .collect()
}

pub async fn columns(
    conn: &mut impl crate::reads::session::QueryRead,
    db: &str,
    probe: &Probe,
) -> Result<Vec<ColumnInfo>> {
    let rows = query_with(conn, &catalog::columns_query(true), vec![Value::from(db)]).await?;
    let mut columns = Vec::with_capacity(rows.len());
    let mut collations = Vec::with_capacity(rows.len());
    for r in &rows {
        let CatalogRow::Column { table, name, data_type, nullable, extra, ordinal, collation } =
            catalog::decode_declared(Kind::Columns, r)?
        else {
            return Err(crate::reads::native::invalid());
        };
        let default = r.text("default_value").map(|value| {
            crate::catalog::default_sql(value, &data_type, extra.as_deref(), probe.flavor, &probe.version)
        });
        columns.push(ColumnInfo {
            schema: db.to_string(),
            table,
            name,
            data_type,
            nullable,
            default,
            generated: extra.is_some_and(|extra| extra.to_ascii_lowercase().contains("auto_increment")),
            ordinal,
        });
        collations.push(collation);
    }
    let collation_refs: Vec<Option<&str>> = collations.iter().map(|c| c.as_deref()).collect();
    crate::catalog::apply_mixed_collations(&mut columns, &collation_refs);
    Ok(columns)
}

#[derive(Clone, Copy)]
struct IndexUsage {
    reads: Option<f64>,
    writes: Option<f64>,
}

type UsageByIndex = HashMap<(String, String), Option<IndexUsage>>;

/// All writes that the server counted on these tables. Two tables can differ only in the case of their names.
pub(super) fn writes_by_table(tables: &[TableStat]) -> HashMap<&str, f64> {
    let writes = |table: &TableStat| Some(table.inserts? + table.updates? + table.deletes?);
    tables.iter().filter_map(|table| Some((table.name.as_str(), writes(table)?))).collect()
}

/// An index catalog remains useful when the separate read of its usage counters fails. `writes` has those of each table.
pub async fn indexes(
    conn: &mut impl crate::reads::session::QueryRead,
    db: &str,
    probe: &Probe,
    writes: &HashMap<&str, f64>,
) -> Result<(Vec<IndexStat>, Option<MissingCapability>)> {
    let sql = catalog::index_definitions_query(probe.flavor, &probe.version);
    let rows = query_with(conn, &sql, vec![Value::from(db)]).await?;
    let mut engines = crate::catalog::TableEngines::default();
    for row in query_with(conn, TABLE_ENGINES, vec![Value::from(db)]).await? {
        let table = row.native_text("name")?.ok_or_else(crate::reads::native::invalid)?;
        let engine = row.native_text("engine")?.unwrap_or_default();
        engines.record(&table, &engine);
    }
    let counted = probe.names().tables(rows.iter().map(|row| row.string("table_name")));
    let (usage, missing_usage) = if probe.performance_schema {
        match counters_of(conn, probe, INDEX_USAGE_SQL).await {
            Ok(rows) => (
                unique_measurements(rows.into_iter().filter_map(|row| {
                    let key = (counted.in_the_catalog(&row.string("t"))?, row.string("i").to_ascii_lowercase());
                    let writes = writes.get(key.0.as_str()).copied();
                    Some((key, Some(IndexUsage { reads: row.number("read_count"), writes })))
                })),
                None,
            ),
            Err(error) => {
                let reason = message!("provider.mysql.indexes.usage_failed", error = error.message_source());
                let mut missing = MissingCapability::new(Capability::IndexUsage, reason);
                if let Some(grant) = probe.read_grant(GrantSource::PerformanceSchema, &error) {
                    missing = missing.with_action(grant, None);
                }
                (HashMap::new(), Some(missing))
            }
        }
    } else if probe.userstat == Some(true) {
        match userstat_usage(conn, probe, &counted, &rows).await {
            Ok(usage) => (usage, None),
            Err(error) => {
                let reason = message!("provider.mysql.indexes.userstat_failed", error = error.message_source());
                (HashMap::new(), Some(MissingCapability::new(Capability::IndexUsage, reason)))
            }
        }
    } else {
        (HashMap::new(), None)
    };

    let mut grouped: BTreeMap<(String, String), Vec<&Rec>> = BTreeMap::new();
    for r in &rows {
        grouped.entry((r.string("table_name"), r.string("index_name"))).or_default().push(r);
    }
    let mut out = Vec::new();
    for ((table, name), parts) in grouped {
        let first = parts[0];
        let columns: Vec<String> = parts
            .iter()
            .map(|p| {
                let col = p.text("column_name");
                let expr = p.text("expression");
                crate::catalog::index_key_part(
                    col.as_deref(),
                    expr.as_deref(),
                    p.number("sub_part").map(|n| n as u64),
                    p.text("collation").as_deref() == Some("D"),
                    "?",
                )
            })
            .collect();
        let primary = name.eq_ignore_ascii_case("PRIMARY");
        let unique = first.number("non_unique") == Some(0.0);
        let key = (table.clone(), name.to_ascii_lowercase());
        let used = usage.get(&key).and_then(Option::as_ref);
        let clustered = engines.is_clustered(&table, primary);
        let definition = index_definition_sql(db, &table, &name, &columns, primary, unique);
        out.push(IndexStat {
            filter_facts: None,
            missing_parts: None,
            schema: db.to_string(),
            kind: first.string("index_type").to_ascii_lowercase(),
            include: Vec::new(),
            filter: None,
            is_unique: unique,
            is_primary_key: primary,
            is_exclusion: false,
            is_clustered: clustered,
            is_disabled: first.text("visible").is_some_and(|v| v.eq_ignore_ascii_case("NO")),
            state: None,
            maintained: Some(true),
            has_statistics: None,
            size_bytes: None,
            // No row means the table hasn't been opened since the server started: usage is unknown, not zero.
            reads: used.and_then(|usage| usage.reads),
            // Writes to the table the index is kept up for: performance_schema files every insert under no index, and
            // counts an update or delete under the index that found its rows, so per-index counts aren't its upkeep.
            writes: used.and_then(|usage| usage.writes),
            seeks: None,
            scans: None,
            lookups: None,
            last_read: None,
            definition: Some(definition),
            table,
            name,
            columns,
            created_at_latest: None,
            unread_days: None,
            partition_of: None,
            opclasses: None,
            counters_since: None,
        });
    }
    Ok((out, missing_usage))
}

/// Attach optional measurements only after the scan has acquired its required definitions and usage.
pub async fn measure_innodb_catalog(
    conn: &mut impl QueryRead,
    probe: &Probe,
    tables: &mut [TableStat],
    indexes: &mut [IndexStat],
    coverage: &mut Coverage,
) {
    if tables.is_empty() && indexes.is_empty() {
        return;
    }
    let generation = conn.connection_generation().ok_or_else(|| CollectionStop::SourceChanged.error());
    let mut conn = match generation.and_then(|generation| SameConnection::new(conn, generation)) {
        Ok(conn) => conn,
        Err(error) => return coverage.source_failed(&sources::INNODB_STATISTICS, &error),
    };
    let keys = innodb_keys(&mut conn, probe, coverage).await;
    let Some((schema, mut keys)) = coverage.read(&sources::INNODB_STATISTICS, keys).flatten() else { return };
    if !tables.is_empty() {
        let analyzed = analyze_times(&mut conn, &schema, &keys).await;
        let reads = message!("provider.mysql.source.innodb_analyzed");
        let analyzed = coverage.read_value(&sources::INNODB_STATISTICS, reads, analyzed).unwrap_or_default();
        for table in tables {
            table.last_analyze = analyzed.get(&table.name).cloned().flatten();
        }
    }
    if !indexes.is_empty() {
        let page_size = index_pages(&mut conn, &schema, &mut keys).await;
        let reads = message!("provider.mysql.source.innodb_index_sizes");
        let Some(page_size) = coverage.read_value(&sources::INNODB_STATISTICS, reads, page_size).flatten() else {
            return;
        };
        for index in indexes {
            index.size_bytes = keys.bytes(&index.table, &index.name, page_size).map(|bytes| bytes as f64);
        }
    }
}

async fn innodb_keys(
    conn: &mut impl QueryRead,
    probe: &Probe,
    coverage: &mut Coverage,
) -> Result<Option<(String, IndexPages)>> {
    // The transport refuses the entire response on overflow. A matching SQL cap also bounds server output.
    let sql = innodb_leaves_query(culprit_model::limits::MAX_RESULT_ROWS + 1);
    let rows = query_with(conn, &sql, schema_parameters(&sql, &probe.database)).await?;
    let mut schema = None;
    let mut leaves = Vec::new();
    for row in rows {
        let native_schema = row
            .native_text("stats_schema")?
            .filter(|name| !name.is_empty())
            .ok_or_else(crate::reads::native::invalid)?;
        if schema.as_ref().is_some_and(|schema| schema != &native_schema) {
            return Err(crate::reads::native::invalid());
        }
        schema.get_or_insert(native_schema);
        leaves.push(InnoDbLeaf {
            table: row.native_text("name")?.ok_or_else(crate::reads::native::invalid)?,
            partition: row.native_text("part")?,
            subpartition: row.native_text("subpart")?,
            native_table: row.native_text("native_table")?.ok_or_else(crate::reads::native::invalid)?,
        });
    }
    let Some(schema) = schema else { return Ok(None) };
    let dictionary = if leaves.iter().any(InnoDbLeaf::needs_dictionary)
        && let Some(path) = innodb_schema_path(&schema)
    {
        let dictionary = read_innodb_dictionary(conn, probe, &path).await.and_then(|dictionary| {
            if dictionary.covers(&leaves) { Ok(dictionary) } else { Err(crate::reads::native::invalid()) }
        });
        coverage.read_value(&sources::INNODB_STATISTICS, message!("provider.mysql.source.innodb_names"), dictionary)
    } else {
        None
    };
    let mut keys = IndexPages::default();
    for leaf in leaves {
        let key = leaf.statistics_key(dictionary.as_ref());
        keys.declare(leaf.table, leaf.partition, leaf.subpartition, key)?;
    }
    Ok(Some((schema, keys)))
}

async fn read_innodb_dictionary(
    conn: &mut impl QueryRead,
    probe: &Probe,
    schema_path: &str,
) -> Result<InnoDbDictionary> {
    let generation = conn.connection_generation().ok_or_else(crate::reads::native::invalid)?;
    let mut conn = SameConnection::new(conn, generation)?;
    let sql = innodb_dictionary_limited_query(probe.flavor, &probe.version, culprit_model::limits::MAX_RESULT_ROWS + 1);
    let rows = query_with(&mut conn, &sql, vec![Value::from(schema_path)]).await?;
    // Older dictionary views can warn and omit unreadable rows. Keep only the count on this same connection.
    let diagnostic = query_one(&mut conn, WARNING_COUNT_SQL).await?;
    if diagnostic.and_then(|row| row.unsigned("warnings").ok().flatten()) != Some(0) {
        return Err(crate::reads::native::invalid());
    }
    let names = rows
        .iter()
        .map(|row| row.native_text("dictionary_name")?.ok_or_else(crate::reads::native::invalid))
        .collect::<Result<Vec<_>>>()?;
    InnoDbDictionary::read(schema_path, names)
}

fn statistics_scope<'a>(schema: &str, keys: impl Iterator<Item = &'a str>) -> Option<(usize, Vec<Value>)> {
    let mut values = vec![Value::from(schema)];
    values.extend(keys.map(Value::from));
    let key_count = values.len() - 1;
    (key_count > 0).then_some((key_count, values))
}

async fn analyze_times(
    conn: &mut impl crate::reads::session::QueryRead,
    schema: &str,
    keys: &IndexPages,
) -> Result<HashMap<String, Option<String>>> {
    let Some((key_count, parameters)) =
        statistics_scope(schema, keys.statistics_keys().filter(|key| keys.unpartitioned_table(key).is_some()))
    else {
        return Ok(HashMap::new());
    };
    let Some(sql) = innodb_analyze_times_query(key_count) else {
        return Ok(HashMap::new());
    };
    let rows = query_with(conn, &sql, parameters).await?;
    Ok(unique_measurements(rows.iter().filter_map(|row| {
        let key = row.native_text("name").ok().flatten()?;
        let table = keys.unpartitioned_table(&key)?;
        Some((table.to_owned(), row.native_text("analyzed").ok().flatten()))
    })))
}

async fn index_pages(conn: &mut impl QueryRead, schema: &str, keys: &mut IndexPages) -> Result<Option<u64>> {
    let Some((key_count, parameters)) = statistics_scope(schema, keys.statistics_keys()) else { return Ok(None) };
    let Some(sql) = innodb_index_pages_query(key_count) else { return Ok(None) };
    let page = query_one(conn, INNODB_PAGE_SIZE_SQL).await?.ok_or_else(crate::reads::native::invalid)?;
    let page_size = page.unsigned("page")?.filter(|page| *page > 0).ok_or_else(crate::reads::native::invalid)?;
    for row in query_with(conn, &sql, parameters).await? {
        let table = row.native_text("t")?.ok_or_else(crate::reads::native::invalid)?;
        let index = row.native_text("i")?.ok_or_else(crate::reads::native::invalid)?;
        keys.record(&table, &index, row.unsigned("pages").ok().flatten());
    }
    Ok(Some(page_size))
}

/// Index reads from MariaDB's userstat counters (since `userstat` was turned on or last flushed). An index missing from
/// INDEX_STATISTICS on a table that has been read was not used; on a table nobody has touched, usage is unknown.
async fn userstat_usage(
    conn: &mut impl crate::reads::session::QueryRead,
    probe: &Probe,
    counted: &CountedTables,
    statistics: &[Rec],
) -> Result<UsageByIndex> {
    let tables = unique_measurements(
        counters_of(conn, probe, USERSTAT_TABLE_SQL)
            .await?
            .into_iter()
            .filter_map(|row| Some((counted.in_the_catalog(&row.string("t"))?, Some(row.number("changed"))))),
    );
    let read = unique_measurements(counters_of(conn, probe, USERSTAT_INDEX_SQL).await?.into_iter().filter_map(|row| {
        let table = counted.in_the_catalog(&row.string("t"))?;
        Some(((table, row.string("i").to_ascii_lowercase()), row.number("rows_read")))
    }));
    let mut out = HashMap::new();
    for row in statistics {
        let key = (row.string("table_name"), row.string("index_name").to_ascii_lowercase());
        let Some(Some(changed)) = tables.get(&key.0) else { continue };
        let reads = match read.get(&key) {
            Some(measured) => *measured,
            None => Some(0.0),
        };
        out.insert(key, Some(IndexUsage { reads, writes: *changed }));
    }
    Ok(out)
}

pub async fn foreign_keys(conn: &mut impl crate::reads::session::QueryRead, db: &str) -> Result<Vec<ForeignKey>> {
    let sql = catalog::foreign_keys_query();
    let rows = query_with(conn, &sql, schema_parameters(&sql, db)).await?;
    let mut out: Vec<ForeignKey> = Vec::new();
    for r in &rows {
        let CatalogRow::ForeignKey {
            name, table, column, parent_schema, parent_table, parent_column, delete_rule, ..
        } = catalog::decode_declared(Kind::ForeignKeys, r)?
        else {
            return Err(crate::reads::native::invalid());
        };
        match out.iter_mut().find(|f| f.name == name && f.table == table) {
            Some(fk) => {
                fk.columns.push(column);
                fk.ref_columns.push(parent_column);
            }
            None => out.push(ForeignKey {
                name,
                schema: db.to_owned(),
                table,
                columns: vec![column],
                ref_schema: parent_schema,
                ref_table: parent_table,
                ref_columns: vec![parent_column],
                delete_rule: crate::catalog::delete_rule(delete_rule.as_deref()),
            }),
        }
    }
    Ok(out)
}

/// "replica" when this server replicates from another: its replication status has a row, or, where this login can't
/// read that status, it is read-only (how replicas and Aurora's readers run). Its usage counters count the reads run on
/// it (and the replication applier's), not the primary's workload. An error where neither could be read.
pub async fn replica_role(
    conn: &mut impl crate::reads::session::QueryRead,
    probe: &Probe,
) -> Result<Option<&'static str>> {
    let command = ReplicationStatusQuery::for_server(probe.flavor, &probe.version);
    let generation = conn.connection_generation();
    let mut status = query(conn, command.preferred).await;
    if let Err(error) = &status
        && let Some(alternate) = command.alternate_for(error)
        && let Some(generation) = generation
        && let Ok(mut held) = SameConnection::new(conn, generation)
    {
        status = query(&mut held, alternate).await;
    }
    let replica = match status {
        Ok(rows) => !rows.is_empty(),
        Err(_) => probe.read_only.clone()?,
    };
    Ok(replica.then_some("replica"))
}

pub async fn settings(conn: &mut impl crate::reads::session::QueryRead, flavor: Flavor) -> Result<Vec<Setting>> {
    let names = crate::reads::native::settings::names(flavor)?;
    let rows = vars::records(conn, vars::VariableSet::Configuration, &names).await?;
    let mut settings = Vec::new();
    for row in &rows {
        let native = crate::reads::native::settings::decode(row, flavor)?;
        if let Some(setting) = native.project() {
            settings.push(setting);
        }
    }
    Ok(settings)
}

#[cfg(test)]
pub(super) mod tests;
