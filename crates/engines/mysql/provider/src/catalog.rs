//! Database catalog, usage counters, configuration and replication role. No plan capture or scan orchestration.
use crate::{
    connect::Flavor,
    native::catalog::{self, Kind},
    probe::Probe,
    read::{QueryRead, SameConnection},
    rows::{Rec, query, query_one, query_with},
    vars,
};
use culprit_core::{ColumnInfo, ForeignKey, IndexStat, Result, Setting, TableStat, t};
use culprit_mysql_knowledge::catalog::{
    CatalogRow, INNODB_LEAVES, IndexPages, InnoDbDictionary, InnoDbLeaf, TABLE_ENGINES, innodb_dictionary_query,
    innodb_schema_path,
};
use mysql_async::Value;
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

pub(crate) async fn tables(conn: &mut impl crate::read::QueryRead, db: &str) -> Result<Vec<TableStat>> {
    let rows = query_with(conn, &catalog::tables_query(), vec![Value::from(db)]).await?;
    let io = unique_measurements(
        query_with(
            conn,
            "SELECT OBJECT_NAME AS name, COUNT_INSERT AS inserts, COUNT_UPDATE AS updates, COUNT_DELETE AS deletes
           FROM performance_schema.table_io_waits_summary_by_table WHERE OBJECT_SCHEMA = CAST(? AS BINARY)",
            vec![Value::from(db)],
        )
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|r| (r.string("name"), Some(r))),
    );
    // Rows read without any index: performance_schema files full scans under a NULL index name.
    let scans = unique_measurements(query_with(
        conn,
        "SELECT OBJECT_NAME AS name, COUNT_READ AS read_rows FROM performance_schema.table_io_waits_summary_by_index_usage
          WHERE OBJECT_SCHEMA = CAST(? AS BINARY) AND INDEX_NAME IS NULL",
        vec![Value::from(db)],
    )
    .await
    .unwrap_or_default()
    .into_iter()
    .map(|r| (r.string("name"), r.number("read_rows"))));
    rows.iter()
        .map(|r| {
            let CatalogRow::Table { name, row_estimate, data_bytes, index_bytes, has_pk, .. } =
                Kind::Tables.decode_declared(r)?
            else {
                return Err(crate::native::invalid());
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
                mssql: None,
                in_row_bytes: None,
                lob_bytes: None,
                overflow_bytes: None,
                partition_of: None,
                counters_since: None,
            })
        })
        .collect()
}

pub(crate) async fn columns(conn: &mut impl crate::read::QueryRead, db: &str) -> Result<Vec<ColumnInfo>> {
    let rows = query_with(conn, &catalog::columns_query(true), vec![Value::from(db)]).await?;
    let mut columns = Vec::with_capacity(rows.len());
    let mut collations = Vec::with_capacity(rows.len());
    for r in &rows {
        let CatalogRow::Column { table, name, data_type, nullable, extra, ordinal, collation } =
            Kind::Columns.decode_declared(r)?
        else {
            return Err(crate::native::invalid());
        };
        columns.push(ColumnInfo {
            schema: db.to_string(),
            table,
            name,
            data_type,
            nullable,
            default: r.text("default_value"),
            generated: extra.is_some_and(|extra| extra.to_ascii_lowercase().contains("auto_increment")),
            ordinal,
        });
        collations.push(collation);
    }
    let collation_refs: Vec<Option<&str>> = collations.iter().map(|c| c.as_deref()).collect();
    culprit_core::catalog_projection::apply_mysql_mixed_collations(&mut columns, &collation_refs);
    Ok(columns)
}

#[derive(Clone, Copy)]
struct IndexUsage {
    reads: Option<f64>,
    writes: Option<f64>,
}

type UsageByIndex = HashMap<(String, String), Option<IndexUsage>>;

/// Indexes with their key columns, size and usage since the server started. The note explains missing usage counters.
pub(crate) async fn indexes(
    conn: &mut impl crate::read::QueryRead,
    db: &str,
    probe: &Probe,
) -> Result<(Vec<IndexStat>, Option<String>)> {
    let sql = catalog::indexes_query(probe.flavor, &probe.version, true);
    let rows = query_with(conn, &sql, vec![Value::from(db)]).await?;
    let mut engines = culprit_mysql_knowledge::catalog::TableEngines::default();
    for row in query_with(conn, TABLE_ENGINES, vec![Value::from(db)]).await? {
        let table = row.native_text("name")?.ok_or_else(crate::native::invalid)?;
        let engine = row.native_text("engine")?.unwrap_or_default();
        engines.record(&table, &engine);
    }
    let (usage, usage_note) = if probe.performance_schema {
        match query_with(
            conn,
            "SELECT i.OBJECT_NAME AS t, i.INDEX_NAME AS i, i.COUNT_FETCH AS read_count,
                    t.COUNT_INSERT + t.COUNT_UPDATE + t.COUNT_DELETE AS write_count
               FROM performance_schema.table_io_waits_summary_by_index_usage i
               LEFT JOIN performance_schema.table_io_waits_summary_by_table t
                 ON t.OBJECT_TYPE = i.OBJECT_TYPE AND t.OBJECT_SCHEMA = CAST(i.OBJECT_SCHEMA AS BINARY)
                AND t.OBJECT_NAME = CAST(i.OBJECT_NAME AS BINARY)
              WHERE i.OBJECT_SCHEMA = CAST(? AS BINARY) AND i.INDEX_NAME IS NOT NULL",
            vec![Value::from(db)],
        )
        .await
        {
            Ok(rows) => (
                unique_measurements(rows.into_iter().map(|row| {
                    let key = (row.string("t"), row.string("i").to_ascii_lowercase());
                    (key, Some(IndexUsage { reads: row.number("read_count"), writes: row.number("write_count") }))
                })),
                None,
            ),
            Err(e) => (HashMap::new(), Some(t!("provider.mysql.indexes.usage_failed", error = e.message))),
        }
    } else if probe.userstat == Some(true) {
        match userstat_usage(conn, db, &rows).await {
            Ok(usage) => (usage, None),
            Err(e) => (HashMap::new(), Some(t!("provider.mysql.indexes.userstat_failed", error = e.message))),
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
                let collation = p.text("collation");
                culprit_core::catalog_projection::mysql_index_key_part(
                    col.as_deref(),
                    expr.as_deref(),
                    p.number("sub_part").map(|n| n as u64),
                    collation.as_deref(),
                    "?",
                )
            })
            .collect();
        let primary = name.eq_ignore_ascii_case("PRIMARY");
        let unique = first.number("non_unique") == Some(0.0);
        let key = (table.clone(), name.to_ascii_lowercase());
        let used = usage.get(&key).and_then(Option::as_ref);
        let clustered = engines.is_clustered(&table, primary);
        let quoted = |s: &str| format!("`{}`", s.replace('`', "``"));
        let definition = if primary {
            format!("ALTER TABLE {}.{} ADD PRIMARY KEY ({})", quoted(db), quoted(&table), columns.join(", "))
        } else {
            format!(
                "CREATE {}INDEX {} ON {}.{} ({})",
                if unique { "UNIQUE " } else { "" },
                quoted(&name),
                quoted(db),
                quoted(&table),
                columns.join(", ")
            )
        };
        out.push(IndexStat {
            mssql: None,
            docdb: None,
            filter_facts: None,
            schema: db.to_string(),
            kind: first.string("index_type").to_ascii_lowercase(),
            include: Vec::new(),
            filter: None,
            is_unique: unique,
            is_primary_key: primary,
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
            contention: None,
            created_at_latest: None,
            partition_of: None,
            opclasses: None,
            counters_since: None,
        });
    }
    Ok((out, usage_note))
}

/// Attach optional measurements only after the scan has acquired its required definitions and usage.
pub(crate) async fn measure_innodb_catalog(
    conn: &mut impl QueryRead,
    probe: &Probe,
    tables: &mut [TableStat],
    indexes: &mut [IndexStat],
) {
    if tables.is_empty() && indexes.is_empty() {
        return;
    }
    let Some(generation) = conn.connection_generation() else { return };
    let Ok(mut conn) = SameConnection::new(conn, generation) else { return };
    let Ok(Some((schema, mut keys))) = innodb_keys(&mut conn, probe).await else { return };
    if !tables.is_empty()
        && let Ok(analyzed) = analyze_times(&mut conn, &schema, &keys).await
    {
        for table in tables {
            table.last_analyze = analyzed.get(&table.name).cloned().flatten();
        }
    }
    if !indexes.is_empty()
        && let Ok(Some(page_size)) = index_pages(&mut conn, &schema, &mut keys).await
    {
        for index in indexes {
            index.size_bytes = keys.bytes(&index.table, &index.name, page_size).map(|bytes| bytes as f64);
        }
    }
}

async fn innodb_keys(conn: &mut impl QueryRead, probe: &Probe) -> Result<Option<(String, IndexPages)>> {
    // The transport refuses the entire response on overflow. A matching SQL cap also bounds server output.
    let sql = format!("{INNODB_LEAVES} LIMIT {}", culprit_core::limits::MAX_RESULT_ROWS + 1);
    let rows = query_with(conn, &sql, vec![Value::from(probe.database.as_str())]).await?;
    let mut schema = None;
    let mut leaves = Vec::new();
    for row in rows {
        let native_schema =
            row.native_text("stats_schema")?.filter(|name| !name.is_empty()).ok_or_else(crate::native::invalid)?;
        if schema.as_ref().is_some_and(|schema| schema != &native_schema) {
            return Err(crate::native::invalid());
        }
        schema.get_or_insert(native_schema);
        leaves.push(InnoDbLeaf {
            table: row.native_text("name")?.ok_or_else(crate::native::invalid)?,
            partition: row.native_text("part")?,
            subpartition: row.native_text("subpart")?,
            native_table: row.native_text("native_table")?.ok_or_else(crate::native::invalid)?,
        });
    }
    let Some(schema) = schema else { return Ok(None) };
    let dictionary = if leaves.iter().any(InnoDbLeaf::needs_dictionary)
        && let Some(path) = innodb_schema_path(&schema)
    {
        read_innodb_dictionary(conn, probe, &path).await.ok().filter(|dictionary| dictionary.covers(&leaves))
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
    let generation = conn.connection_generation().ok_or_else(crate::native::invalid)?;
    let mut conn = SameConnection::new(conn, generation)?;
    let sql = format!(
        "{} LIMIT {}",
        innodb_dictionary_query(probe.flavor, &probe.version),
        culprit_core::limits::MAX_RESULT_ROWS + 1
    );
    let rows = query_with(&mut conn, &sql, vec![Value::from(schema_path)]).await?;
    // Older dictionary views can warn and omit unreadable rows. Keep only the count on this same connection.
    let diagnostic = query_one(&mut conn, "SELECT @@warning_count AS warnings").await?;
    if diagnostic.and_then(|row| row.unsigned("warnings").ok().flatten()) != Some(0) {
        return Err(crate::native::invalid());
    }
    let names = rows
        .iter()
        .map(|row| row.native_text("dictionary_name")?.ok_or_else(crate::native::invalid))
        .collect::<Result<Vec<_>>>()?;
    InnoDbDictionary::read(schema_path, names)
}

fn statistics_scope<'a>(schema: &str, keys: impl Iterator<Item = &'a str>) -> Option<(String, Vec<Value>)> {
    let mut values = vec![Value::from(schema)];
    values.extend(keys.map(Value::from));
    if values.len() == 1 {
        return None;
    }
    let parameters = vec!["?"; values.len() - 1].join(", ");
    Some((format!("database_name = CAST(? AS BINARY) AND CAST(table_name AS BINARY) IN ({parameters})"), values))
}

async fn analyze_times(
    conn: &mut impl crate::read::QueryRead,
    schema: &str,
    keys: &IndexPages,
) -> Result<HashMap<String, Option<String>>> {
    let Some((scope, parameters)) =
        statistics_scope(schema, keys.statistics_keys().filter(|key| keys.unpartitioned_table(key).is_some()))
    else {
        return Ok(HashMap::new());
    };
    let rows = query_with(
        conn,
        &format!(
            "SELECT table_name AS name, DATE_FORMAT(last_update, '%Y-%m-%dT%H:%i:%sZ') AS analyzed
                    FROM mysql.innodb_table_stats WHERE {scope}"
        ),
        parameters,
    )
    .await?;
    Ok(unique_measurements(rows.iter().filter_map(|row| {
        let key = row.native_text("name").ok().flatten()?;
        let table = keys.unpartitioned_table(&key)?;
        Some((table.to_owned(), row.native_text("analyzed").ok().flatten()))
    })))
}

async fn index_pages(conn: &mut impl QueryRead, schema: &str, keys: &mut IndexPages) -> Result<Option<u64>> {
    let Some((scope, parameters)) = statistics_scope(schema, keys.statistics_keys()) else { return Ok(None) };
    let page = query_one(conn, "SELECT @@innodb_page_size AS page").await?.ok_or_else(crate::native::invalid)?;
    let page_size = page.unsigned("page")?.filter(|page| *page > 0).ok_or_else(crate::native::invalid)?;
    for row in query_with(
        conn,
        &format!(
            "SELECT table_name AS t, index_name AS i, stat_value AS pages FROM mysql.innodb_index_stats
                   WHERE {scope} AND stat_name = 'size'"
        ),
        parameters,
    )
    .await?
    {
        let table = row.native_text("t")?.ok_or_else(crate::native::invalid)?;
        let index = row.native_text("i")?.ok_or_else(crate::native::invalid)?;
        keys.record(&table, &index, row.unsigned("pages").ok().flatten());
    }
    Ok(Some(page_size))
}

/// Index reads from MariaDB's userstat counters (since `userstat` was turned on or last flushed). An index missing from
/// INDEX_STATISTICS on a table that has been read was not used; on a table nobody has touched, usage is unknown.
async fn userstat_usage(conn: &mut impl crate::read::QueryRead, db: &str, statistics: &[Rec]) -> Result<UsageByIndex> {
    let tables = unique_measurements(query_with(
        conn,
        "SELECT TABLE_NAME AS t, ROWS_CHANGED AS changed FROM information_schema.TABLE_STATISTICS WHERE TABLE_SCHEMA = CAST(? AS BINARY)",
        vec![Value::from(db)],
    ).await?.into_iter().map(|row| (row.string("t"), Some(row.number("changed")))));
    let read = unique_measurements(query_with(
        conn,
        "SELECT TABLE_NAME AS t, INDEX_NAME AS i, ROWS_READ AS rows_read FROM information_schema.INDEX_STATISTICS WHERE TABLE_SCHEMA = CAST(? AS BINARY)",
        vec![Value::from(db)],
    ).await?.into_iter().map(|row| {
        ((row.string("t"), row.string("i").to_ascii_lowercase()), row.number("rows_read"))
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

pub(crate) async fn foreign_keys(conn: &mut impl crate::read::QueryRead, db: &str) -> Result<Vec<ForeignKey>> {
    let rows = query_with(conn, &catalog::foreign_keys_query(), vec![Value::from(db)]).await?;
    let mut out: Vec<ForeignKey> = Vec::new();
    for r in &rows {
        let CatalogRow::ForeignKey {
            name, table, column, parent_schema, parent_table, parent_column, delete_rule, ..
        } = Kind::ForeignKeys.decode_declared(r)?
        else {
            return Err(crate::native::invalid());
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
                delete_rule: culprit_core::catalog_projection::mysql_delete_rule(delete_rule.as_deref()),
            }),
        }
    }
    Ok(out)
}

/// "replica" when this server replicates from another: its replication status has a row, or, where this login can't
/// read that status, it is read-only (how replicas and Aurora's readers run). Its usage counters count the reads run on
/// it (and the replication applier's), not the primary's workload.
pub(crate) async fn replica_role(conn: &mut impl crate::read::QueryRead, probe: &Probe) -> Option<&'static str> {
    let status = match query(
        conn,
        if probe.flavor == Flavor::Mariadb { "SHOW ALL REPLICAS STATUS" } else { "SHOW REPLICA STATUS" },
    )
    .await
    {
        Ok(rows) => Ok(rows),
        Err(_) => {
            query(conn, if probe.flavor == Flavor::Mariadb { "SHOW ALL SLAVES STATUS" } else { "SHOW SLAVE STATUS" })
                .await
        }
    };
    match status {
        Ok(rows) if !rows.is_empty() => Some("replica"),
        Ok(_) => None,
        Err(_) => probe.read_only.then_some("replica"),
    }
}

pub(crate) async fn settings(conn: &mut impl crate::read::QueryRead, flavor: Flavor) -> Result<Vec<Setting>> {
    let names = crate::native::settings::names(flavor)?;
    let rows = vars::records(conn, vars::VariableSet::Configuration, &names).await?;
    let mut settings = Vec::new();
    for row in &rows {
        let native = crate::native::settings::decode(row, flavor)?;
        if let Some(setting) =
            culprit_core::telemetry::NativeSettingsFormat::from(flavor).project_global_variable(&native)
        {
            settings.push(setting);
        }
    }
    // Existing optional status work remains a separate scan source, never part of the guarded Settings body.
    settings.extend(statement_status(conn).await);
    Ok(settings)
}

/// Whether performance_schema keeps up with the workload: digests it had no room for, statements lumped into the
/// overflow row, and the consumer that has to be on for digests at all. Best effort; each part may be unreadable.
async fn statement_status(conn: &mut impl crate::read::QueryRead) -> Vec<Setting> {
    let mut out = Vec::new();
    let status =
        |name: &str, value: String| Setting { name: name.into(), value, default_value: None, scope: "status".into() };
    if let Ok(found) = vars::status(conn, &["Performance_schema_digest_lost"]).await
        && let Some(lost) = found.get("Performance_schema_digest_lost")
    {
        out.push(status("performance_schema_digest_lost", lost.to_string()));
    }
    if let Ok(Some(r)) = query_one(
        conn,
        "SELECT COUNT_STAR AS calls, SUM_TIMER_WAIT / 1000000000 AS total_ms
           FROM performance_schema.events_statements_summary_by_digest WHERE DIGEST IS NULL",
    )
    .await
    {
        out.push(status("performance_schema.untracked_statements", r.string("calls")));
        out.push(status("performance_schema.untracked_ms", r.string("total_ms")));
    }
    if let Ok(rows) = query(
        conn,
        "SELECT NAME AS name, ENABLED AS enabled FROM performance_schema.setup_consumers
          WHERE NAME IN ('statements_digest', 'events_statements_current', 'global_instrumentation')",
    )
    .await
    {
        for r in rows {
            out.push(status(&format!("performance_schema.consumer.{}", r.string("name")), r.string("enabled")));
        }
    }
    out
}

#[cfg(test)]
mod tests;
