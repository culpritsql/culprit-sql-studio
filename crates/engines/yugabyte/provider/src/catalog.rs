use crate::read::{QueryRead, Row, query};
use crate::row::Columns;
use crate::{probe::Probe, sources};
use culprit_core::{
    ColumnInfo, ConstraintIssue, Coverage, ForeignKey, IndexStat, Result, Setting, SnapshotDraft as Snapshot,
    TableStat,
    signals::{DocdbIndex, DocdbTable, TableStorage},
};
use culprit_yugabyte_knowledge::family::catalog::{IndexRow, TableRow};
use std::collections::BTreeMap;

use culprit_pgwire_host::helpers::invalid;
use culprit_yugabyte_knowledge::family::catalog::{
    self as family_catalog, DefinitionKind, DefinitionRead, DefinitionText, USER_SCHEMA as USER_RELATIONS,
};

fn incomplete_catalog() -> culprit_core::Error {
    culprit_core::Error::invalid(culprit_core::t!("provider.yugabyte.error.incomplete_catalog"))
}

const CATALOG_ROW_LIMIT: usize = culprit_core::limits::MAX_RESULT_ROWS;

pub(crate) async fn tables(client: &mut impl QueryRead) -> Result<Vec<TableStat>> {
    let rows = query(
        client,
        &format!(
            "SELECT c.oid::text AS relation_oid, n.nspname AS schema, c.relname AS name,
        CASE WHEN c.reltuples >= 0 THEN c.reltuples::float8 END AS rows,
        EXISTS(SELECT 1 FROM pg_index i WHERE i.indrelid=c.oid AND i.indisprimary) AS pk,
        (SELECT pn.nspname || '.' || p.relname FROM pg_inherits inh JOIN pg_class p ON p.oid=inh.inhparent
         JOIN pg_namespace pn ON pn.oid=p.relnamespace WHERE inh.inhrelid=c.oid LIMIT 1) AS parent,
        c.relkind::text AS kind FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
        WHERE c.relkind IN ('r','p','m') AND {USER_RELATIONS} ORDER BY n.nspname,c.relname"
        ),
    )
    .await?;
    rows.iter().map(|row| table_row(row).map_err(|_| incomplete_catalog())).collect()
}

fn table_row(row: &Row) -> Result<TableStat> {
    let c = Columns(row);
    let native = TableRow {
        relation_oid: c.required("relation_oid")?,
        schema_name: c.text("schema")?.to_owned(),
        table_name: c.text("name")?.to_owned(),
        relation_kind: c.text("kind")?.to_owned(),
        planner_rows: c.finite("rows")?,
    };
    Ok(TableStat {
        schema: native.schema_name,
        name: native.table_name,
        kind: Some(if native.relation_kind == "p" { "partitioned" } else { "docdb" }.into()),
        rows: native.planner_rows,
        has_primary_key: c.flag("pk")?,
        partition_of: c.value("parent")?.map(str::to_owned),
        total_bytes: None,
        data_bytes: None,
        index_bytes: None,
        is_heap: None,
        seq_scans: None,
        seq_rows_read: None,
        index_scans: None,
        inserts: None,
        updates: None,
        deletes: None,
        dead_rows: None,
        modifications_since_analyze: None,
        last_vacuum: None,
        last_analyze: None,
        forwarded_records: None,
        xid_age: None,
        forwarded_fetches: None,
        storage: None,
        mssql: None,
        in_row_bytes: None,
        lob_bytes: None,
        overflow_bytes: None,
        counters_since: None,
        definition: None,
    })
}

pub(crate) async fn indexes(client: &mut impl QueryRead, _probe: &Probe) -> Result<Vec<IndexStat>> {
    let rows = query(client,&format!("SELECT n.nspname AS schema,t.relname AS table,i.relname AS name,am.amname AS kind,
        i.oid::text AS index_oid,t.oid::text AS relation_oid,x.indkey::text AS key_ordinals,
        x.indisprimary AS pk,x.indisunique AS unique,x.indisready AS ready,x.indisvalid AS usable,
        pg_get_indexdef(i.oid) AS definition,pg_get_expr(x.indpred,x.indrelid) AS filter,
        (SELECT pn.nspname || '.' || p.relname FROM pg_inherits inh JOIN pg_class p ON p.oid=inh.inhparent
         JOIN pg_namespace pn ON pn.oid=p.relnamespace WHERE inh.inhrelid=i.oid LIMIT 1) AS partition_of,
        array_to_json(ARRAY(SELECT COALESCE(a.attname,pg_get_indexdef(i.oid,k,true)) || CASE WHEN (x.indoption[k-1] & 1)=1 THEN ' DESC' ELSE '' END
          FROM generate_series(1,x.indnkeyatts) k LEFT JOIN pg_attribute a ON a.attrelid=t.oid AND a.attnum=x.indkey[k-1] ORDER BY k))::text AS keys,
        array_to_json(ARRAY(SELECT concat_ws(' ',
          CASE WHEN NOT opc.opcdefault THEN opc.opcname END,
          CASE WHEN x.indcollation[k-1] <> 0 AND x.indcollation[k-1] IS DISTINCT FROM COALESCE(
            (SELECT a.attcollation FROM pg_attribute a WHERE a.attrelid=x.indrelid AND a.attnum=x.indkey[k-1]),100)
            THEN 'COLLATE ' || quote_ident(coll.collname) END)
          FROM generate_series(1,x.indnkeyatts) k JOIN pg_opclass opc ON opc.oid=x.indclass[k-1]
          LEFT JOIN pg_collation coll ON coll.oid=x.indcollation[k-1] ORDER BY k))::text AS opclasses,
        array_to_json(ARRAY(SELECT a.attname FROM generate_series(x.indnkeyatts+1,x.indnatts) k
          JOIN pg_attribute a ON a.attrelid=t.oid AND a.attnum=x.indkey[k-1] ORDER BY k))::text AS included
        FROM pg_index x JOIN pg_class i ON i.oid=x.indexrelid JOIN pg_class t ON t.oid=x.indrelid
        JOIN pg_namespace n ON n.oid=t.relnamespace JOIN pg_am am ON am.oid=i.relam WHERE i.relkind='i' AND {USER_RELATIONS} ORDER BY 1,2,3")).await?;
    rows.iter().map(|row| index_row(row).map_err(|_| incomplete_catalog())).collect()
}

fn index_row(row: &Row) -> Result<IndexStat> {
    let c = Columns(row);
    let native = IndexRow {
        index_oid: c.required("index_oid")?,
        relation_oid: c.required("relation_oid")?,
        schema_name: c.text("schema")?.to_owned(),
        table_name: c.text("table")?.to_owned(),
        index_name: c.text("name")?.to_owned(),
        access_method: c.text("kind")?.to_owned(),
        key_ordinals: c
            .value("key_ordinals")?
            .ok_or_else(crate::row::invalid)?
            .split_ascii_whitespace()
            .map(|ordinal| ordinal.parse().map_err(|_| crate::row::invalid()))
            .collect::<Result<_>>()?,
        is_primary: c.flag("pk")?,
        is_unique: c.flag("unique")?,
        ready: c.flag("ready")?,
        valid: c.flag("usable")?,
    };
    Ok(IndexStat {
        schema: native.schema_name,
        table: native.table_name,
        name: native.index_name,
        kind: native.access_method,
        columns: c.array("keys")?,
        opclasses: Some(c.array("opclasses")?),
        include: c.array("included")?,
        filter: c.value("filter")?.map(str::to_owned),
        definition: c.value("definition")?.map(str::to_owned),
        partition_of: c.value("partition_of")?.map(str::to_owned),
        is_primary_key: native.is_primary,
        is_clustered: native.is_primary,
        is_unique: native.is_unique,
        is_disabled: !native.valid,
        maintained: Some(native.ready),
        state: None,
        has_statistics: None,
        size_bytes: None,
        reads: None,
        writes: None,
        seeks: None,
        scans: None,
        lookups: None,
        last_read: None,
        contention: None,
        created_at_latest: None,
        counters_since: None,
        filter_facts: None,
        docdb: None,
        mssql: None,
    })
}

pub(crate) async fn details(client: &mut impl QueryRead, snapshot: &mut Snapshot, coverage: &mut Coverage) {
    let props = query(
        client,
        &format!(
            "SELECT n.nspname AS schema,c.relname AS name,p.* FROM pg_class c
        JOIN pg_namespace n ON n.oid=c.relnamespace CROSS JOIN LATERAL yb_table_properties(c.oid) p
        WHERE c.relkind IN ('r','m','i') AND {USER_RELATIONS}"
        ),
    )
    .await;
    let properties: BTreeMap<_, _> = coverage
        .read_rows(&sources::STORAGE, props)
        .unwrap_or_default()
        .into_iter()
        .map(|r| ((r.string("schema"), r.string("name")), r))
        .collect();
    let mut table_properties = BTreeMap::new();
    for table in &mut snapshot.tables {
        let key = (table.schema.clone(), table.name.clone());
        let Some(row) = properties.get(&key) else { continue };
        let Some(colocated) = row.text("is_colocated").map(|_| row.flag("is_colocated")) else { continue };
        let native = DocdbTable {
            tablets: row.string("num_tablets").parse().ok(),
            hash_key_columns: row.string("num_hash_key_columns").parse().ok(),
            colocated,
            tablegroup: row.text("tablegroup_oid"),
        };
        table_properties.insert(key, native.clone());
        table.storage = Some(TableStorage { docdb: Some(native), ..Default::default() });
    }
    for index in &mut snapshot.indexes {
        // A primary key is stored in the base LSM table; its index OID has no independent table properties.
        let (hash_keys, tablets) = if index.is_primary_key {
            let Some(base) = table_properties.get(&(index.schema.clone(), index.table.clone())) else { continue };
            (base.hash_key_columns, base.tablets)
        } else {
            let Some(row) = properties.get(&(index.schema.clone(), index.name.clone())) else { continue };
            (row.string("num_hash_key_columns").parse().ok(), row.string("num_tablets").parse().ok())
        };
        if let Some(hash_keys) = hash_keys.filter(|n| *n as usize <= index.columns.len()) {
            index.docdb = Some(DocdbIndex {
                hash_columns: index.key_names().into_iter().take(hash_keys as usize).map(str::to_string).collect(),
                tablets,
            });
        }
    }
    let sizes = query(
        client,
        &format!(
            "SELECT n.nspname AS schema,c.relname AS name,c.relkind::text AS kind,
        pg_table_size(c.oid)::float8 AS data,
        CASE WHEN c.relkind <> 'i' THEN pg_indexes_size(c.oid)::float8 END AS indexes,
        CASE WHEN c.relkind <> 'i' THEN pg_total_relation_size(c.oid)::float8 END AS total
        FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
        WHERE c.relkind IN ('r','m','i') AND {USER_RELATIONS}
          AND NOT EXISTS(SELECT 1 FROM pg_index x WHERE x.indexrelid=c.oid AND x.indisprimary)"
        ),
    )
    .await;
    let sizes: BTreeMap<_, _> = coverage
        .read_rows(&sources::SIZES, sizes)
        .unwrap_or_default()
        .into_iter()
        .map(|r| ((r.string("schema"), r.string("name")), r))
        .collect();
    for table in &mut snapshot.tables {
        if !table.storage.as_ref().and_then(|s| s.docdb.as_ref()).is_some_and(|d| !d.colocated) {
            continue;
        }
        if let Some(row) = sizes.get(&(table.schema.clone(), table.name.clone())) {
            table.data_bytes = row.number("data");
            table.index_bytes = row.number("indexes");
            table.total_bytes = row.number("total");
        }
    }
    for index in &mut snapshot.indexes {
        let key = (index.schema.clone(), index.name.clone());
        // Colocated tables/indexes share storage. Never charge their entire tablegroup to every logical object.
        let standalone =
            properties.get(&key).is_some_and(|r| r.text("is_colocated").is_some() && !r.flag("is_colocated"));
        if !index.is_primary_key && standalone {
            index.size_bytes = sizes.get(&key).and_then(|r| r.number("data"));
        }
    }
}
pub(crate) async fn columns(reader: &mut impl QueryRead, probe: &Probe) -> Result<Vec<ColumnInfo>> {
    DefinitionRead::new(DefinitionKind::Columns, probe.compatibility, DefinitionText::Observed, CATALOG_ROW_LIMIT + 1)
        .acquire(|sql, limit| async move { reader.query(&sql, limit).await })
        .await?
        .into_iter()
        .map(|row| family_catalog::project_column(&row.properties, row.definition).ok_or_else(invalid))
        .collect()
}

pub(crate) async fn foreign_keys(reader: &mut impl QueryRead, probe: &Probe) -> Result<Vec<ForeignKey>> {
    DefinitionRead::new(
        DefinitionKind::ForeignKeys,
        probe.compatibility,
        DefinitionText::Withheld,
        CATALOG_ROW_LIMIT + 1,
    )
    .acquire(|sql, limit| async move { reader.query(&sql, limit).await })
    .await?
    .into_iter()
    .map(|row| family_catalog::project_foreign_key(&row.properties).ok_or_else(invalid))
    .collect()
}

pub(crate) async fn settings(client: &mut impl QueryRead, node: Option<&str>) -> Result<Vec<Setting>> {
    use culprit_core::telemetry::SettingObservation;
    let node = node.ok_or_else(|| culprit_core::telemetry::CollectionStop::SourceUnavailable.error())?;
    let rows = culprit_yugabyte_knowledge::settings::READ
        .acquire(CATALOG_ROW_LIMIT, |sql, names, limit| async move {
            let values = culprit_pgwire_host::ArrayParameter::Text(names.into_iter().map(str::to_owned).collect());
            client.query_array_rows(&sql, values, limit).await
        })
        .await?;
    let rows = rows.into_iter().map(|row| SettingObservation::from_family_setting(row, Some(node)));
    let mut settings = Vec::new();
    for row in rows {
        if let Some(setting) = row?.to_yugabyte_setting() {
            settings.push(setting);
        }
    }
    Ok(settings)
}

pub(crate) async fn constraints(
    reader: &mut impl QueryRead,
    compatibility: u32,
) -> Result<(Vec<ConstraintIssue>, bool)> {
    let batch = DefinitionRead::new(
        DefinitionKind::UnvalidatedConstraints,
        compatibility,
        DefinitionText::Withheld,
        CATALOG_ROW_LIMIT + 1,
    )
    .acquire_prefix(CATALOG_ROW_LIMIT, |sql, limit| async move { reader.query(&sql, limit).await })
    .await?;
    let constraints = batch
        .rows
        .into_iter()
        .filter_map(|row| {
            // YSQL validation cannot establish PostgreSQL heap inheritance behavior.
            family_catalog::project_constraint_issue(&row.properties, culprit_core::ConstraintKind::Check, false)
        })
        .collect();
    Ok((constraints, !batch.complete))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    struct SettingsReader(Option<Result<Vec<Row>>>);

    #[async_trait::async_trait]
    impl QueryRead for SettingsReader {
        async fn query(&mut self, _: &str, _: usize) -> Result<Vec<Row>> {
            panic!("settings use a bound allowlist")
        }

        async fn query_array_rows(
            &mut self,
            sql: &str,
            values: culprit_pgwire_host::ArrayParameter,
            limit: usize,
        ) -> Result<Vec<Row>> {
            let read = culprit_yugabyte_knowledge::settings::READ;
            let culprit_pgwire_host::ArrayParameter::Text(names) = values else { panic!("expected text names") };
            assert!(names.iter().map(String::as_str).eq(read.names()));
            assert_eq!(sql, read.sql(CATALOG_ROW_LIMIT));
            assert_eq!(limit, CATALOG_ROW_LIMIT);
            self.0.take().expect("only one settings query")
        }
    }

    #[tokio::test]
    async fn settings_publish_only_observed_node_values_and_preserve_shutdown_failure() {
        use culprit_core::telemetry::CollectionStop;
        let row = Row::from_fields([
            ("name".into(), Some("max_connections".into())),
            ("setting".into(), Some("100".into())),
            ("boot_value".into(), None),
            ("unit".into(), None),
            ("source".into(), Some("configuration file".into())),
            ("context".into(), Some("postmaster".into())),
            ("pending_restart".into(), Some("f".into())),
        ]);
        let mut reader = SettingsReader(Some(Ok(vec![row])));
        let no_node = settings(&mut reader, None).await.unwrap_err();
        assert_eq!(CollectionStop::from_error(&no_node), CollectionStop::SourceUnavailable);
        let node = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let values = settings(&mut reader, Some(node)).await.unwrap();
        assert_eq!(values.len(), 1);
        assert_eq!(values[0].value, "100");
        assert_eq!(values[0].default_value, None);
        assert_eq!(values[0].scope, "node");
        let mut reader = SettingsReader(Some(Err(CollectionStop::CancellationUnconfirmed.error())));
        let failure = settings(&mut reader, Some(node)).await.unwrap_err();
        assert_eq!(CollectionStop::from_error(&failure), CollectionStop::CancellationUnconfirmed);
    }

    struct ConstraintReader(Vec<Row>);

    #[async_trait::async_trait]
    impl QueryRead for ConstraintReader {
        async fn query(&mut self, sql: &str, row_limit: usize) -> Result<Vec<Row>> {
            assert!(sql.ends_with(&format!("LIMIT {}", CATALOG_ROW_LIMIT + 1)));
            assert_eq!(row_limit, CATALOG_ROW_LIMIT + 1);
            Ok(std::mem::take(&mut self.0))
        }
    }

    #[tokio::test]
    async fn constraints_distinguish_an_exact_limit_from_a_truncated_prefix() {
        let constraint = Row::from_fields([
            ("native_id".into(), Some("42".into())),
            (
                "native_values".into(),
                Some(
                    json!({"name":"positive_amount","schema_name":"shop","table_name":"orders",
                           "constraint_type":"c","validated":false,"inheritance_child":true})
                    .to_string(),
                ),
            ),
            ("definition".into(), None),
            ("has_definition".into(), Some("t".into())),
        ]);
        for extra_row in [false, true] {
            let mut rows = vec![constraint.clone(); CATALOG_ROW_LIMIT];
            if extra_row {
                // The sentinel proves truncation and never enters the decoder.
                rows.push(Row::from_fields([]));
            }
            let (issues, truncated) = constraints(&mut ConstraintReader(rows), 150_002).await.unwrap();
            assert_eq!(truncated, extra_row);
            assert_eq!(issues.len(), CATALOG_ROW_LIMIT);
            assert!(issues.iter().all(|issue| !issue.inheritance_child));
        }
    }
}
