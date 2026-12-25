//! Tables, indexes, columns, foreign keys and configuration. No workload planning or scan orchestration.
use crate::probe::Probe;
use culprit_model::catalog::{IndexStat, TableStat};
use culprit_model::{
    Error, Result,
    catalog::{ColumnInfo, ForeignKey, Setting},
};
use culprit_protocol::text_query::QueryRead;
use culprit_protocol::text_query::{query, query_one};

use crate::family::catalog::{self as family_catalog, DefinitionKind, DefinitionRead, DefinitionText};
use crate::family::row_helpers::invalid;

/// The rows, and why their sizes are only the page counts of the last VACUUM or ANALYZE, where they are. Reading an exact
/// size takes a lock on the table, which another session can hold up.
pub type Sized<T> = (Vec<T>, Option<Error>);

pub async fn tables(client: &mut impl QueryRead, version_num: u32) -> Result<Sized<TableStat>> {
    use crate::catalog_scan::{SizeRead, table_query};
    let (rows, estimated) = match query(client, &table_query(version_num, SizeRead::Physical, None)).await {
        Ok(rows) => (rows, None),
        Err(error) if error.code == culprit_model::ErrorCode::Timeout => {
            (query(client, &table_query(version_num, SizeRead::CatalogEstimate, None)).await?, Some(error))
        }
        Err(error) => return Err(error),
    };
    let tables = rows
        .iter()
        .map(|row| crate::reads::native::relations::table(row, &row.string("database_oid")))
        .map(|result| result.map(|table| crate::reads::native::relations::project(&table)))
        .collect::<Result<_>>()?;
    Ok((tables, estimated))
}

pub async fn indexes(client: &mut impl QueryRead, probe: &Probe) -> Result<Sized<IndexStat>> {
    let sql = crate::catalog_scan::index_query(probe.version_num, probe.timescale_version.is_some(), true, None);
    let rows = query(client, &sql).await?;
    let mut indexes = rows
        .into_iter()
        .map(|row| crate::reads::native::indexes::decode(row, None, probe.owner.grammar()))
        .map(|result| result.map(|reading| reading.portable))
        .collect::<Result<Vec<_>>>()?;

    let sizes = match query(client, crate::catalog_scan::INDEX_SIZES_SQL).await {
        Ok(sizes) => sizes,
        Err(error) => return Ok((indexes, Some(error))),
    };
    for row in sizes {
        let (schema, name) = (row.string("schema_name"), row.string("index_name"));
        if let Some(index) = indexes.iter_mut().find(|i| i.schema == schema && i.name == name) {
            index.size_bytes = row.number("bytes").or(index.size_bytes);
        }
    }
    Ok((indexes, None))
}

pub async fn columns(client: &mut impl QueryRead, version: u32) -> Result<Vec<ColumnInfo>> {
    DefinitionRead::new(DefinitionKind::Columns, version, DefinitionText::Observed, 100_001)
        .acquire(|sql, limit| async move { client.query(&sql, limit).await })
        .await?
        .into_iter()
        .map(|row| family_catalog::project_column(&row.properties, row.definition).ok_or_else(invalid))
        .collect()
}

pub async fn foreign_keys(client: &mut impl QueryRead) -> Result<Vec<ForeignKey>> {
    DefinitionRead::new(DefinitionKind::ForeignKeys, 110_000, DefinitionText::Withheld, 100_001)
        .acquire(|sql, limit| async move { client.query(&sql, limit).await })
        .await?
        .into_iter()
        .map(|row| family_catalog::project_foreign_key(&row.properties).ok_or_else(invalid))
        .collect()
}

pub async fn settings(
    client: &mut impl QueryRead,
    host: &str,
    port: u16,
) -> Result<crate::reads::native::settings::CollectedSettings> {
    let mut collected = crate::reads::native::settings::scan(client, host, port).await?;
    if collected.failure.is_some() {
        return Ok(collected);
    }
    match query_one(client, crate::probe::DATABASE_FROZEN_XID_AGE_SQL).await {
        Ok(Some(row)) => collected.values.push(Setting {
            name: crate::settings::DATABASE_FROZEN_XID_AGE.into(),
            value: row.string("age"),
            default_value: None,
            scope: "database".into(),
        }),
        Ok(None) => {}
        Err(error) => collected.failure = Some(error),
    }
    Ok(collected)
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_protocol::CollectionStop;
    use culprit_protocol::text_query::Row;

    /// Two schemas can each have an index with the same name.
    #[tokio::test]
    async fn an_exact_size_belongs_to_the_index_with_that_schema_and_name() {
        let probe = crate::probe::decode_probe(&Row::from_fields([]), "", crate::reads::fixture_owner()).probe;
        let row = |fields: &[(&str, &str)]| {
            Row::from_fields(fields.iter().map(|(name, value)| ((*name).into(), Some((*value).into()))))
        };
        let index = |oid: &str, schema: &str, name: &str| {
            let names = [("schema_name", schema), ("table_name", "orders"), ("index_name", name)];
            let facts = [("index_oid", oid), ("table_oid", "7"), ("has_predicate", "f"), ("estimated_bytes", "8192")];
            row(&[&names[..], &facts[..]].concat())
        };
        let size = |schema: &str, name: &str, bytes: &str| {
            row(&[("schema_name", schema), ("index_name", name), ("bytes", bytes)])
        };
        let replies = [
            Ok(vec![index("1", "archive", "by_day"), index("2", "shop", "by_id"), index("3", "shop", "by_day")]),
            Ok(vec![size("shop", "by_day", "40960"), size("shop", "dropped_since", "1")]),
        ];
        let mut reader =
            culprit_protocol::text_query::scripted::Reader { replies: replies.into(), ..Default::default() };
        let (indexes, estimated) = indexes(&mut reader, &probe).await.unwrap();
        assert!(estimated.is_none());
        let sizes = indexes.iter().map(|index| index.size_bytes).collect::<Vec<_>>();
        assert_eq!(sizes, [Some(8_192.0), Some(8_192.0), Some(40_960.0)]);
    }

    struct CatalogSession(Result<Vec<Row>>);

    #[async_trait::async_trait]
    impl QueryRead for CatalogSession {
        async fn query(&mut self, sql: &str, limit: usize) -> Result<Vec<Row>> {
            assert!(sql.contains("pg_catalog.pg_get_expr(d.adbin,d.adrelid)"));
            assert!(sql.ends_with("LIMIT 100000"));
            assert_eq!(limit, culprit_model::limits::MAX_RESULT_ROWS);
            std::mem::replace(&mut self.0, Err(CollectionStop::InvalidPage.error()))
        }
    }

    #[tokio::test]
    async fn live_columns_keep_private_defaults_and_propagate_native_shutdown() {
        let row = Row::from_fields([
            ("native_id".into(), Some("42:1".into())),
            ("native_values".into(), Some(
                r#"{"ordinal":"1","schema_name":"public","table_name":"items","column_name":"id","data_type":"text","nullable":false}"#.into()
            )),
            ("has_definition".into(), Some("t".into())),
            ("definition".into(), Some("'local default'::text".into())),
        ]);
        let list = columns(&mut CatalogSession(Ok(vec![row])), 160_000).await.unwrap();
        assert_eq!(list[0].default.as_deref(), Some("'local default'::text"));
        assert!(!list[0].nullable);

        let error = columns(&mut CatalogSession(Err(CollectionStop::CancellationUnconfirmed.error())), 160_000)
            .await
            .unwrap_err();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed);
    }
}
