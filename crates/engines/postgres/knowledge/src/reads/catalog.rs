//! Tables, indexes, columns, foreign keys and configuration. No workload planning or scan orchestration.
use crate::probe::Probe;
use culprit_model::catalog::{IndexStat, TableStat};
use culprit_model::{
    Bounded, Error, Result,
    catalog::{ColumnInfo, ForeignKey, Setting},
    coverage::SourcePart,
    error_detail::CollectionStop,
    limits::MAX_RESULT_ROWS,
};
use culprit_protocol::text_query::{QueryRead, Row, query, query_one};

use crate::family::catalog::{self as family_catalog, DefinitionKind, DefinitionRead, DefinitionText};

/// The tables or indexes of a scan.
pub struct Listed<T> {
    pub rows: Vec<T>,
    /// Why their sizes are only the page counts of the last VACUUM or ANALYZE, where they are. Reading an exact size takes a
    /// lock on the table, which another session can hold up.
    pub estimated: Option<Error>,
    /// Set if the database has more of them than a session takes.
    pub lacks: Option<SourcePart>,
}

/// Below this the rows are wider than any that a server has for a table.
const FEWEST_ROWS: usize = 1_000;

/// A row about a table has up to a kilobyte, so a session can have room for fewer of them than it takes rows. Then the list
/// gets shorter, because otherwise all of it would be lost.
async fn first_rows(client: &mut impl QueryRead, list: impl Fn(usize) -> String) -> Result<Vec<Row>> {
    let mut rows = MAX_RESULT_ROWS;
    loop {
        match query(client, &list(rows)).await {
            Err(error) if CollectionStop::from_error(&error) == CollectionStop::ByteLimit && rows > FEWEST_ROWS => {
                rows /= 2
            }
            read => return read,
        }
    }
}

pub async fn tables(client: &mut impl QueryRead, version_num: u32) -> Result<Listed<TableStat>> {
    use crate::catalog_scan::{SizeRead, Which, lacks, table_query};
    let list = |sizes| move |rows| table_query(version_num, sizes, Which::First(rows));
    let (rows, estimated) = match first_rows(client, list(SizeRead::Physical)).await {
        Ok(rows) => (rows, None),
        Err(error) if error.code == culprit_model::ErrorCode::Timeout => {
            (first_rows(client, list(SizeRead::CatalogEstimate)).await?, Some(error))
        }
        Err(error) => return Err(error),
    };
    let lacks = lacks(&rows);
    let rows = rows
        .iter()
        .map(|row| crate::reads::native::relations::table(row, &row.string("database_oid")))
        .map(|result| result.map(|table| crate::reads::native::relations::project(&table)))
        .collect::<Result<_>>()?;
    Ok(Listed { rows, estimated, lacks })
}

pub async fn indexes(client: &mut impl QueryRead, probe: &Probe) -> Result<Listed<IndexStat>> {
    use crate::catalog_scan::{Which, index_query};
    let rows = first_rows(client, |rows| index_query(probe.version_num, true, Which::First(rows))).await?;
    let lacks = crate::catalog_scan::lacks(&rows);
    let mut indexes = rows
        .into_iter()
        .map(|row| crate::reads::native::indexes::decode(row, None, probe.owner.grammar()))
        .map(|result| result.map(|reading| reading.portable))
        .collect::<Result<Vec<_>>>()?;

    let sizes = match query(client, &crate::catalog_scan::index_sizes_sql()).await {
        Ok(sizes) => sizes,
        Err(error) => return Ok(Listed { rows: indexes, estimated: Some(error), lacks }),
    };
    for row in sizes {
        let (schema, name) = (row.string("schema_name"), row.string("index_name"));
        if let Some(index) = indexes.iter_mut().find(|i| i.schema == schema && i.name == name) {
            index.size_bytes = row.number("bytes").or(index.size_bytes);
        }
    }
    Ok(Listed { rows: indexes, estimated: None, lacks })
}

pub async fn columns(client: &mut impl QueryRead, version: u32) -> Result<Bounded<ColumnInfo>> {
    DefinitionRead::new(DefinitionKind::Columns, version, DefinitionText::Observed)
        .acquire(|sql, limit| async move { client.query(&sql, limit).await })
        .await?
        .read_as(family_catalog::project_columns)
}

pub async fn foreign_keys(client: &mut impl QueryRead) -> Result<Bounded<ForeignKey>> {
    DefinitionRead::new(DefinitionKind::ForeignKeys, 110_000, DefinitionText::Withheld)
        .acquire(|sql, limit| async move { client.query(&sql, limit).await })
        .await?
        .read_as(family_catalog::project_foreign_keys)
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

    /// The bytes of a session are full before its rows, so the list gets half as long until it fits. Another failure is one.
    #[tokio::test]
    async fn a_list_that_is_too_wide_for_a_session_gets_shorter() {
        let stopped = |stop: CollectionStop| Err(stop.error());
        let limits = |calls: &[String]| {
            let limit = |sql: &String| sql.split_once(",k.oid DESC LIMIT ")?.1.split(')').next()?.parse().ok();
            calls.iter().map(limit).collect::<Option<Vec<usize>>>().unwrap()
        };
        for (replies, asked, error) in [
            (vec![Ok(vec![])], vec![10_000], None),
            (vec![stopped(CollectionStop::ByteLimit), Ok(vec![])], vec![10_000, 5_000], None),
            (vec![stopped(CollectionStop::SourceUnavailable)], vec![10_000], Some(CollectionStop::SourceUnavailable)),
            (
                (0..5).map(|_| stopped(CollectionStop::ByteLimit)).collect(),
                vec![10_000, 5_000, 2_500, 1_250, 625],
                Some(CollectionStop::ByteLimit),
            ),
        ] {
            let mut reader =
                culprit_protocol::text_query::scripted::Reader { replies: replies.into(), ..Default::default() };
            let read = tables(&mut reader, 180_000).await;
            assert_eq!(read.err().map(|error| CollectionStop::from_error(&error)), error);
            assert_eq!(limits(&reader.calls), asked);
        }
    }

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
        let Listed { rows: indexes, estimated, lacks } = indexes(&mut reader, &probe).await.unwrap();
        assert!(estimated.is_none() && lacks.is_none());
        let sizes = indexes.iter().map(|index| index.size_bytes).collect::<Vec<_>>();
        assert_eq!(sizes, [Some(8_192.0), Some(8_192.0), Some(40_960.0)]);
    }

    struct CatalogSession(Result<Vec<Row>>);

    #[async_trait::async_trait]
    impl QueryRead for CatalogSession {
        async fn query(&mut self, sql: &str, limit: usize) -> Result<Vec<Row>> {
            assert!(sql.contains("pg_catalog.pg_get_expr(d.adbin,d.adrelid)"));
            assert!(sql.ends_with(",a.attrelid,a.attnum LIMIT 10000) native_catalog"));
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
        let list = columns(&mut CatalogSession(Ok(vec![row.clone()])), 160_000).await.unwrap();
        let (list, more) = list.into_parts();
        assert!(!more);
        assert_eq!(list[0].default.as_deref(), Some("'local default'::text"));
        assert!(!list[0].nullable);

        let error = columns(&mut CatalogSession(Err(CollectionStop::CancellationUnconfirmed.error())), 160_000)
            .await
            .unwrap_err();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed);
    }
}
