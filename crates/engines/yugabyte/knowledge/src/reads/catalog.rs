use crate::catalog_scan;
use crate::{reads::probe::Probe, scan_sources as sources};
use culprit_model::catalog::{IndexStat, TableStat};
use culprit_model::{
    Bounded, Coverage, Result,
    catalog::{ColumnInfo, ConstraintIssue, ForeignKey, Setting},
};
use culprit_protocol::text_query::{QueryRead, query};

use crate::family::catalog::{self as family_catalog, CatalogRow, DefinitionKind, DefinitionRead, DefinitionText};

fn incomplete_catalog() -> culprit_model::Error {
    culprit_model::Error::invalid(culprit_model::t!("provider.yugabyte.error.incomplete_catalog"))
}

const CATALOG_ROW_LIMIT: usize = culprit_model::limits::MAX_RESULT_ROWS;

pub(crate) async fn tables(client: &mut impl QueryRead) -> Result<Vec<TableStat>> {
    query(client, &catalog_scan::tables_sql())
        .await?
        .iter()
        .map(|row| catalog_scan::table(row).map_err(|_| incomplete_catalog()))
        .collect()
}

pub async fn indexes(client: &mut impl QueryRead) -> Result<Vec<IndexStat>> {
    query(client, &catalog_scan::indexes_sql())
        .await?
        .iter()
        .map(|row| catalog_scan::index(row).map_err(|_| incomplete_catalog()))
        .collect()
}

pub(crate) async fn details(
    client: &mut impl QueryRead,
    tables: &mut [TableStat],
    indexes: &mut [IndexStat],
    coverage: &mut Coverage,
) -> catalog_scan::DocdbStorage {
    let props = query(client, &catalog_scan::properties_sql()).await;
    let properties = coverage.read_rows(&sources::STORAGE, props).unwrap_or_default();
    let sizes = query(client, &catalog_scan::sizes_sql()).await;
    let sizes = coverage.read_rows(&sources::SIZES, sizes).unwrap_or_default();
    catalog_scan::apply_storage(tables, indexes, &properties, &sizes)
}

pub(crate) async fn columns(reader: &mut impl QueryRead, probe: &Probe) -> Result<Bounded<ColumnInfo>> {
    DefinitionRead::new(DefinitionKind::Columns, probe.compatibility, DefinitionText::Observed)
        .acquire(|sql, limit| async move { reader.query(&sql, limit).await })
        .await?
        .read_as(family_catalog::project_columns)
}

pub(crate) async fn foreign_keys(reader: &mut impl QueryRead, probe: &Probe) -> Result<Bounded<ForeignKey>> {
    DefinitionRead::new(DefinitionKind::ForeignKeys, probe.compatibility, DefinitionText::Withheld)
        .acquire(|sql, limit| async move { reader.query(&sql, limit).await })
        .await?
        .read_as(family_catalog::project_foreign_keys)
}

pub(crate) async fn settings(client: &mut impl QueryRead, node: Option<&str>) -> Result<Vec<Setting>> {
    let node = node.ok_or_else(|| culprit_protocol::CollectionStop::SourceUnavailable.error())?;
    let rows = crate::settings::READ
        .acquire(CATALOG_ROW_LIMIT, |sql, names, limit| async move {
            let values =
                culprit_protocol::text_query::ArrayParameter::Text(names.into_iter().map(str::to_owned).collect());
            client.query_array_rows(&sql, values, limit).await
        })
        .await?;
    crate::settings::project_node(rows, node)
}

pub(crate) async fn constraints(reader: &mut impl QueryRead, compatibility: u32) -> Result<Bounded<ConstraintIssue>> {
    DefinitionRead::new(DefinitionKind::UnvalidatedConstraints, compatibility, DefinitionText::Withheld)
        .acquire(|sql, limit| async move { reader.query(&sql, limit).await })
        .await?
        .read_as(|rows| {
            // YSQL validation cannot establish PostgreSQL heap inheritance behavior.
            let issue = |row: CatalogRow| crate::catalog_scan::project_check_constraint(&row.properties);
            Ok(rows.into_iter().filter_map(issue).collect())
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_protocol::text_query::Row;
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
            values: culprit_protocol::text_query::ArrayParameter,
            limit: usize,
        ) -> Result<Vec<Row>> {
            let read = crate::settings::READ;
            let culprit_protocol::text_query::ArrayParameter::Text(names) = values else {
                panic!("expected text names")
            };
            assert!(names.iter().map(String::as_str).eq(read.names()));
            assert_eq!(sql, read.sql(CATALOG_ROW_LIMIT));
            assert_eq!(limit, CATALOG_ROW_LIMIT);
            self.0.take().expect("only one settings query")
        }
    }

    #[tokio::test]
    async fn settings_publish_only_observed_node_values_and_preserve_shutdown_failure() {
        use culprit_protocol::CollectionStop;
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
            assert!(sql.ends_with(&format!("ORDER BY k.conrelid,k.oid LIMIT {CATALOG_ROW_LIMIT}) native_catalog")));
            assert_eq!(row_limit, CATALOG_ROW_LIMIT, "one row more would end the connection");
            Ok(std::mem::take(&mut self.0))
        }
    }

    #[tokio::test]
    async fn constraints_that_were_cut_say_so() {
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
        for (sent, cut) in [(CATALOG_ROW_LIMIT - 1, false), (CATALOG_ROW_LIMIT, true)] {
            let rows = vec![constraint.clone(); sent];
            let (issues, more) = constraints(&mut ConstraintReader(rows), 150_002).await.unwrap().into_parts();
            assert_eq!((issues.len(), more), (CATALOG_ROW_LIMIT - 1, cut));
            assert!(issues.iter().all(|issue| !issue.inheritance_child));
        }
    }
}
