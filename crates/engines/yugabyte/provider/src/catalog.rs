use crate::read::{QueryRead, query};
use crate::{probe::Probe, sources};
use culprit_core::{ColumnInfo, ConstraintIssue, Coverage, ForeignKey, Result, Setting};
use culprit_model::catalog::{IndexStat, TableStat};
use culprit_yugabyte_knowledge::catalog_scan;

use culprit_pgwire_host::helpers::invalid;
use culprit_yugabyte_knowledge::family::catalog::{
    self as family_catalog, DefinitionKind, DefinitionRead, DefinitionText,
};

fn incomplete_catalog() -> culprit_core::Error {
    culprit_core::Error::invalid(culprit_core::t!("provider.yugabyte.error.incomplete_catalog"))
}

const CATALOG_ROW_LIMIT: usize = culprit_core::limits::MAX_RESULT_ROWS;

pub(crate) async fn tables(client: &mut impl QueryRead) -> Result<Vec<TableStat>> {
    query(client, &catalog_scan::tables_sql())
        .await?
        .iter()
        .map(|row| catalog_scan::table(row).map_err(|_| incomplete_catalog()))
        .collect()
}

pub(crate) async fn indexes(client: &mut impl QueryRead) -> Result<Vec<IndexStat>> {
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
    use crate::read::Row;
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
