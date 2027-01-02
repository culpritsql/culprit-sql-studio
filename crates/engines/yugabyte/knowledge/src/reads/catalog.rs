use crate::catalog_scan;
use crate::{reads::probe::Probe, scan_sources as sources};
use culprit_model::catalog::{IndexStat, TableStat};
use culprit_model::{
    Bounded, Coverage, Result, Source,
    catalog::{ColumnInfo, ConstraintIssue, ForeignKey, Setting},
    coverage::SourcePart,
};
use culprit_protocol::text_query::{QueryRead, Row, query};

use crate::family::catalog::{self as family_catalog, CatalogRow, DefinitionKind, DefinitionRead, DefinitionText};

fn incomplete_catalog() -> culprit_model::Error {
    culprit_model::Error::invalid(culprit_model::t!("provider.yugabyte.error.incomplete_catalog"))
}

const CATALOG_ROW_LIMIT: usize = culprit_model::limits::MAX_RESULT_ROWS;

/// The first rows of a list, and how many the database has. One row more than a session takes would end its connection.
pub struct FirstRows<T> {
    pub rows: Vec<T>,
    pub of: usize,
}

impl<T> FirstRows<T> {
    pub(crate) fn read(rows: Vec<Row>, decode: impl Fn(Row) -> Result<T>) -> Result<Self> {
        let all = rows.first().and_then(|row| row.string(catalog_scan::ALL_ROWS).parse().ok());
        Ok(Self { of: all.unwrap_or(rows.len()), rows: rows.into_iter().map(decode).collect::<Result<_>>()? })
    }

    pub(crate) fn is_cut(&self) -> bool {
        self.of > self.rows.len()
    }

    /// A row that is missing isn't gone, so the scan says how many it lacks. None if the read failed.
    pub(crate) fn told(list: Result<Self>, source: &Source, coverage: &mut Coverage) -> Option<Self> {
        let of = list.as_ref().map_or(0, |list| list.of);
        let list = Self { rows: coverage.read_rows(source, list.map(|list| list.rows))?, of };
        if list.is_cut() {
            coverage.lacks(source, list.rows.len(), SourcePart::FirstRows { of: Some(of as u64) });
        }
        Some(list)
    }

    pub(crate) fn kept(list: Result<Self>, source: &Source, coverage: &mut Coverage) -> Vec<T> {
        Self::told(list, source, coverage).map_or_else(Vec::new, |list| list.rows)
    }
}

pub(crate) async fn tables(client: &mut impl QueryRead) -> Result<FirstRows<TableStat>> {
    let rows = query(client, &catalog_scan::tables_sql(CATALOG_ROW_LIMIT)).await?;
    FirstRows::read(rows, |row| catalog_scan::table(&row).map_err(|_| incomplete_catalog()))
}

pub async fn indexes(client: &mut impl QueryRead) -> Result<FirstRows<IndexStat>> {
    let rows = query(client, &catalog_scan::indexes_sql(CATALOG_ROW_LIMIT)).await?;
    FirstRows::read(rows, |row| catalog_scan::index(&row).map_err(|_| incomplete_catalog()))
}

pub(crate) async fn details(
    client: &mut impl QueryRead,
    tables: &mut [TableStat],
    indexes: &mut [IndexStat],
    coverage: &mut Coverage,
) -> catalog_scan::DocdbStorage {
    let mut first = async |sql: String| query(client, &sql).await.and_then(|rows| FirstRows::read(rows, Ok));
    let properties = first(catalog_scan::properties_sql(CATALOG_ROW_LIMIT)).await;
    let properties = FirstRows::kept(properties, &sources::STORAGE, coverage);
    let sizes = first(catalog_scan::sizes_sql(CATALOG_ROW_LIMIT)).await;
    let sizes = FirstRows::kept(sizes, &sources::SIZES, coverage);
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
    let node = node.ok_or_else(|| crate::own_node::hidden().into_error())?;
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
    use culprit_model::SourceState;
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
        assert_eq!(no_node.diagnostic().unwrap().refusal, Some(crate::own_node::hidden()));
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

    struct ListReader(Vec<Row>);

    #[async_trait::async_trait]
    impl QueryRead for ListReader {
        async fn query(&mut self, sql: &str, row_limit: usize) -> Result<Vec<Row>> {
            assert!(sql.contains(&format!(" LIMIT {CATALOG_ROW_LIMIT}) kept")), "{sql}");
            assert_eq!(row_limit, CATALOG_ROW_LIMIT, "one row more would end the connection");
            Ok(std::mem::take(&mut self.0))
        }
    }

    /// A database with more tables than a session takes used to have none in the report.
    #[tokio::test]
    async fn a_list_of_tables_that_was_cut_is_told_with_how_many_there_are() {
        let table = |all: &str| {
            let fields = [("relation_oid", "1"), ("schema", "public"), ("name", "orders"), ("pk", "t"), ("kind", "r")];
            let fields = fields.into_iter().chain([(catalog_scan::ALL_ROWS, all)]);
            let said = fields.map(|(name, value)| (name.to_owned(), Some(value.to_owned())));
            Row::from_fields(said.chain(["rows", "parent"].map(|name| (name.to_owned(), None))))
        };
        for (all, state) in [("1", SourceState::Collected), ("12345", SourceState::Partial)] {
            let mut coverage = Coverage::default();
            let list = tables(&mut ListReader(vec![table(all)])).await;
            assert_eq!(FirstRows::kept(list, &sources::TABLES, &mut coverage).len(), 1);
            let outcomes = coverage.outcomes();
            let [outcome] = &outcomes[..] else { panic!("{outcomes:?}") };
            assert_eq!((outcome.source.as_str(), outcome.state), (sources::TABLES.name, state));
            assert_eq!(outcome.reason_text().is_some_and(|reason| reason.contains("12,345")), all == "12345");
        }
    }

    struct ConstraintReader(Vec<Row>);

    #[async_trait::async_trait]
    impl QueryRead for ConstraintReader {
        async fn query(&mut self, sql: &str, row_limit: usize) -> Result<Vec<Row>> {
            assert!(sql.ends_with(&format!(",k.conrelid,k.oid LIMIT {CATALOG_ROW_LIMIT}) native_catalog")));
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
