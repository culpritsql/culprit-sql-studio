//! Allowlisted catalog data and queries for a database-qualified native read.

use culprit_model::{Counter, EngineOwners};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{
    label,
    reads::{Flavor, ScanRow},
};

pub mod archive;
mod changes;
mod index_pages;
mod innodb_dictionary;
mod innodb_filename;
mod projection;
mod retained;
pub use changes::{
    CatalogChange, CatalogChangeKind, RECORDED_MAX_ROWS, RECORDED_ROUTINES_SQL, RECORDED_SETTINGS_SQL,
    RECORDED_TABLES_SQL, RECORDED_TRIGGERS_SQL, decode_routine_change, decode_setting_change, decode_table_change,
    decode_trigger_change,
};
pub use index_pages::IndexPages;
pub use innodb_dictionary::{InnoDbDictionary, InnoDbLeaf};
pub use innodb_filename::innodb_schema_path;
pub use projection::{apply_mixed_collations, delete_rule, index_key_part};
pub use retained::RetainedCatalogRow;

pub const TABLE_IO_SUMMARY_SQL: &str =
    "SELECT OBJECT_NAME AS name, COUNT_INSERT AS inserts, COUNT_UPDATE AS updates, COUNT_DELETE AS deletes
       FROM performance_schema.table_io_waits_summary_by_table WHERE OBJECT_SCHEMA = CAST(? AS BINARY)";

pub const TABLE_FULL_SCAN_SQL: &str =
    "SELECT OBJECT_NAME AS name, COUNT_READ AS read_rows FROM performance_schema.table_io_waits_summary_by_index_usage
      WHERE OBJECT_SCHEMA = CAST(? AS BINARY) AND INDEX_NAME IS NULL";

pub const INDEX_USAGE_SQL: &str = "SELECT i.OBJECT_NAME AS t, i.INDEX_NAME AS i, i.COUNT_FETCH AS read_count,
            t.COUNT_INSERT + t.COUNT_UPDATE + t.COUNT_DELETE AS write_count
       FROM performance_schema.table_io_waits_summary_by_index_usage i
       LEFT JOIN performance_schema.table_io_waits_summary_by_table t
         ON t.OBJECT_TYPE = i.OBJECT_TYPE AND t.OBJECT_SCHEMA = CAST(i.OBJECT_SCHEMA AS BINARY)
        AND t.OBJECT_NAME = CAST(i.OBJECT_NAME AS BINARY)
      WHERE i.OBJECT_SCHEMA = CAST(? AS BINARY) AND i.INDEX_NAME IS NOT NULL";

pub const USERSTAT_TABLE_SQL: &str = "SELECT TABLE_NAME AS t, ROWS_CHANGED AS changed FROM information_schema.TABLE_STATISTICS WHERE TABLE_SCHEMA = CAST(? AS BINARY)";

pub const USERSTAT_INDEX_SQL: &str = "SELECT TABLE_NAME AS t, INDEX_NAME AS i, ROWS_READ AS rows_read FROM information_schema.INDEX_STATISTICS WHERE TABLE_SCHEMA = CAST(? AS BINARY)";

pub const WARNING_COUNT_SQL: &str = "SELECT @@warning_count AS warnings";
pub const INNODB_PAGE_SIZE_SQL: &str = "SELECT @@innodb_page_size AS page";

pub const UNTRACKED_STATEMENTS_SQL: &str = "SELECT COUNT_STAR AS calls, SUM_TIMER_WAIT / 1000000000 AS total_ms
       FROM performance_schema.events_statements_summary_by_digest WHERE DIGEST IS NULL";

pub const STATEMENT_STATUS_CONSUMERS_SQL: &str =
    "SELECT NAME AS name, ENABLED AS enabled FROM performance_schema.setup_consumers
      WHERE NAME IN ('statements_digest', 'events_statements_current', 'global_instrumentation')";

pub fn innodb_leaves_query(limit: usize) -> String {
    format!("{INNODB_LEAVES} LIMIT {limit}")
}

pub fn innodb_dictionary_limited_query(flavor: Flavor, version: &str, limit: usize) -> String {
    format!("{} LIMIT {limit}", innodb_dictionary_query(flavor, version))
}

fn innodb_statistics_scope(key_count: usize) -> Option<String> {
    if key_count == 0 {
        return None;
    }
    let parameters = vec!["?"; key_count].join(", ");
    Some(format!("database_name = CAST(? AS BINARY) AND CAST(table_name AS BINARY) IN ({parameters})"))
}

/// Bind `(schema, key_0, ..., key_{n-1})`.
pub fn innodb_analyze_times_query(key_count: usize) -> Option<String> {
    let scope = innodb_statistics_scope(key_count)?;
    Some(format!(
        "SELECT table_name AS name, DATE_FORMAT(last_update, '%Y-%m-%dT%H:%i:%sZ') AS analyzed
                FROM mysql.innodb_table_stats WHERE {scope}"
    ))
}

/// Bind `(schema, key_0, ..., key_{n-1})`.
pub fn innodb_index_pages_query(key_count: usize) -> Option<String> {
    let scope = innodb_statistics_scope(key_count)?;
    Some(format!(
        "SELECT table_name AS t, index_name AS i, stat_value AS pages FROM mysql.innodb_index_stats
               WHERE {scope} AND stat_name = 'size'"
    ))
}

pub fn replica_status_sql(flavor: Flavor) -> &'static str {
    if flavor == Flavor::Mariadb { "SHOW ALL REPLICAS STATUS" } else { "SHOW REPLICA STATUS" }
}

pub fn legacy_replica_status_sql(flavor: Flavor) -> &'static str {
    if flavor == Flavor::Mariadb { "SHOW ALL SLAVES STATUS" } else { "SHOW SLAVE STATUS" }
}

pub fn index_definition_sql(
    db: &str,
    table: &str,
    name: &str,
    columns: &[String],
    primary: bool,
    unique: bool,
) -> String {
    let quoted =
        |ident: &str| culprit_mysql_portable::PROFILE.grammar().quote_strict(ident).unwrap_or_else(|_| "…".to_owned());
    if primary {
        format!("ALTER TABLE {}.{} ADD PRIMARY KEY ({})", quoted(db), quoted(table), columns.join(", "))
    } else {
        format!(
            "CREATE {}INDEX {} ON {}.{} ({})",
            if unique { "UNIQUE " } else { "" },
            quoted(name),
            quoted(db),
            quoted(table),
            columns.join(", ")
        )
    }
}

pub fn decode_untracked_statement_settings(row: &impl ScanRow) -> Vec<culprit_model::catalog::Setting> {
    let status = |name: &str, value: String| culprit_model::catalog::Setting {
        name: name.into(),
        value,
        default_value: None,
        scope: "status".into(),
    };
    vec![
        status("performance_schema.untracked_statements", row.string("calls")),
        status("performance_schema.untracked_ms", row.string("total_ms")),
    ]
}

pub fn decode_consumer_status_settings(rows: &[impl ScanRow]) -> Vec<culprit_model::catalog::Setting> {
    rows.iter()
        .map(|row| culprit_model::catalog::Setting {
            name: format!("performance_schema.consumer.{}", row.string("name")),
            value: row.string("enabled"),
            default_value: None,
            scope: "status".into(),
        })
        .collect()
}

/// Resolve one configured database to its catalog spelling under the server's identifier rules.
/// The scalar result refuses an ambiguous lookup before exact native joins use the selected identity.
pub const RESOLVE_SCHEMA: &str = "SELECT s.SCHEMA_NAME FROM information_schema.SCHEMATA s
    JOIN (SELECT CONVERT(? USING utf8mb4) AS name) requested ON
    CASE WHEN @@lower_case_table_names = 0 THEN CAST(s.SCHEMA_NAME AS BINARY) = CAST(requested.name AS BINARY)
         ELSE CAST(LOWER(s.SCHEMA_NAME) AS BINARY) = CAST(LOWER(requested.name) AS BINARY) END";

/// One storage declaration per table, independent of the number of physical leaves.
pub const TABLE_ENGINES: &str = "SELECT TABLE_NAME AS name, ENGINE AS engine
    FROM information_schema.TABLES WHERE TABLE_SCHEMA = CAST(? AS BINARY) AND TABLE_TYPE = 'BASE TABLE'";

/// The SQL catalog supplies the expected leaves and the server's case rules for schema/table names.
pub const INNODB_LEAVES: &str = "SELECT p.TABLE_NAME AS name, p.PARTITION_NAME AS part, p.SUBPARTITION_NAME AS subpart,
            CASE WHEN @@lower_case_table_names = 0 THEN p.TABLE_SCHEMA ELSE LOWER(p.TABLE_SCHEMA) END AS stats_schema,
            CASE WHEN @@lower_case_table_names = 0 THEN p.TABLE_NAME ELSE LOWER(p.TABLE_NAME) END AS native_table
       FROM information_schema.PARTITIONS p JOIN information_schema.TABLES t
         ON t.TABLE_SCHEMA = CAST(p.TABLE_SCHEMA AS BINARY) AND t.TABLE_NAME = CAST(p.TABLE_NAME AS BINARY)
      WHERE p.TABLE_SCHEMA = CAST(? AS BINARY) AND t.ENGINE = 'InnoDB'";

/// PROCESS grants access to the dictionary independently of individual table grants. Only names from
/// the selected native schema can cross this query. The server version selects the view, not the spelling.
pub fn innodb_dictionary_query(flavor: Flavor, version: &str) -> String {
    let view = if flavor == Flavor::Mysql && culprit_model::version_at_least(version, [8, 0, 0]) {
        "INNODB_TABLES"
    } else {
        "INNODB_SYS_TABLES"
    };
    format!(
        "SELECT NAME AS dictionary_name FROM information_schema.{view}
          WHERE LOCATE('/', NAME) > 0 AND SUBSTRING_INDEX(NAME, '/', 1) = CAST(? AS BINARY)"
    )
}

/// Storage evidence for the tables in one database catalog read. Native table names
/// can differ only by case. An ambiguous observation cannot prove a clustered key.
#[derive(Default)]
pub struct TableEngines {
    clustered_primary_by_table: std::collections::BTreeMap<String, bool>,
}

impl TableEngines {
    pub fn record(&mut self, table: &str, engine: &str) {
        let clustered = engine.eq_ignore_ascii_case("InnoDB");
        self.clustered_primary_by_table
            .entry(table.to_owned())
            .and_modify(|previous| *previous &= clustered)
            .or_insert(clustered);
    }

    pub fn is_clustered(&self, table: &str, primary_key: bool) -> bool {
        primary_key && self.clustered_primary_by_table.get(table) == Some(&true)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum Kind {
    Tables,
    Indexes,
    Columns,
    ForeignKeys,
    Checks,
    Objects,
    Triggers,
    Partitions,
    Statistics,
    Histograms,
    Sequences,
}
impl Kind {
    pub const fn source(self) -> &'static str {
        match self {
            Self::Tables | Self::Sequences => "information_schema.tables",
            Self::Indexes | Self::Statistics => "information_schema.statistics",
            Self::Columns => "information_schema.columns",
            Self::Histograms => "column-histogram-metadata",
            Self::ForeignKeys => "information_schema.key_column_usage",
            Self::Checks => "information_schema.table_constraints",
            Self::Objects => "information_schema.routines",
            Self::Triggers => "information_schema.triggers",
            Self::Partitions => "information_schema.partitions",
        }
    }
    pub fn query(self, flavor: Flavor, version: &str, limit: usize) -> String {
        let sql = match self {
            Self::Tables => tables_query(),
            Self::Histograms => histogram_query(flavor),
            Self::Columns => columns_query(false),
            Self::Indexes | Self::Statistics => indexes_query(flavor, version, false),
            Self::ForeignKeys => foreign_keys_query(),
            Self::Checks => "SELECT TABLE_NAME AS table_name, CONSTRAINT_NAME AS name
                FROM information_schema.TABLE_CONSTRAINTS WHERE CONSTRAINT_SCHEMA=CAST(? AS BINARY) AND CONSTRAINT_TYPE='CHECK'"
                .into(),
            Self::Objects => "SELECT ROUTINE_NAME AS name, ROUTINE_TYPE AS routine_type, DATA_TYPE AS data_type,
                SECURITY_TYPE AS security_type, IS_DETERMINISTIC AS is_deterministic, SQL_DATA_ACCESS AS sql_data_access
                FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA=CAST(? AS BINARY)"
                .into(),
            Self::Triggers => {
                "SELECT TRIGGER_NAME AS name, EVENT_OBJECT_TABLE AS table_name, EVENT_MANIPULATION AS event,
                ACTION_TIMING AS timing, CAST(ACTION_ORDER AS CHAR) AS action_order
                FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA=CAST(? AS BINARY)"
                    .into()
            }
            Self::Partitions => {
                "SELECT TABLE_NAME AS table_name, PARTITION_NAME AS name, SUBPARTITION_NAME AS subpartition_name,
                PARTITION_METHOD AS method, SUBPARTITION_METHOD AS subpartition_method,
                CAST(PARTITION_ORDINAL_POSITION AS CHAR) AS ordinal, TABLE_ROWS AS row_estimate,
                DATA_LENGTH AS data_bytes, INDEX_LENGTH AS index_bytes
                FROM information_schema.PARTITIONS WHERE TABLE_SCHEMA=CAST(? AS BINARY) AND PARTITION_NAME IS NOT NULL"
                    .into()
            }
            Self::Sequences => AUTO_INCREMENT_QUERY.into(),
        };
        format!("/* culprit */ {sql} LIMIT {limit}")
    }
}
pub fn tables_query() -> String {
    "SELECT t.TABLE_NAME AS name, t.TABLE_ROWS AS row_estimate, t.DATA_LENGTH AS data_bytes, t.INDEX_LENGTH AS index_bytes,
        t.ENGINE AS engine, t.TABLE_TYPE AS table_type,
        CAST(c.CONSTRAINT_NAME IS NOT NULL AS CHAR) AS has_pk
        FROM information_schema.TABLES t LEFT JOIN information_schema.TABLE_CONSTRAINTS c
          ON c.TABLE_SCHEMA=CAST(t.TABLE_SCHEMA AS BINARY) AND c.TABLE_NAME=CAST(t.TABLE_NAME AS BINARY)
         AND c.CONSTRAINT_TYPE='PRIMARY KEY'
        WHERE t.TABLE_SCHEMA=CAST(? AS BINARY) AND t.TABLE_TYPE='BASE TABLE'".into()
}
pub fn columns_query(defaults: bool) -> String {
    let default = if defaults { "COLUMN_DEFAULT" } else { "NULL" };
    format!(
        "SELECT TABLE_NAME AS table_name, COLUMN_NAME AS name, COLUMN_TYPE AS data_type,
        IS_NULLABLE AS nullable, {default} AS default_value, EXTRA AS extra,
        CAST(ORDINAL_POSITION AS CHAR) AS ordinal, COLLATION_NAME AS collation_name
        FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=CAST(? AS BINARY) ORDER BY TABLE_NAME, ORDINAL_POSITION"
    )
}
pub fn indexes_query(flavor: Flavor, version: &str, expressions: bool) -> String {
    let visible = match flavor {
        Flavor::Mysql if culprit_model::version_at_least(version, [8, 0, 0]) => "IS_VISIBLE",
        Flavor::Mariadb if culprit_model::version_at_least(version, [10, 6, 0]) => {
            "CASE WHEN IGNORED='YES' THEN 'NO' WHEN IGNORED='NO' THEN 'YES' ELSE NULL END"
        }
        _ => "NULL",
    };
    let expression = if expressions && flavor == Flavor::Mysql && culprit_model::version_at_least(version, [8, 0, 13]) {
        "EXPRESSION"
    } else {
        "NULL"
    };
    // Expression bodies are fetched separately by interactive scans, never in the metadata export.
    format!(
        "SELECT TABLE_NAME AS table_name, INDEX_NAME AS index_name, CAST(NON_UNIQUE AS CHAR) AS non_unique,
        CAST(SEQ_IN_INDEX AS CHAR) AS seq, COLUMN_NAME AS column_name, COLLATION AS collation,
        CAST(SUB_PART AS CHAR) AS sub_part, INDEX_TYPE AS index_type, {visible} AS visible,
        CARDINALITY AS cardinality, {expression} AS expression FROM information_schema.STATISTICS WHERE TABLE_SCHEMA=CAST(? AS BINARY)
        ORDER BY TABLE_NAME, INDEX_NAME, SEQ_IN_INDEX"
    )
}
pub fn foreign_keys_query() -> String {
    "SELECT k.CONSTRAINT_NAME AS name, k.TABLE_NAME AS table_name, k.COLUMN_NAME AS column_name,
        k.REFERENCED_TABLE_SCHEMA AS ref_schema, k.REFERENCED_TABLE_NAME AS ref_table,
        k.REFERENCED_COLUMN_NAME AS ref_column, rc.DELETE_RULE AS delete_rule, rc.UPDATE_RULE AS update_rule,
        CAST(k.ORDINAL_POSITION AS CHAR) AS ordinal
        FROM information_schema.KEY_COLUMN_USAGE k LEFT JOIN information_schema.REFERENTIAL_CONSTRAINTS rc
        ON rc.CONSTRAINT_SCHEMA=CAST(k.TABLE_SCHEMA AS BINARY) AND rc.TABLE_NAME=CAST(k.TABLE_NAME AS BINARY) AND rc.CONSTRAINT_NAME=k.CONSTRAINT_NAME
        WHERE k.TABLE_SCHEMA=CAST(? AS BINARY) AND k.REFERENCED_TABLE_NAME IS NOT NULL ORDER BY k.TABLE_NAME,k.CONSTRAINT_NAME,k.ORDINAL_POSITION".into()
}
pub const AUTO_INCREMENT_QUERY: &str = "SELECT CONCAT(t.TABLE_SCHEMA,'.',t.TABLE_NAME,'.',c.COLUMN_NAME) AS name,
    CONCAT(t.TABLE_SCHEMA,'.',t.TABLE_NAME) AS table_name, CAST(t.AUTO_INCREMENT AS CHAR) AS next_value,
    c.COLUMN_TYPE AS column_type, CAST(@@GLOBAL.auto_increment_increment AS CHAR) AS step
    FROM information_schema.TABLES t JOIN information_schema.COLUMNS c
    ON c.TABLE_SCHEMA=CAST(t.TABLE_SCHEMA AS BINARY) AND c.TABLE_NAME=CAST(t.TABLE_NAME AS BINARY)
    WHERE t.TABLE_SCHEMA=CAST(? AS BINARY) AND c.EXTRA LIKE '%auto_increment%' AND t.AUTO_INCREMENT IS NOT NULL";

pub fn histogram_query(flavor: Flavor) -> String {
    match flavor {
        Flavor::Mariadb=>"SELECT db_name AS schema_name,table_name,column_name,hist_type AS kind,NULL AS buckets FROM mysql.column_stats WHERE db_name=CAST(? AS BINARY)".into(),
        Flavor::Mysql=>"SELECT SCHEMA_NAME AS schema_name,TABLE_NAME AS table_name,COLUMN_NAME AS column_name,JSON_UNQUOTE(JSON_EXTRACT(HISTOGRAM,'$.\"histogram-type\"')) AS kind,JSON_LENGTH(JSON_EXTRACT(HISTOGRAM,'$.buckets')) AS buckets FROM information_schema.COLUMN_STATISTICS WHERE SCHEMA_NAME=CAST(? AS BINARY)".into(),
    }
}

/// The matching row kind carries native meaning. The capture scope supplies its observed database.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub enum CatalogRow {
    Table {
        name: String,
        engine: Option<String>,
        row_estimate: Option<Counter>,
        data_bytes: Option<Counter>,
        index_bytes: Option<Counter>,
        has_pk: Option<bool>,
    },
    Column {
        table: String,
        name: String,
        ordinal: u32,
        data_type: String,
        nullable: bool,
        extra: Option<String>,
        collation: Option<String>,
    },
    IndexColumn {
        table: String,
        index: String,
        ordinal: u32,
        column: Option<String>,
        descending: Option<bool>,
        unique: bool,
        visible: Option<bool>,
        prefix_length: Option<Counter>,
        cardinality: Option<Counter>,
        index_type: String,
    },
    ForeignKey {
        table: String,
        name: String,
        ordinal: u32,
        column: String,
        parent_schema: String,
        parent_table: String,
        parent_column: String,
        delete_rule: Option<String>,
        update_rule: Option<String>,
    },
    CheckConstraint {
        table: String,
        name: String,
    },
    Routine {
        name: String,
        routine_type: String,
        data_type: Option<String>,
        security_type: Option<String>,
        deterministic: Option<bool>,
        sql_data_access: Option<String>,
    },
    Trigger {
        table: String,
        name: String,
        event: String,
        timing: String,
        order: Option<u32>,
    },
    Partition {
        table: String,
        name: String,
        subpartition: Option<String>,
        method: Option<String>,
        subpartition_method: Option<String>,
        ordinal: u32,
        row_estimate: Option<Counter>,
        data_bytes: Option<Counter>,
        index_bytes: Option<Counter>,
    },
    Histogram {
        table: String,
        column: String,
        histogram_kind: Option<String>,
        buckets: Option<Counter>,
    },
    AutoIncrement {
        table: String,
        name: String,
        column_type: String,
        next_value: Counter,
        step: Counter,
    },
}

impl CatalogRow {
    pub fn valid_for(&self, kind: Kind) -> bool {
        match (kind, self) {
            (Kind::Tables, Self::Table { name, .. }) | (Kind::Objects, Self::Routine { name, .. }) => label(name),
            (Kind::Columns, Self::Column { table, name, ordinal, data_type, .. }) => {
                label(table) && label(name) && *ordinal > 0 && label(data_type)
            }
            (Kind::Indexes | Kind::Statistics, Self::IndexColumn { table, index, ordinal, column, index_type, .. }) => {
                label(table) && label(index) && *ordinal > 0 && column.as_deref().is_none_or(label) && label(index_type)
            }
            (
                Kind::ForeignKeys,
                Self::ForeignKey { table, name, ordinal, column, parent_schema, parent_table, parent_column, .. },
            ) => {
                [table, name, column, parent_schema, parent_table, parent_column].into_iter().all(|value| label(value))
                    && *ordinal > 0
            }
            (Kind::Checks, Self::CheckConstraint { table, name })
            | (Kind::Triggers, Self::Trigger { table, name, .. }) => label(table) && label(name),
            (Kind::Partitions, Self::Partition { table, name, subpartition, ordinal, .. }) => {
                label(table) && label(name) && subpartition.as_deref().is_none_or(label) && *ordinal > 0
            }
            (Kind::Histograms, Self::Histogram { table, column, .. }) => label(table) && label(column),
            (Kind::Sequences, Self::AutoIncrement { table, name, column_type, step, .. }) => {
                label(table) && label(name) && label(column_type) && step.get() > 0
            }
            _ => false,
        }
    }

    /// Public projections keep numeric metadata and normalized names. Native modules do not accept
    /// stored routine bodies, expression indexes, histogram bucket values or column defaults here.
    pub fn into_shared(mut self, mask_name: impl Fn(&str) -> String, redact_type: impl Fn(&str) -> String) -> Self {
        let mask = |value: &mut String| *value = mask_name(value);
        let mask_type = |value: &mut String| *value = redact_type(value);
        match &mut self {
            Self::Table { name, .. } => mask(name),
            Self::Column { table, name, data_type, .. } => {
                mask(table);
                mask(name);
                mask_type(data_type);
            }
            Self::IndexColumn { table, index, column, .. } => {
                mask(table);
                mask(index);
                if let Some(column) = column {
                    mask(column);
                }
            }
            Self::ForeignKey { table, name, column, parent_schema, parent_table, parent_column, .. } => {
                for part in [table, name, column, parent_schema, parent_table, parent_column] {
                    mask(part);
                }
            }
            Self::CheckConstraint { table, name } | Self::Trigger { table, name, .. } => {
                mask(table);
                mask(name);
            }
            Self::Routine { name, data_type, .. } => {
                mask(name);
                if let Some(data_type) = data_type {
                    mask_type(data_type);
                }
            }
            Self::Partition { table, name, subpartition, .. } => {
                mask(table);
                mask(name);
                if let Some(subpartition) = subpartition {
                    mask(subpartition);
                }
            }
            Self::Histogram { table, column, .. } => {
                mask(table);
                mask(column);
            }
            Self::AutoIncrement { table, name, column_type, .. } => {
                mask(table);
                mask(name);
                mask_type(column_type);
            }
        }
        self
    }
}

pub const EDITOR_CATALOG: culprit_protocol::editor::EditorCatalogQueries = culprit_protocol::editor::EditorCatalogQueries {
    columns: "/* culprit */ SELECT c.TABLE_SCHEMA, c.TABLE_NAME, t.TABLE_TYPE, c.COLUMN_NAME, c.COLUMN_TYPE
               FROM information_schema.COLUMNS c
               JOIN information_schema.TABLES t ON t.TABLE_SCHEMA = c.TABLE_SCHEMA AND t.TABLE_NAME = c.TABLE_NAME
              WHERE c.TABLE_SCHEMA = DATABASE()
              ORDER BY c.TABLE_SCHEMA, c.TABLE_NAME, c.ORDINAL_POSITION",
    databases: "/* culprit */ SELECT SCHEMA_NAME FROM information_schema.SCHEMATA
              WHERE SCHEMA_NAME NOT IN ('mysql', 'sys', 'performance_schema', 'information_schema') ORDER BY SCHEMA_NAME",
    supplemental: None,
};

#[cfg(test)]
mod table_engine_tests {
    use super::TableEngines;

    #[test]
    fn clustered_primary_requires_an_unambiguous_engine_for_the_actual_table() {
        let mut engines = TableEngines::default();
        engines.record("Orders", "InnoDB");
        engines.record("orders", "MyISAM");
        engines.record("Orders", "innodb");
        assert!(engines.is_clustered("Orders", true));
        assert!(!engines.is_clustered("orders", true));
        assert!(!engines.is_clustered("Orders", false));
        assert!(!engines.is_clustered("ORDERS", true));
        engines.record("Orders", "MyISAM");
        engines.record("Orders", "InnoDB");
        assert!(!engines.is_clustered("Orders", true));
    }
}
