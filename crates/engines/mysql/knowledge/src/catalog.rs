//! Allowlisted catalog data and queries for a database-qualified native read.

use culprit_model::{Counter, EngineOwners};
use culprit_protocol::synthesis_catalog::SavedObject;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{
    label,
    reads::{Flavor, ScanRow, session::Value},
};

pub mod archive;
mod changes;
mod held;
mod index_pages;
mod index_parts;
mod innodb_dictionary;
mod innodb_filename;
mod projection;
mod retained;
pub use changes::{
    CatalogChange, CatalogChangeKind, RECORDED_MAX_CHANGES, RECORDED_ROUTINES_SQL, RECORDED_SETTINGS_SQL,
    RECORDED_TABLES_SQL, RECORDED_TRIGGERS_SQL, SERVER_SETS_SQL, ServerSet, ServerSets, decode_routine_change,
    decode_setting_change, decode_table_change, decode_trigger_change, is_unsure, unknown_settings_reason,
    unknown_settings_title,
};
pub use held::HeldTables;
pub(crate) use held::NO_TABLE;
pub use index_pages::IndexPages;
pub use index_parts::IndexPart;
pub use innodb_dictionary::{InnoDbDictionary, InnoDbLeaf};
pub use innodb_filename::innodb_schema_path;
pub use projection::{apply_mixed_collations, default_sql, delete_rule, index_key_part};

/// What another view says about the tables of the schema, by their exact name.
///
/// A join of two views by the exact name uses no key. The server compares each table with all others, and with 2,000 tables
/// MySQL 8.4 needed 5 s of CPU to list them instead of 0.04. MariaDB also opens the tables of all other schemas for it.
/// `DISTINCT` keeps the server from turning this list back into such a join.
macro_rules! tables_in {
    ($view:literal, $schema:literal, $columns:literal, $condition:literal) => {
        concat!(
            "(SELECT DISTINCT CAST(TABLE_NAME AS BINARY) AS exact_name",
            $columns,
            " FROM information_schema.",
            $view,
            " WHERE ",
            $schema,
            " = CAST(? AS BINARY) AND ",
            $condition,
            ")"
        )
    };
}

/// MariaDB opens each table for its row in these views, and another session can have one locked for as long as a change of
/// it takes. Without this the statement waits for that table until its own time limit, and the list loses all others. With
/// it the server says at once what it couldn't open and goes on. It has a warning for each time that it found one locked.
const WITHOUT_WAITING: &str = "SET STATEMENT lock_wait_timeout = 0, max_error_count = 2000 FOR ";

/// The warnings about the statement before, on the same connection. As many as `WITHOUT_WAITING` lets the server keep.
pub(crate) const MOST_WARNINGS: usize = 2_000;
pub(crate) const WARNINGS_SQL: &str = "/* culprit */ SHOW WARNINGS LIMIT 2000";

/// Each `?` of a statement about the catalog is the schema.
pub fn schema_parameters(sql: &str, schema: &str) -> Vec<Value> {
    vec![Value::from(schema); sql.matches('?').count()]
}

/// The names of all tables and views of the schema. What kind of table a name belongs to stays out of it, because an older
/// server opens each table to say that.
pub(crate) const TABLE_NAMES: &str = "SELECT TABLE_NAME AS name FROM information_schema.TABLES
    WHERE TABLE_SCHEMA=CAST(? AS BINARY) ORDER BY CAST(TABLE_NAME AS BINARY)";

/// Which tables of the schema a part of a list is about, by their exact names. MariaDB opens each table for its row, but it
/// looks at a condition on the name alone before that.
#[derive(Clone, Copy)]
pub(crate) enum OfTables<'a> {
    Every,
    /// These two and all between them.
    Between(&'a str, &'a str),
    /// One bound value has all names, so that the statement is the same for any number of them.
    These(&'a [String]),
}

impl OfTables<'_> {
    fn condition(self) -> &'static str {
        match self {
            Self::Every => "",
            Self::Between(..) => " AND CAST(TABLE_NAME AS BINARY) BETWEEN CAST(? AS BINARY) AND CAST(? AS BINARY)",
            Self::These(_) => " AND LOCATE(CONCAT(',', HEX(TABLE_NAME), ','), ?) > 0",
        }
    }

    fn values(self) -> Vec<Value> {
        match self {
            Self::Every => vec![],
            Self::Between(first, last) => [first, last].map(Value::from).into(),
            Self::These(names) => {
                let hex = |name: &String| name.bytes().map(|byte| format!("{byte:02X}")).collect::<String>();
                vec![Value::from(format!(",{},", names.iter().map(hex).collect::<Vec<_>>().join(",")))]
            }
        }
    }

    /// The part of a statement about the whole schema that is about these tables, and its bound values.
    pub(crate) fn part_of(self, every: &str, schema: &str) -> (String, Vec<Value>) {
        const SCHEMA: &str = "CAST(? AS BINARY)";
        let of_schema = || std::iter::once(Value::from(schema)).chain(self.values());
        let parameters = every.matches(SCHEMA).flat_map(|_| of_schema()).collect();
        (every.replace(SCHEMA, &format!("{SCHEMA}{}", self.condition())), parameters)
    }
}

/// The table that a saved row is about. The row of a table itself has only a name.
pub(crate) fn listed_table<'a>(row: SavedObject<'a>) -> Option<&'a str> {
    let properties = row.properties?;
    properties.get("table_name").or_else(|| properties.get("name")).map(String::as_str)
}

pub const TABLE_IO_SUMMARY_SQL: &str =
    "SELECT OBJECT_NAME AS name, COUNT_INSERT AS inserts, COUNT_UPDATE AS updates, COUNT_DELETE AS deletes
       FROM performance_schema.table_io_waits_summary_by_table WHERE OBJECT_SCHEMA = CAST(? AS BINARY)";

pub const TABLE_FULL_SCAN_SQL: &str =
    "SELECT OBJECT_NAME AS name, COUNT_READ AS read_rows FROM performance_schema.table_io_waits_summary_by_index_usage
      WHERE OBJECT_SCHEMA = CAST(? AS BINARY) AND INDEX_NAME IS NULL";

/// The writes of a table come from `TABLE_IO_SUMMARY_SQL`. The server can't join the two well. By the exact name it compares
/// each index with every table. By its key, which ignores case and accents, it finds only one of `Users` and `users`.
pub const INDEX_USAGE_SQL: &str = "SELECT OBJECT_NAME AS t, INDEX_NAME AS i, COUNT_FETCH AS read_count
       FROM performance_schema.table_io_waits_summary_by_index_usage
      WHERE OBJECT_SCHEMA = CAST(? AS BINARY) AND INDEX_NAME IS NOT NULL";

pub const USERSTAT_TABLE_SQL: &str = "SELECT TABLE_NAME AS t, ROWS_CHANGED AS changed FROM information_schema.TABLE_STATISTICS WHERE TABLE_SCHEMA = CAST(? AS BINARY)";

pub const USERSTAT_INDEX_SQL: &str = "SELECT TABLE_NAME AS t, INDEX_NAME AS i, ROWS_READ AS rows_read FROM information_schema.INDEX_STATISTICS WHERE TABLE_SCHEMA = CAST(? AS BINARY)";

pub const WARNING_COUNT_SQL: &str = "SELECT @@warning_count AS warnings";
pub const INNODB_PAGE_SIZE_SQL: &str = "SELECT @@innodb_page_size AS page";

pub const UNTRACKED_STATEMENTS_SQL: &str = "SELECT COUNT_STAR AS calls, SUM_TIMER_WAIT AS total_ps
       FROM performance_schema.events_statements_summary_by_digest WHERE DIGEST IS NULL";

pub const STATEMENT_STATUS_CONSUMERS_SQL: &str =
    "SELECT NAME AS name, ENABLED AS enabled FROM performance_schema.setup_consumers
      WHERE NAME IN ('statements_digest', 'events_statements_current', 'global_instrumentation',
                     'thread_instrumentation', 'events_statements_cpu')";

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

pub fn decode_consumer_status_settings(rows: &[impl ScanRow]) -> Vec<culprit_model::catalog::Setting> {
    rows.iter()
        .filter(|row| {
            matches!(
                row.string("name").as_str(),
                "statements_digest" | "events_statements_current" | "global_instrumentation"
            )
        })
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
///
/// `LOWER()` folds a letter by the table of its collation. This one has the same table as the catalog. With the usual one a
/// name like `ẞ` wasn't found, because it became `ß` here and not in the catalog.
pub const RESOLVE_SCHEMA: &str = "SELECT s.SCHEMA_NAME FROM information_schema.SCHEMATA s
    JOIN (SELECT CONVERT(? USING utf8mb4) COLLATE utf8mb4_general_ci AS name) requested ON
    CASE WHEN @@lower_case_table_names = 0 THEN CAST(s.SCHEMA_NAME AS BINARY) = CAST(requested.name AS BINARY)
         ELSE CAST(LOWER(s.SCHEMA_NAME) AS BINARY) = CAST(LOWER(requested.name) AS BINARY) END";

/// One storage declaration per table, independent of the number of physical leaves.
pub const TABLE_ENGINES: &str = "SELECT TABLE_NAME AS name, ENGINE AS engine
    FROM information_schema.TABLES WHERE TABLE_SCHEMA = CAST(? AS BINARY) AND TABLE_TYPE = 'BASE TABLE'";

/// The SQL catalog supplies the expected leaves and the server's case rules for schema/table names.
pub const INNODB_LEAVES: &str = concat!(
    "SELECT p.TABLE_NAME AS name, p.PARTITION_NAME AS part, p.SUBPARTITION_NAME AS subpart,
            CASE WHEN @@lower_case_table_names = 0 THEN p.TABLE_SCHEMA ELSE LOWER(p.TABLE_SCHEMA) END AS stats_schema,
            CASE WHEN @@lower_case_table_names = 0 THEN p.TABLE_NAME ELSE LOWER(p.TABLE_NAME) END AS native_table
       FROM information_schema.PARTITIONS p JOIN ",
    tables_in!("TABLES", "TABLE_SCHEMA", "", "ENGINE = 'InnoDB'"),
    " t ON t.exact_name = CAST(p.TABLE_NAME AS BINARY)
      WHERE p.TABLE_SCHEMA = CAST(? AS BINARY)"
);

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
    /// The server has one row for each column of an index, and a capture saves one for the index.
    pub(crate) const fn joins_rows(self) -> bool {
        matches!(self, Self::Indexes | Self::Statistics)
    }

    /// A database can have so many tables that one statement would take too long. MySQL has the next numbers of 20,000 tables
    /// after half a second. MariaDB opens each table for its number, and never had them within a second and a half.
    pub(crate) fn is_read_in_parts(self, flavor: Flavor) -> bool {
        matches!(self, Self::Tables | Self::Indexes) || (self == Self::Sequences && flavor == Flavor::Mariadb)
    }

    /// Whether the read says which tables the server couldn't open. Any other list would lack them and not say so.
    const fn names_unopened_tables(self) -> bool {
        matches!(self, Self::Tables | Self::Indexes | Self::Sequences)
    }

    /// How many rows of the server a read takes for so many saved ones. Few indexes have more than four columns.
    pub(crate) const fn native_rows(self, saved: usize) -> usize {
        if self.joins_rows() { 4 * saved } else { saved }
    }

    /// Whether the server opens a table for one of the values, and says which tables a change holds.
    pub(crate) fn leaves_out_held(self, flavor: Flavor, version: &str) -> bool {
        let opens_tables =
            matches!(self, Self::Tables | Self::Indexes | Self::Statistics | Self::Partitions | Self::Sequences);
        opens_tables && HeldTables::exist_on(flavor, version)
    }

    /// The first `limit` rows, in the same order each time. Without one the server picks which rows a limit keeps.
    pub fn query(self, flavor: Flavor, version: &str, limit: usize, held: HeldTables) -> String {
        let sql = match self {
            Self::Tables => tables_query(flavor, version, held),
            Self::Histograms => histogram_query(flavor),
            Self::Columns => columns_query(false),
            Self::Indexes | Self::Statistics => indexes_query(flavor, version, held),
            Self::ForeignKeys => foreign_keys_query(),
            Self::Checks => checks_query(flavor).into(),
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
                let held = held.of(flavor, version, "p");
                let [rows, data, indexes] =
                    ["TABLE_ROWS", "DATA_LENGTH", "INDEX_LENGTH"].map(|column| held.unless_held(column));
                format!(
                    "SELECT TABLE_NAME AS table_name, PARTITION_NAME AS name, SUBPARTITION_NAME AS subpartition_name,
                PARTITION_METHOD AS method, SUBPARTITION_METHOD AS subpartition_method,
                CAST(PARTITION_ORDINAL_POSITION AS CHAR) AS ordinal, {rows} AS row_estimate,
                {data} AS data_bytes, {indexes} AS index_bytes
                FROM information_schema.PARTITIONS p {}
                WHERE TABLE_SCHEMA=CAST(? AS BINARY) AND PARTITION_NAME IS NOT NULL",
                    held.join()
                )
            }
            Self::Sequences => auto_increment_query(flavor, version, held),
        };
        let next = held.of(flavor, version, "t").unless_held("AUTO_INCREMENT");
        let used = crate::auto_increment::used_part(&next, "c.COLUMN_TYPE");
        let fullest_first = format!(" ORDER BY {used} DESC, name");
        let order = match self {
            // These statements have their order.
            Self::Columns | Self::Indexes | Self::Statistics | Self::ForeignKeys => "",
            Self::Tables => " ORDER BY CAST(t.TABLE_NAME AS BINARY)",
            Self::Triggers => " ORDER BY name",
            // The parts are in the order of the tables.
            Self::Sequences if self.is_read_in_parts(flavor) => " ORDER BY CAST(t.TABLE_NAME AS BINARY)",
            // Where the numbers run out first, so that a limit doesn't hide it.
            Self::Sequences => &fullest_first,
            Self::Histograms => " ORDER BY table_name, column_name",
            Self::Checks => " ORDER BY table_name, name",
            Self::Objects => " ORDER BY name, routine_type",
            Self::Partitions => " ORDER BY table_name, PARTITION_ORDINAL_POSITION, SUBPARTITION_ORDINAL_POSITION",
        };
        let at_once = if flavor == Flavor::Mariadb && self.names_unopened_tables() { WITHOUT_WAITING } else { "" };
        format!("/* culprit */ {at_once}{sql}{order} LIMIT {limit}")
    }
}

/// MariaDB shows a table's constraints only to a login that may do more than read the table. Every login that may read it
/// sees its indexes, so nobody is told that a table lacks the primary key that it has.
pub fn tables_query(flavor: Flavor, version: &str, held: HeldTables) -> String {
    let held = held.of(flavor, version, "t");
    let [rows, data, indexes, engine] =
        ["TABLE_ROWS", "DATA_LENGTH", "INDEX_LENGTH", "ENGINE"].map(|column| held.unless_held(column));
    let keys = tables_in!("STATISTICS", "TABLE_SCHEMA", "", "INDEX_NAME = 'PRIMARY' AND SEQ_IN_INDEX = 1");
    format!(
        "SELECT t.TABLE_NAME AS name, {rows} AS row_estimate, {data} AS data_bytes, {indexes} AS index_bytes,
        {engine} AS engine, t.TABLE_TYPE AS table_type,
        CAST(k.exact_name IS NOT NULL AS CHAR) AS has_pk
        FROM information_schema.TABLES t {} LEFT JOIN {keys} k ON k.exact_name = CAST(t.TABLE_NAME AS BINARY)
        WHERE t.TABLE_SCHEMA=CAST(? AS BINARY) AND t.TABLE_TYPE='BASE TABLE'",
        held.join()
    )
}
/// Only MariaDB says there which table a check belongs to, and to every login that may read the table.
fn checks_query(flavor: Flavor) -> &'static str {
    match flavor {
        Flavor::Mysql => {
            "SELECT TABLE_NAME AS table_name, CONSTRAINT_NAME AS name
                FROM information_schema.TABLE_CONSTRAINTS WHERE CONSTRAINT_SCHEMA=CAST(? AS BINARY) AND CONSTRAINT_TYPE='CHECK'"
        }
        Flavor::Mariadb => {
            "SELECT TABLE_NAME AS table_name, CONSTRAINT_NAME AS name
                FROM information_schema.CHECK_CONSTRAINTS WHERE CONSTRAINT_SCHEMA=CAST(? AS BINARY)"
        }
    }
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
/// The definitions of the indexes for a scan. Without the estimates, for which MySQL 8 would open each table.
pub fn index_definitions_query(flavor: Flavor, version: &str) -> String {
    let has_expressions = flavor == Flavor::Mysql && culprit_model::version_at_least(version, [8, 0, 13]);
    index_columns(flavor, version, if has_expressions { "EXPRESSION" } else { "NULL" }, "NULL", "")
}

/// The indexes for a capture. Expression bodies are never in it. An index of a table that a change holds is there without
/// the estimates, and the list of the tables names the table.
pub fn indexes_query(flavor: Flavor, version: &str, held: HeldTables) -> String {
    let held = held.of(flavor, version, "s");
    index_columns(flavor, version, "NULL", &held.unless_held("CARDINALITY"), &held.join())
}

/// In the order of the exact names. Otherwise the indexes of `Orders` and `orders` come mixed.
fn index_columns(flavor: Flavor, version: &str, expression: &str, cardinality: &str, join: &str) -> String {
    let visible = match flavor {
        Flavor::Mysql if culprit_model::version_at_least(version, [8, 0, 0]) => "IS_VISIBLE",
        Flavor::Mariadb if culprit_model::version_at_least(version, [10, 6, 0]) => {
            "CASE WHEN IGNORED='YES' THEN 'NO' WHEN IGNORED='NO' THEN 'YES' ELSE NULL END"
        }
        _ => "NULL",
    };
    format!(
        "SELECT TABLE_NAME AS table_name, INDEX_NAME AS index_name, CAST(NON_UNIQUE AS CHAR) AS non_unique,
        CAST(SEQ_IN_INDEX AS CHAR) AS seq, COLUMN_NAME AS column_name, COLLATION AS collation,
        CAST(SUB_PART AS CHAR) AS sub_part, INDEX_TYPE AS index_type, {visible} AS visible,
        {cardinality} AS cardinality, {expression} AS expression FROM information_schema.STATISTICS s {join}
        WHERE TABLE_SCHEMA=CAST(? AS BINARY)
        ORDER BY CAST(TABLE_NAME AS BINARY), INDEX_NAME, SEQ_IN_INDEX"
    )
}
pub fn foreign_keys_query() -> String {
    concat!(
        "SELECT k.CONSTRAINT_NAME AS name, k.TABLE_NAME AS table_name, k.COLUMN_NAME AS column_name,
        k.REFERENCED_TABLE_SCHEMA AS ref_schema, k.REFERENCED_TABLE_NAME AS ref_table,
        k.REFERENCED_COLUMN_NAME AS ref_column, rc.DELETE_RULE AS delete_rule, rc.UPDATE_RULE AS update_rule,
        CAST(k.ORDINAL_POSITION AS CHAR) AS ordinal
        FROM information_schema.KEY_COLUMN_USAGE k LEFT JOIN ",
        tables_in!(
            "REFERENTIAL_CONSTRAINTS",
            "CONSTRAINT_SCHEMA",
            ", CONSTRAINT_NAME, DELETE_RULE, UPDATE_RULE",
            "REFERENCED_TABLE_NAME IS NOT NULL"
        ),
        " rc ON rc.exact_name = CAST(k.TABLE_NAME AS BINARY) AND rc.CONSTRAINT_NAME = k.CONSTRAINT_NAME
        WHERE k.TABLE_SCHEMA=CAST(? AS BINARY) AND k.REFERENCED_TABLE_NAME IS NOT NULL ORDER BY k.TABLE_NAME,k.CONSTRAINT_NAME,k.ORDINAL_POSITION"
    )
    .into()
}
/// The columns that count up by themselves. `unopened` is the name of a table that MariaDB couldn't open for one of the two
/// views. On MySQL 8 such a table has no next number.
pub fn auto_increment_query(flavor: Flavor, version: &str, held: HeldTables) -> String {
    let held = held.of(flavor, version, "t");
    let next = held.unless_held("AUTO_INCREMENT");
    let (join, unopened, condition) = match flavor {
        Flavor::Mysql if held.are_left_out => {
            ("JOIN", "NULL", "(held.its_name IS NOT NULL OR t.AUTO_INCREMENT IS NOT NULL)")
        }
        Flavor::Mysql => ("JOIN", "NULL", "t.AUTO_INCREMENT IS NOT NULL"),
        Flavor::Mariadb => (
            "LEFT JOIN",
            "CASE WHEN c.exact_name IS NULL OR t.AUTO_INCREMENT IS NULL THEN t.TABLE_NAME END",
            "(t.AUTO_INCREMENT IS NOT NULL OR t.ENGINE IS NULL AND t.TABLE_TYPE = 'BASE TABLE')",
        ),
    };
    // MariaDB keeps each list with a long text on the disk, so the type is cut to what the longest number needs.
    let columns = tables_in!(
        "COLUMNS",
        "TABLE_SCHEMA",
        ", COLUMN_NAME, CAST(COLUMN_TYPE AS CHAR(64)) AS COLUMN_TYPE",
        "EXTRA LIKE '%auto_increment%'"
    );
    format!(
        "SELECT CONCAT(t.TABLE_SCHEMA,'.',t.TABLE_NAME,'.',c.COLUMN_NAME) AS name,
    CONCAT(t.TABLE_SCHEMA,'.',t.TABLE_NAME) AS table_name, CAST({next} AS CHAR) AS next_value,
    c.COLUMN_TYPE AS column_type, CAST(@@GLOBAL.auto_increment_increment AS CHAR) AS step, {unopened} AS unopened
    FROM information_schema.TABLES t {} {join} {columns} c ON c.exact_name = CAST(t.TABLE_NAME AS BINARY)
    WHERE t.TABLE_SCHEMA=CAST(? AS BINARY) AND {condition}",
        held.join()
    )
}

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
    Index {
        table: String,
        index: String,
        unique: bool,
        visible: Option<bool>,
        index_type: String,
        /// Each with an estimate of how many different values it has together with the columns before it.
        columns: Vec<(IndexPart, Option<Counter>)>,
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
            (Kind::Indexes | Kind::Statistics, Self::Index { table, index, index_type, columns, .. }) => {
                [table, index, index_type].into_iter().all(|value| label(value))
                    && !columns.is_empty()
                    && columns.iter().all(|(part, _)| part.is_valid())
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
}

pub const EDITOR_CATALOG: culprit_protocol::editor::EditorCatalogQueries = culprit_protocol::editor::EditorCatalogQueries {
    columns: "/* culprit */ SELECT c.TABLE_SCHEMA, c.TABLE_NAME, t.TABLE_TYPE, c.COLUMN_NAME, c.COLUMN_TYPE
               FROM information_schema.COLUMNS c
               JOIN (SELECT DISTINCT CAST(TABLE_NAME AS BINARY) AS exact_name, TABLE_TYPE FROM information_schema.TABLES
                      WHERE TABLE_SCHEMA = DATABASE()) t ON t.exact_name = CAST(c.TABLE_NAME AS BINARY)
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

#[cfg(test)]
mod statement_tests {
    use super::*;

    const KINDS: [Kind; 11] = [
        Kind::Tables,
        Kind::Indexes,
        Kind::Columns,
        Kind::ForeignKeys,
        Kind::Checks,
        Kind::Objects,
        Kind::Triggers,
        Kind::Partitions,
        Kind::Statistics,
        Kind::Histograms,
        Kind::Sequences,
    ];

    /// MySQL doesn't know the words, and the statement would fail. On MariaDB a list that can't say which tables it lacks
    /// waits for each of them, because without them it would look whole.
    #[test]
    fn only_a_list_of_mariadb_that_names_the_tables_it_lacks_goes_on_without_them() {
        for (version, goes_on) in
            [("11.8.3-MariaDB", &[Kind::Tables, Kind::Indexes, Kind::Sequences][..]), ("8.4.11", &[]), ("5.7.44", &[])]
        {
            for kind in KINDS {
                let sql = kind.query(Flavor::of_version(version), version, 10, HeldTables::LeftOut);
                let starts = sql.starts_with("/* culprit */ SET STATEMENT lock_wait_timeout = 0");
                assert_eq!(starts, goes_on.contains(&kind), "{version} {kind:?}: {sql}");
            }
        }
    }

    /// If the server kept more of them than the read takes, a list would seem to lack fewer tables than it does.
    #[test]
    fn a_read_takes_as_many_warnings_as_the_server_keeps() {
        assert!(WITHOUT_WAITING.contains(&format!("max_error_count = {MOST_WARNINGS} ")), "{WITHOUT_WAITING}");
        assert!(WARNINGS_SQL.ends_with(&format!(" LIMIT {MOST_WARNINGS}")), "{WARNINGS_SQL}");
    }

    /// A server without the column refuses the whole statement, and the report would have no index.
    #[test]
    fn only_a_mysql_that_has_expressions_in_its_indexes_is_asked_for_them() {
        for (version, asks) in
            [("5.7.44", false), ("8.0.12", false), ("8.0.13", true), ("8.4.11", true), ("11.8.3-MariaDB", false)]
        {
            let sql = index_definitions_query(Flavor::of_version(version), version);
            assert_eq!(sql.contains("EXPRESSION AS expression"), asks, "{version}: {sql}");
        }
    }
}
