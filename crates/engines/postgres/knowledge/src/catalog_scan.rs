//! Native table and index facts projected into the portable catalog.
pub mod archive;

use std::collections::BTreeMap;

use crate::{
    family::{
        index_builds::{ANSWER, IndexBuild},
        index_parts::{self, MISSING},
    },
    index_builds,
    maintenance::{OPTIONS_SQL, storage_options},
};
use culprit_model::catalog::{IndexStat, TableStat, TableStorage};
use culprit_postgres_portable::PARTITIONED_TABLE_KIND;

/// Projects a PostgreSQL table `NativeCounterSet` into `TableStat`, keeping negative/uncounted row estimates as `None`.
pub fn project_table(properties: &BTreeMap<String, String>, counter: impl Fn(&str) -> Option<f64>) -> TableStat {
    let label = |key: &str| properties.get(key).cloned().unwrap_or_default();
    let optional_label = |key: &str| properties.get(key).cloned();
    let flag = |key: &str| properties.get(key).is_some_and(|value| matches!(value.as_str(), "t" | "true"));
    TableStat {
        schema: label("schema_name"),
        name: label("table_name"),
        kind: properties.get("relation_kind").filter(|kind| *kind == "p").map(|_| PARTITIONED_TABLE_KIND.to_owned()),
        definition: None,
        rows: counter("rows").filter(|v| v.is_finite() && *v >= 0.0),
        total_bytes: counter("total_bytes"),
        data_bytes: counter("data_bytes"),
        index_bytes: counter("index_bytes"),
        has_primary_key: flag("has_pk"),
        is_heap: None,
        seq_scans: counter("seq_scan"),
        seq_rows_read: counter("seq_tup_read"),
        index_scans: counter("idx_scan"),
        inserts: counter("n_tup_ins"),
        updates: counter("n_tup_upd"),
        deletes: counter("n_tup_del"),
        dead_rows: counter("n_dead_tup"),
        modifications_since_analyze: counter("n_mod_since_analyze"),
        last_vacuum: optional_label("last_vacuum"),
        last_analyze: optional_label("last_analyze"),
        forwarded_records: None,
        forwarded_fetches: None,
        xid_age: counter("xid_age"),
        // The rest of a table's storage facts comes from a read of its own, which only a full scan sends.
        storage: properties
            .get("options")
            .map(|options| TableStorage { options: storage_options(options), ..Default::default() }),
        in_row_bytes: counter("in_row_bytes"),
        lob_bytes: counter("lob_bytes"),
        overflow_bytes: None,
        partition_of: optional_label("partition_of"),
        counters_since: None,
        counted_from: None,
        unfinished_index_operation: None,
    }
}

use crate::family::iso_micros;

#[derive(Clone, Copy)]
pub enum SizeRead {
    Physical,
    CatalogEstimate,
}

/// Which tables a statement of the collector is about.
#[derive(Clone, Copy)]
pub enum OfTables {
    Every,
    /// Those with these two numbers and all between them.
    Between(u32, u32),
    /// Those whose numbers are the parameter of the statement.
    These,
}

/// What one statement of the collector takes, in the order of the tables.
#[derive(Clone, Copy)]
pub struct ListPart {
    pub of: OfTables,
    pub rows: usize,
    /// No further relation is looked up after this time, so that the server ends the statement in good order and the read
    /// keeps what it has.
    pub within: std::time::Duration,
}

/// Which relations a statement lists.
#[derive(Clone, Copy)]
pub enum Which {
    /// So many at most, the most important ones first. A scan reads its lists like this.
    First(usize),
    Part(ListPart),
}

/// The relations of a list, and which column has the number of the table that each belongs to.
struct Relations {
    all: String,
    table: &'static str,
    /// Which of them a scan keeps if the database has more than a session takes.
    first: String,
}

/// A table that nobody has frozen for a long time can be small, and it can stop the whole server. So a list that can't have
/// all tables always has these.
const OLDEST_TABLES: u32 = 100;

/// A temporary table belongs to one session and is gone with it, so a list that somebody judges later has none.
const LASTING: &str = "ns.nspname !~ '^pg_(toast|temp)'";

impl Relations {
    fn tables(kinds: &str, schemas: &str) -> Self {
        // A partitioned or a foreign table has no rows of its own. Its transaction ID is 0, and `age` calls that the oldest.
        let age = "age(NULLIF(k.relfrozenxid, '0'))";
        let first = format!(
            "row_number() OVER (ORDER BY {age} DESC NULLS LAST) > {OLDEST_TABLES}, {}",
            crate::family::catalog::largest_first("k")
        );
        Self { all: Self::of("pg_class k", kinds, schemas), table: "k.oid", first }
    }

    fn indexes() -> Self {
        let indexes = "pg_index of_table JOIN pg_class k ON k.oid = of_table.indexrelid";
        let first = crate::family::catalog::largest_first("k");
        Self { all: Self::of(indexes, "'i', 'I'", LASTING), table: "of_table.indrelid", first }
    }

    fn of(classes: &str, kinds: &str, schemas: &str) -> String {
        format!(
            "{classes} JOIN pg_namespace ns ON ns.oid = k.relnamespace
         WHERE k.relkind IN ({kinds}) AND ns.nspname NOT IN ('pg_catalog', 'information_schema') AND {schemas}"
        )
    }

    fn part(&self, of: OfTables) -> String {
        let table = self.table;
        let these = match of {
            OfTables::Every => String::new(),
            OfTables::Between(first, last) => format!(" AND {table} BETWEEN {first} AND {last}"),
            OfTables::These => format!(" AND {table} = ANY ($1::bigint[]::oid[])"),
        };
        format!("{}{these}", self.all)
    }
}

/// The view has a partitioned table since PostgreSQL 14.
fn counted_kinds(version_num: u32) -> &'static str {
    if version_num >= 140_000 { "'r', 'm', 'p'" } else { "'r', 'm'" }
}

/// How the read of the numbers begins.
pub(crate) const TABLE_NUMBERS: &str = "SELECT k.oid::text AS table_oid FROM ";

/// Which tables there are, in the order of their numbers. The indexes of a partitioned table are listed on every version.
pub fn table_numbers_query(version_num: u32, for_indexes: bool, rows: usize) -> String {
    let kinds = if for_indexes { "'r', 'm', 'p'" } else { counted_kinds(version_num) };
    let tables = Relations::tables(kinds, LASTING).all;
    format!("{TABLE_NUMBERS}{tables} ORDER BY k.oid LIMIT {rows}")
}

/// Looks up `details` for one `listed.oid` after the other. The list comes first: with a limit at the end of the
/// statement, the planner compares every index with every relation, and 6,000 indexes took PostgreSQL 18 two seconds of CPU
/// instead of 0.2. `OFFSET 0` keeps the planner from looking up all of them at once.
///
/// Each row says how many its part has, or the whole list. The first relation of a part is always looked up. Without it
/// nobody would know. They are counted while they are listed: a second read of them made a part of 500 tables twice as expensive.
fn one_by_one(details: &str, relations: &Relations, which: Which) -> String {
    let (listed, order) = match which {
        Which::First(rows) => {
            let Relations { all, first, .. } = relations;
            (format!("SELECT k.oid, count(*) OVER () AS all_rows FROM {all} ORDER BY {first} LIMIT {rows}"), "oid")
        }
        Which::Part(ListPart { of, rows, within }) => {
            let (relations, table) = (relations.part(of), relations.table);
            let listed = format!(
                "SELECT placed.oid, placed.all_rows, placed.place
                 FROM (SELECT part.oid, part.all_rows, row_number() OVER () AS place
                         FROM (SELECT k.oid, count(*) OVER () AS all_rows
                                 FROM {relations} ORDER BY {table}, k.oid LIMIT {rows}) part) placed
              WHERE placed.place = 1 OR clock_timestamp() < statement_timestamp() + interval '{} ms' OFFSET 0",
                within.as_millis()
            );
            (listed, "place")
        }
    };
    format!(
        "SELECT found.*, listed.all_rows
         FROM ({listed}) listed CROSS JOIN LATERAL ({details} OFFSET 0) found
         ORDER BY listed.{order}"
    )
}

/// How many rows the server has for the statement that this row belongs to.
pub fn all_rows(row: &impl NativeRow) -> Result<u64> {
    integer(row, "all_rows")
}

/// What a list of a scan lacks because the database has more than a session takes.
pub fn lacks(rows: &[impl NativeRow]) -> Option<SourcePart> {
    let all = rows.first().and_then(|row| all_rows(row).ok())?;
    (all > rows.len() as u64).then_some(SourcePart::FirstRows { of: Some(all) })
}

/// The pages of the table itself. A partitioned table has none, and PostgreSQL writes -1 for it once somebody analyzes it.
const OWN_PAGES: &str = "greatest(c.relpages, 0)::bigint";

pub fn table_query(version_num: u32, sizes: SizeRead, which: Which) -> String {
    let exact = "pg_total_relation_size(s.relid) AS total_bytes, pg_table_size(s.relid) AS data_bytes, pg_indexes_size(s.relid) AS index_bytes,
                 pg_relation_size(s.relid) AS in_row_bytes,
                 CASE WHEN c.reltoastrelid = 0 THEN 0 ELSE pg_total_relation_size(c.reltoastrelid) END AS lob_bytes";
    let estimated = format!(
        "({OWN_PAGES} + coalesce((SELECT sum(i.relpages) FROM pg_index x JOIN pg_class i ON i.oid = x.indexrelid WHERE x.indrelid = s.relid), 0)) * current_setting('block_size')::bigint AS total_bytes,
                     ({OWN_PAGES} + coalesce((SELECT t.relpages FROM pg_class t WHERE t.oid = c.reltoastrelid), 0)) * current_setting('block_size')::bigint AS data_bytes,
                     coalesce((SELECT sum(i.relpages) FROM pg_index x JOIN pg_class i ON i.oid = x.indexrelid WHERE x.indrelid = s.relid), 0) * current_setting('block_size')::bigint AS index_bytes,
                     {OWN_PAGES} * current_setting('block_size')::bigint AS in_row_bytes,
                     coalesce((SELECT t.relpages FROM pg_class t WHERE t.oid = c.reltoastrelid), 0)::bigint * current_setting('block_size')::bigint AS lob_bytes"
    );
    let size_basis = match sizes {
        SizeRead::Physical => "physical",
        SizeRead::CatalogEstimate => "catalog-estimate",
    };
    let sizes = match sizes {
        SizeRead::Physical => exact,
        SizeRead::CatalogEstimate => &estimated,
    };
    let schemas = match which {
        Which::Part(_) => LASTING,
        Which::First(_) => "ns.nspname !~ '^pg_toast'",
    };
    let details = format!(
        "SELECT s.schemaname AS schema_name, s.relname AS table_name,
                    {rows} AS rows,
                    {sizes},
                    EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = s.relid AND k.contype = 'p') AS has_pk,
                    s.seq_scan, s.seq_tup_read, s.idx_scan, s.n_tup_ins, s.n_tup_upd, s.n_tup_del, s.n_dead_tup,
                    s.n_mod_since_analyze,
                    {vacuum} AS last_vacuum,
                    {analyze} AS last_analyze,
                    CASE WHEN c.relkind = 'p' THEN NULL ELSE age(c.relfrozenxid) END AS xid_age,
                    {partition_of} AS partition_of,
                    {OPTIONS_SQL} AS options,
                    s.relid::text AS relation_id, c.relkind::text AS relation_kind,
                    pg_catalog.to_jsonb(s)::text AS native_stats,
                    (SELECT oid::text FROM pg_catalog.pg_database WHERE datname=pg_catalog.current_database()) AS database_oid,
                    '{size_basis}'::text AS size_basis
             FROM pg_stat_user_tables s JOIN pg_class c ON c.oid = s.relid
             WHERE s.relid = listed.oid",
        rows = ROWS_SQL,
        vacuum = iso_micros("greatest(s.last_vacuum, s.last_autovacuum)"),
        analyze = iso_micros("greatest(s.last_analyze, s.last_autoanalyze)"),
        partition_of = if version_num >= 100_000 { partition_parent("c") } else { "NULL::text".to_string() },
    );
    one_by_one(&details, &Relations::tables(counted_kinds(version_num), schemas), which)
}

/// A table's row count. `n_live_tup` is a statistics counter: after a reset (`pg_stat_reset()`, crash recovery, a
/// restore, a promoted standby) it counts only inserts minus deletes since, so a 10-million-row table reads as a few
/// thousand rows until a vacuum or analyze sets it again. Until one has (no vacuum or analyze time since the reset),
/// the planner's own count (`reltuples`, kept in the catalog) is the better one; a table never analyzed has only the
/// counter. Partitioned parents hold no rows of their own.
const ROWS_SQL: &str = "CASE WHEN c.relkind = 'p' THEN NULL
                             WHEN c.reltuples < 0 THEN s.n_live_tup
                             WHEN s.last_vacuum IS NULL AND s.last_autovacuum IS NULL AND s.last_analyze IS NULL
                                  AND s.last_autoanalyze IS NULL THEN greatest(c.reltuples, s.n_live_tup)
                             ELSE s.n_live_tup END";

/// The relation `alias` (a pg_class row) is a partition of, as `schema.name` (PostgreSQL 10+ for tables, 11+ for
/// indexes); NULL for one that isn't.
pub fn partition_parent(alias: &str) -> String {
    format!(
        "CASE WHEN {alias}.relispartition THEN (SELECT pn.nspname || '.' || pc.relname FROM pg_inherits ih
           JOIN pg_class pc ON pc.oid = ih.inhparent JOIN pg_namespace pn ON pn.oid = pc.relnamespace
          WHERE ih.inhrelid = {alias}.oid LIMIT 1) END"
    )
}

/// Looking up the statistics of every relation costs a large database seconds.
const DATED_RELATIONS: usize = 5_000;

/// Since when this server's counters of the connected database have counted at least. `stats_reset` moves with every
/// reset, also of a single index. From PostgreSQL 15 it is NULL until the first one, and again after a crash has
/// discarded the statistics. The oldest time in them was then recorded since. A shared catalog keeps its own.
fn counted_since(version_num: u32) -> String {
    // Any relation gives a valid date, so a part of them is enough. Only tables are vacuumed and analyzed.
    let (scanned, kinds) =
        if version_num >= 160_000 { (", pg_stat_get_lastscan(r.oid)", "'r', 'm', 'i'") } else { ("", "'r', 'm'") };
    iso_micros(&format!(
        "coalesce((SELECT d.stats_reset FROM pg_stat_database d WHERE d.datname = current_database()),
                  (SELECT min(least(pg_stat_get_last_vacuum_time(r.oid), pg_stat_get_last_autovacuum_time(r.oid),
                                    pg_stat_get_last_analyze_time(r.oid), pg_stat_get_last_autoanalyze_time(r.oid){scanned}))
                   FROM (SELECT c.oid FROM pg_class c WHERE c.relkind IN ({kinds}) AND NOT c.relisshared
                         LIMIT {DATED_RELATIONS}) r),
                  now())"
    ))
}

pub fn index_query(version_num: u32, deparse: bool, which: Which) -> String {
    let last_read = if version_num >= 160_000 { iso_micros("s.last_idx_scan") } else { "NULL::text".to_string() };
    let build = index_builds::answer_sql(version_num);
    let missing_parts = index_parts::missing_sql();
    let key_expression = if deparse { "pg_get_indexdef(x.indexrelid, k, true)" } else { "NULL::text" };
    let filter = if deparse { "pg_get_expr(x.indpred, x.indrelid, true)" } else { "NULL::text" };
    let definition = if deparse { "pg_get_indexdef(x.indexrelid)" } else { "NULL::text" };
    let details = format!(
        "SELECT n.nspname AS schema_name, t.relname AS table_name, i.relname AS index_name, am.amname AS kind,
                x.indisunique, x.indisprimary, x.indisexclusion, x.indisready, {build} AS {answer}, {missing_parts} AS {MISSING},
                (SELECT string_agg(
                    CASE WHEN x.indkey[k - 1] <> 0
                         THEN (SELECT a.attname FROM pg_attribute a WHERE a.attrelid = x.indrelid AND a.attnum = x.indkey[k - 1])
                         ELSE {key_expression} END
                    || CASE WHEN (x.indoption[k - 1] & 1) = 1 THEN ' DESC' ELSE '' END,
                    chr(31) ORDER BY k)
                 FROM generate_series(1, x.indnkeyatts) AS k) AS key_columns,
                (SELECT string_agg(
                    CASE WHEN x.indkey[k - 1] <> 0
                         THEN (SELECT a.attname FROM pg_attribute a WHERE a.attrelid = x.indrelid AND a.attnum = x.indkey[k - 1])
                         ELSE {key_expression} END,
                    chr(31) ORDER BY k)
                 FROM generate_series(x.indnkeyatts + 1, x.indnatts) AS k) AS include_columns,
                (SELECT string_agg(concat_ws(' ',
                    CASE WHEN NOT opc.opcdefault THEN opc.opcname END,
                    CASE WHEN x.indcollation[k - 1] <> 0
                          AND x.indcollation[k - 1] IS DISTINCT FROM coalesce(
                              (SELECT a.attcollation FROM pg_attribute a WHERE a.attrelid = x.indrelid AND a.attnum = x.indkey[k - 1]),
                              100)
                         THEN 'COLLATE ' || quote_ident(coll.collname) END, {null_place}), chr(31) ORDER BY k)
                 FROM generate_series(1, x.indnkeyatts) AS k
                 JOIN pg_opclass opc ON opc.oid = x.indclass[k - 1]
                 LEFT JOIN pg_collation coll ON coll.oid = x.indcollation[k - 1]) AS key_opclasses,
                {partition_of} AS partition_of,
                {filter} AS filter,
                i.relpages::bigint * current_setting('block_size')::bigint AS estimated_bytes,
                s.idx_scan, {last_read} AS last_read, {counted_since} AS counted_since,
                {definition} AS definition,
                x.indexrelid::text AS index_oid, x.indrelid::text AS table_oid,
                x.indkey::text AS native_keys, x.indnkeyatts::text AS native_key_count,
                x.indclass::text AS native_opclasses, x.indcollation::text AS native_collations,
                x.indoption::text AS native_options, x.indisvalid AS native_valid, x.indislive AS native_live,
                t.relhassubclass AS table_has_children,
                (x.indpred IS NOT NULL) AS has_predicate,
                md5(x.indpred::text) AS predicate_md5, md5(x.indexprs::text) AS expressions_md5
         FROM pg_index x
         JOIN pg_class i ON i.oid = x.indexrelid
         JOIN pg_class t ON t.oid = x.indrelid
         JOIN pg_namespace n ON n.oid = t.relnamespace
         JOIN pg_am am ON am.oid = i.relam
         LEFT JOIN pg_stat_user_indexes s ON s.indexrelid = x.indexrelid
         WHERE x.indexrelid = listed.oid",
        answer = ANSWER,
        partition_of = partition_parent("i"),
        counted_since = counted_since(version_num),
        null_place = crate::family::catalog::NULL_PLACE,
    );
    one_by_one(&details, &Relations::indexes(), which)
}

/// The exact sizes of the indexes that [`index_query`] lists for a scan.
pub fn index_sizes_sql() -> String {
    let Relations { all, first, .. } = Relations::indexes();
    format!(
        "SELECT listed.schema_name, listed.index_name, pg_relation_size(listed.oid) AS bytes
         FROM (SELECT ns.nspname AS schema_name, k.relname AS index_name, k.oid
                 FROM {all} ORDER BY {first} LIMIT {MAX_RESULT_ROWS}) listed"
    )
}

use culprit_model::{
    NativeIdentity, Result, coverage::SourcePart, limits::MAX_RESULT_ROWS, native_counters::MAX_NATIVE_PROPERTY_BYTES,
};
use culprit_protocol::{CollectionStop, NativeRow};
use serde_json::Value;

pub struct TableEvidence {
    pub identity: NativeIdentity,
    pub counters: Vec<RelationCounter>,
    pub properties: BTreeMap<String, String>,
}

pub struct RelationCounter {
    pub name: &'static str,
    pub object: &'static str,
    pub value: RelationValue,
    pub unit: RelationUnit,
    pub cumulative: bool,
}

pub enum RelationValue {
    Count(u64),
    Real(f64),
}

pub enum RelationUnit {
    Count,
    Bytes,
    Milliseconds,
}

fn invalid() -> culprit_model::Error {
    CollectionStop::InvalidPage.error()
}
fn text<'a>(row: &'a impl NativeRow, name: &str) -> Result<&'a str> {
    row.value(name).flatten().filter(|value| !value.is_empty()).ok_or_else(invalid)
}
fn integer(row: &impl NativeRow, name: &str) -> Result<u64> {
    text(row, name)?.parse::<u64>().map_err(|_| invalid())
}
pub fn decode_table(row: &impl NativeRow, database_oid: &str) -> Result<TableEvidence> {
    let stats: BTreeMap<String, Value> = serde_json::from_str(text(row, "native_stats")?).map_err(|_| invalid())?;
    let identity =
        NativeIdentity::new(integer(row, "relation_id")?.to_string()).qualified("database_oid", database_oid);
    let mut counters = Vec::new();
    for name in [
        "seq_scan",
        "seq_tup_read",
        "idx_scan",
        "idx_tup_fetch",
        "n_tup_ins",
        "n_tup_upd",
        "n_tup_del",
        "n_tup_hot_upd",
        "n_tup_newpage_upd",
        "vacuum_count",
        "autovacuum_count",
        "analyze_count",
        "autoanalyze_count",
        "n_live_tup",
        "n_dead_tup",
        "n_mod_since_analyze",
        "n_ins_since_vacuum",
        "total_vacuum_time",
        "total_autovacuum_time",
        "total_analyze_time",
        "total_autoanalyze_time",
    ] {
        let Some(value) = stats.get(name).filter(|value| !value.is_null()) else { continue };
        let value = if name.ends_with("_time") {
            RelationValue::Real(value.as_f64().filter(|value| value.is_finite() && *value >= 0.0).ok_or_else(invalid)?)
        } else {
            RelationValue::Count(value.as_u64().ok_or_else(invalid)?)
        };
        counters.push(RelationCounter {
            name,
            value,
            unit: if name.ends_with("_time") { RelationUnit::Milliseconds } else { RelationUnit::Count },
            cumulative: !matches!(name, "n_live_tup" | "n_dead_tup" | "n_mod_since_analyze" | "n_ins_since_vacuum"),
            object: "pg_stat_user_tables",
        });
    }
    for name in ["rows", "total_bytes", "data_bytes", "index_bytes", "in_row_bytes", "lob_bytes", "xid_age"] {
        let Some(raw) = row.value(name).flatten() else { continue };
        let value = if name == "rows" {
            RelationValue::Real(
                raw.parse::<f64>().ok().filter(|value| value.is_finite() && *value >= 0.0).ok_or_else(invalid)?,
            )
        } else {
            RelationValue::Count(raw.parse::<u64>().map_err(|_| invalid())?)
        };
        counters.push(RelationCounter {
            name,
            value,
            unit: if name.ends_with("_bytes") { RelationUnit::Bytes } else { RelationUnit::Count },
            cumulative: false,
            object: "pg_class",
        });
    }
    let mut properties = BTreeMap::new();
    for name in [
        "schema_name",
        "table_name",
        "relation_kind",
        "has_pk",
        "last_vacuum",
        "last_analyze",
        "partition_of",
        "options",
        "size_basis",
    ] {
        if let Some(value) = row.value(name).flatten() {
            properties.insert(name.into(), value.into());
        }
    }
    // Whoever owns the table typed these values, at any length. One that can't be recorded counts as not read, or it
    // would cost every table of the database its capture.
    if properties.get("options").is_some_and(|options: &String| options.len() > MAX_NATIVE_PROPERTY_BYTES) {
        properties.remove("options");
    }
    Ok(TableEvidence { identity, counters, properties })
}

pub struct IndexEvidence {
    pub identity: NativeIdentity,
    pub properties: BTreeMap<String, String>,
    pub digests: BTreeMap<String, culprit_model::OriginalDigest>,
    pub definition: Option<String>,
    pub predicate: Option<String>,
    pub has_predicate: bool,
    pub scans: Option<u64>,
    /// The latest that its scans can be counted since.
    pub counted_since: Option<String>,
    pub estimated_bytes: Option<u64>,
    pub index_name: String,
}

pub fn decode_index(row: &impl NativeRow, database_oid: Option<&str>) -> Result<IndexEvidence> {
    let index_oid = integer(row, "index_oid")?.to_string();
    let table_oid = integer(row, "table_oid")?.to_string();
    let mut identity = NativeIdentity::new(index_oid).qualified("table_oid", table_oid);
    if let Some(database_oid) = database_oid {
        identity = identity.qualified("database_oid", database_oid);
    }
    let mut properties = BTreeMap::new();
    for name in [
        "schema_name",
        "table_name",
        "index_name",
        "kind",
        "indisunique",
        "indisprimary",
        "indisexclusion",
        "indisready",
        "native_valid",
        "native_live",
        ANSWER,
        "table_has_children",
        "native_keys",
        "native_key_count",
        "native_opclasses",
        "native_collations",
        "native_options",
        "key_opclasses",
        "partition_of",
        "predicate_md5",
        "expressions_md5",
    ] {
        if let Some(value) = row.value(name).flatten().map(str::to_owned) {
            properties.insert(name.into(), value);
        }
    }
    if let Some(answer) = row.value(MISSING).flatten() {
        properties.insert(MISSING.into(), index_parts::to_save(answer).ok_or_else(invalid)?);
    }
    let optional = |name| row.value(name).flatten().map(str::to_owned);
    let optional_count =
        |name| row.value(name).flatten().map(|value| value.parse::<u64>().map_err(|_| invalid())).transpose();
    let has_predicate = match row.value("has_predicate").flatten() {
        Some("t" | "true" | "on" | "1") => true,
        Some("f" | "false" | "off" | "0") => false,
        _ => return Err(invalid()),
    };
    let digests = crate::family::catalog::take_digests(
        &mut properties,
        [("predicate_md5", "predicate"), ("expressions_md5", "expressions")],
    );
    Ok(IndexEvidence {
        identity,
        properties,
        digests,
        definition: optional("definition"),
        predicate: optional("filter"),
        has_predicate,
        scans: optional_count("idx_scan")?,
        counted_since: optional("counted_since"),
        estimated_bytes: optional_count("estimated_bytes")?,
        index_name: text(row, "index_name")?.to_owned(),
    })
}

pub fn project_index(row: &impl NativeRow) -> IndexStat {
    let optional = |name| row.value(name).flatten().map(str::to_owned);
    let string = |name| optional(name).unwrap_or_default();
    let flag = |name| matches!(row.value(name).flatten(), Some("t" | "true" | "on" | "1"));
    let number = |name| row.value(name).flatten()?.trim().parse::<f64>().ok().filter(|v| v.is_finite());
    let list = |name| {
        row.value(name)
            .flatten()
            .map(|value| value.split('\u{1f}').filter(|value| !value.is_empty()).map(str::to_owned).collect())
            .unwrap_or_default()
    };
    let build = IndexBuild::of(flag("native_valid") && flag("indisready"), row.value(ANSWER).flatten());
    let reads = number("idx_scan").filter(|_| build.counts_reads());
    IndexStat {
        filter_facts: None,
        schema: string("schema_name"),
        table: string("table_name"),
        name: string("index_name"),
        kind: string("kind"),
        columns: list("key_columns"),
        include: list("include_columns"),
        filter: optional("filter"),
        is_unique: flag("indisunique"),
        is_primary_key: flag("indisprimary"),
        is_exclusion: flag("indisexclusion"),
        is_clustered: false,
        is_disabled: build.is_disabled(),
        state: build.state(),
        maintained: Some(flag("indisready")),
        has_statistics: None,
        size_bytes: number("estimated_bytes"),
        reads,
        writes: None,
        seeks: None,
        scans: reads,
        lookups: None,
        last_read: optional("last_read"),
        definition: optional("definition"),
        created_at_latest: None,
        unread_days: None,
        partition_of: optional("partition_of"),
        missing_parts: index_parts::missing(row.value(MISSING).flatten()),
        opclasses: opclasses(optional("key_opclasses").as_deref()),
        counters_since: reads.and(optional("counted_since")),
    }
}

/// Per key, its operator class and collation when they aren't the defaults (`key_opclasses`, chr(31)-separated, empty
/// for a key on the defaults). `None` when every key uses the defaults.
fn opclasses(list: Option<&str>) -> Option<Vec<String>> {
    crate::family::catalog::index_opclasses(list)
}

#[cfg(test)]
mod index_tests {
    use super::*;
    #[test]
    fn the_read_dates_its_counters_and_compares_keys_by_all_that_orders_them() {
        for (version, dated) in [(150_000, "'r', 'm')"), (160_000, "'r', 'm', 'i')")] {
            let sql = index_query(version, true, Which::First(MAX_RESULT_ROWS));
            assert!(sql.contains(dated) && sql.contains("LIMIT 5000)"), "{version}: {sql}");
            assert_eq!(sql.contains("pg_stat_get_lastscan"), version == 160_000);
            assert!(sql.contains(
                "THEN 'COLLATE ' || quote_ident(coll.collname) END, \
                 CASE x.indoption[k - 1] & 3 WHEN 1 THEN 'NULLS LAST' WHEN 2 THEN 'NULLS FIRST' END)"
            ));
        }
    }

    #[test]
    fn operator_classes_and_collations_per_key() {
        assert_eq!(opclasses(None), None);
        assert_eq!(opclasses(Some("")), None);
        assert_eq!(opclasses(Some("\u{1f}")), None, "every key on the defaults");
        assert_eq!(
            opclasses(Some("text_pattern_ops\u{1f}")),
            Some(vec!["text_pattern_ops".to_string(), String::new()])
        );
        assert_eq!(opclasses(Some("COLLATE \"C\"")), Some(vec!["COLLATE \"C\"".to_string()]));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_server_with_declarative_partitioning_can_name_a_tables_parent() {
        for (version, supported) in [(90_600, false), (100_000, true)] {
            let query = table_query(version, SizeRead::CatalogEstimate, Which::First(MAX_RESULT_ROWS));
            assert_eq!(query.contains("c.relispartition"), supported);
            assert_eq!(query.contains("NULL::text AS partition_of"), !supported);
        }
    }

    /// Only a few of the oldest tables take the place of a large one, and the changelog says how many.
    #[test]
    fn a_list_without_room_for_all_tables_begins_with_the_hundred_oldest() {
        let sql = table_query(180_000, SizeRead::CatalogEstimate, Which::First(MAX_RESULT_ROWS));
        let oldest = "ORDER BY row_number() OVER (ORDER BY age(NULLIF(k.relfrozenxid, '0')) DESC NULLS LAST) > 100, ";
        assert_eq!(sql.matches(oldest).count(), 1, "{sql}");
    }

    /// An index of a partitioned table is created and dropped with other statements than any other.
    #[test]
    fn a_table_with_partitions_says_so() {
        let kind = |relation: Option<&str>| {
            let properties = relation.map(|kind| ("relation_kind".to_owned(), kind.to_owned()));
            project_table(&properties.into_iter().collect(), |_| None).kind
        };
        assert_eq!(kind(Some("p")).as_deref(), Some(PARTITIONED_TABLE_KIND));
        assert_eq!([Some("r"), Some("m"), None].map(kind), [None, None, None]);
    }

    #[test]
    fn retained_sequence_projects_exact_signed_limits_only_after_first_value() {
        let mut values = BTreeMap::from([
            ("name".into(), "public.slot_sequence".into()),
            ("step".into(), "-1".into()),
            ("min_value".into(), "-9223372036854775808".into()),
            ("max_value".into(), "9223372036854775807".into()),
        ]);
        assert!(project_sequence(&values).is_none());
        values.insert("current_value".into(), "-9223372036854775807".into());
        let sequence = project_sequence(&values).unwrap();
        assert_eq!(sequence.current, "-9223372036854775807");
        assert_eq!(sequence.minimum, "-9223372036854775808");
        assert_eq!(sequence.increment, "-1");
    }

    #[test]
    fn rows_after_a_statistics_reset_come_from_the_planner() {
        // No vacuum or analyze since the counters started: n_live_tup counts only inserts minus deletes since.
        assert!(ROWS_SQL.contains("s.last_autoanalyze IS NULL THEN greatest(c.reltuples, s.n_live_tup)"));
        assert!(ROWS_SQL.contains("WHEN c.relkind = 'p' THEN NULL"));
        let parent = partition_parent("c");
        assert!(parent.contains("c.relispartition") && parent.contains("ih.inhrelid = c.oid"), "{parent}");
    }
}

/// Portable consumer evidence from the original index. Redacted or missing predicates are handled by the receipt owner.
pub fn project_archived_index(
    properties: &BTreeMap<String, String>,
    table_oid: &str,
    texts: crate::family::retained_catalog::IndexTexts,
    columns: &crate::family::retained_catalog::ColumnNames<'_>,
    counter: impl Fn(&str) -> Option<f64>,
) -> Option<IndexStat> {
    let prop = |name| properties.get(name).cloned().unwrap_or_default();
    let index_name = prop("index_name");
    let (key_cols, include_cols) = crate::family::retained_catalog::IndexColumns {
        attributes: properties.get("native_keys")?,
        key_count: properties.get("native_key_count")?,
        attribute_count: None,
        options: properties.get("native_options")?,
        expressions: texts.expressions.as_deref(),
    }
    .resolve(table_oid, columns)?;
    use crate::family::retained_catalog::recorded_flag;
    let valid = recorded_flag(properties, "native_valid")?;
    let ready = recorded_flag(properties, "indisready")?;
    let build = IndexBuild::of(valid && ready, properties.get(ANSWER).map(String::as_str));
    let reads = counter("idx_scan").filter(|_| build.counts_reads());
    let opclasses = crate::family::catalog::archived_index_opclasses(properties, key_cols.len());
    let schema = prop("schema_name");
    let table = prop("table_name");
    Some(IndexStat {
        filter_facts: None,
        schema,
        table,
        name: index_name,
        kind: prop("kind"),
        columns: key_cols,
        include: include_cols,
        filter: texts.filter,
        is_unique: recorded_flag(properties, "indisunique")?,
        is_primary_key: recorded_flag(properties, "indisprimary")?,
        is_exclusion: recorded_flag(properties, "indisexclusion")?,
        is_clustered: false,
        is_disabled: build.is_disabled(),
        state: build.state(),
        maintained: Some(ready),
        has_statistics: None,
        size_bytes: counter("estimated_bytes"),
        reads,
        writes: None,
        seeks: None,
        scans: reads,
        lookups: None,
        last_read: None,
        definition: None,
        created_at_latest: None,
        unread_days: None,
        partition_of: properties.get("partition_of").cloned(),
        missing_parts: index_parts::missing(properties.get(MISSING).map(String::as_str)),
        opclasses,
        counters_since: None,
    })
}

pub const SEQUENCES_SOURCE: &str = "pg_sequences";
pub const SEQUENCE_OBJECT: &str = "sequence";

pub struct SequenceEvidence {
    pub identity: NativeIdentity,
    pub properties: BTreeMap<String, String>,
}

pub fn decode_sequence(row: &impl NativeRow) -> Result<SequenceEvidence> {
    let identity = NativeIdentity::new(integer(row, "sequence_oid")?.to_string())
        .qualified("database_oid", integer(row, "database_oid")?.to_string());
    let mut properties = BTreeMap::new();
    for name in ["name", "table_name", "current_value", "step", "min_value", "max_value", "cycle"] {
        if let Some(value) = row.value(name).flatten().map(str::to_owned) {
            properties.insert(name.into(), value);
        }
    }
    for name in ["current_value", "step", "min_value", "max_value"] {
        if let Some(value) = properties.get(name) {
            value.parse::<i64>().map_err(|_| invalid())?;
        }
    }
    Ok(SequenceEvidence { identity, properties })
}

/// Portable allocation bounds from the original signed sequence values.
pub fn project_sequence(values: &BTreeMap<String, String>) -> Option<culprit_model::resources::SequenceCapacity> {
    Some(culprit_model::resources::SequenceCapacity {
        name: values.get("name")?.clone(),
        table: values.get("table_name").cloned(),
        current: values.get("current_value")?.clone(),
        increment: values.get("step")?.clone(),
        minimum: values.get("min_value")?.clone(),
        maximum: values.get("max_value")?.clone(),
        cycles: values.get("cycle").is_some_and(|value| value == "t" || value == "true"),
        allocated: true,
    })
}

/// Project validation evidence under the native inheritance rules for this catalog.
pub fn project_check_constraint(
    properties: &BTreeMap<String, String>,
) -> Option<culprit_model::catalog::ConstraintIssue> {
    crate::family::catalog::project_constraint_issue(properties, culprit_model::catalog::ConstraintKind::Check, true)
}
