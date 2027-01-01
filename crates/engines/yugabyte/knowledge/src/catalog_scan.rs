//! Scan catalog acquisition and native DocDB storage interpretation.
pub mod archive;

use std::collections::BTreeMap;

use culprit_model::{
    Error, GrammarProfile, Result,
    catalog::{IndexStat, TableStat, TableStorage},
    own_facts::{OwnTable, ShareOwn},
    redact::public,
};
use culprit_protocol::NativeRow;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{
    family::{
        catalog::{IndexRow, TableRow, USER_SCHEMA as USER_RELATIONS, largest_first},
        index_builds::{ANSWER, INCOMPLETE, IndexBuild},
        index_parts::{self, MISSING},
    },
    row::{Columns, invalid},
};

#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_yugabyte_portable::ID)]
pub struct DocdbTable {
    pub tablets: Option<u32>,
    pub hash_key_columns: Option<u32>,
    pub colocated: bool,
    pub tablegroup: Option<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_yugabyte_portable::ID)]
pub struct DocdbIndex {
    pub hash_columns: Vec<String>,
    pub tablets: Option<u32>,
}

/// Names, settings and counts.
impl ShareOwn for DocdbTable {
    fn share(&mut self, _: &GrammarProfile) {
        let Self { tablets, hash_key_columns, colocated, tablegroup } = self;
        public((tablets, hash_key_columns, colocated, tablegroup));
    }
}

/// A plan names the table. Its tablets have no names in SQL.
impl OwnTable for DocdbTable {
    fn parts(&self) -> Vec<(&str, &str)> {
        Vec::new()
    }
}

/// Names and counts.
impl ShareOwn for DocdbIndex {
    fn share(&mut self, _: &GrammarProfile) {
        let Self { hash_columns, tablets } = self;
        public((hash_columns, tablets));
    }
}

impl DocdbIndex {
    /// The hashed columns of a key always come first.
    fn of_key(index: &IndexStat, hashed: usize, tablets: Option<u32>) -> Option<Self> {
        let hash_columns = index.key_names().get(..hashed)?.iter().map(|name| (*name).to_owned()).collect();
        Some(Self { hash_columns, tablets })
    }

    /// What a capture of the indexes says about their sharding. It doesn't have the number of tablets.
    pub fn recorded(properties: &BTreeMap<String, String>, index: &IndexStat) -> Option<Self> {
        /// `INDOPTION_HASH` in YugabyteDB's `pg_index.h`, beside the bits for the order of the other columns.
        const HASHED: i32 = 4;
        let options = properties.get("options")?.split_ascii_whitespace();
        let is_hashed =
            options.map(|option| Some(option.parse::<i32>().ok()? & HASHED != 0)).collect::<Option<Vec<_>>>()?;
        let hashed = is_hashed.iter().take_while(|hashed| **hashed).count();
        if is_hashed[hashed..].contains(&true) {
            return None;
        }
        Self::of_key(index, hashed, None)
    }
}

/// The ordered suffix is usable only after all known hash columns are bound.
/// Missing layout details cannot prove that a distributed index serves a lookup.
pub fn index_key_layout<'a>(
    kind: &str,
    docdb: Option<&'a DocdbIndex>,
) -> culprit_check_kit::index_definition::KeyLayout<'a> {
    use culprit_check_kit::index_definition::KeyLayout;
    match docdb {
        Some(detail) => KeyLayout::HashGroup(&detail.hash_columns),
        None if kind.eq_ignore_ascii_case("lsm") => KeyLayout::Unknown,
        None => KeyLayout::Ordered,
    }
}

/// How many rows a list has without its limit. Each row says it.
pub const ALL_ROWS: &str = "all_rows";

/// One whose build isn't done comes first, because nobody finds it by the size of its table. A new index has no size yet.
fn indexes_first() -> String {
    format!("x.indisready AND x.indisvalid,{},i.oid DESC", largest_first("t"))
}

pub fn tables_sql(limit: usize) -> String {
    format!(
        "SELECT * FROM (SELECT c.oid::text AS relation_oid, n.nspname AS schema, c.relname AS name,
        CASE WHEN c.reltuples >= 0 THEN c.reltuples::float8 END AS rows,
        EXISTS(SELECT 1 FROM pg_index i WHERE i.indrelid=c.oid AND i.indisprimary) AS pk,
        (SELECT pn.nspname || '.' || p.relname FROM pg_inherits inh JOIN pg_class p ON p.oid=inh.inhparent
         JOIN pg_namespace pn ON pn.oid=p.relnamespace WHERE inh.inhrelid=c.oid LIMIT 1) AS parent,
        c.relkind::text AS kind,(count(*) OVER ())::text AS {ALL_ROWS} FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
        WHERE c.relkind IN ('r','p','m') AND {USER_RELATIONS} ORDER BY {} LIMIT {limit}) kept ORDER BY schema,name",
        largest_first("c")
    )
}

/// What the server knows of the build of an index `i`. A build shows only on the node that runs it, and nobody asks all
/// nodes. The index of a partitioned table has none: it's invalid until every partition has its part.
fn build_sql() -> String {
    format!("CASE WHEN i.relkind = 'I' AND NOT x.indisvalid THEN '{INCOMPLETE}' END")
}

pub fn indexes_sql(limit: usize) -> String {
    let (build, missing_parts, first) = (build_sql(), index_parts::missing_sql(), indexes_first());
    format!("SELECT * FROM (SELECT n.nspname AS schema,t.relname AS table,i.relname AS name,am.amname AS kind,
        i.oid::text AS index_oid,t.oid::text AS relation_oid,x.indkey::text AS key_ordinals,
        x.indisprimary AS pk,x.indisunique AS unique,x.indisready AS ready,x.indisvalid AS usable,
        {build} AS {ANSWER},{missing_parts} AS {MISSING},
        pg_get_indexdef(i.oid) AS definition,pg_get_expr(x.indpred,x.indrelid) AS filter,
        (SELECT pn.nspname || '.' || p.relname FROM pg_inherits inh JOIN pg_class p ON p.oid=inh.inhparent
         JOIN pg_namespace pn ON pn.oid=p.relnamespace WHERE inh.inhrelid=i.oid LIMIT 1) AS partition_of,
        array_to_json(ARRAY(SELECT COALESCE(a.attname,pg_get_indexdef(i.oid,k,true)) || CASE WHEN (x.indoption[k-1] & 1)=1 THEN ' DESC' ELSE '' END
          FROM generate_series(1,x.indnkeyatts) k LEFT JOIN pg_attribute a ON a.attrelid=t.oid AND a.attnum=x.indkey[k-1] ORDER BY k))::text AS keys,
        array_to_json(ARRAY(SELECT concat_ws(' ',
          CASE WHEN NOT opc.opcdefault THEN opc.opcname END,
          CASE WHEN x.indcollation[k-1] <> 0 AND x.indcollation[k-1] IS DISTINCT FROM COALESCE(
            (SELECT a.attcollation FROM pg_attribute a WHERE a.attrelid=x.indrelid AND a.attnum=x.indkey[k-1]),100)
            THEN 'COLLATE ' || quote_ident(coll.collname) END, {NULL_PLACE})
          FROM generate_series(1,x.indnkeyatts) k JOIN pg_opclass opc ON opc.oid=x.indclass[k-1]
          LEFT JOIN pg_collation coll ON coll.oid=x.indcollation[k-1] ORDER BY k))::text AS opclasses,
        array_to_json(ARRAY(SELECT a.attname FROM generate_series(x.indnkeyatts+1,x.indnatts) k
          JOIN pg_attribute a ON a.attrelid=t.oid AND a.attnum=x.indkey[k-1] ORDER BY k))::text AS included,
        (count(*) OVER ())::text AS {ALL_ROWS}
        FROM pg_index x JOIN pg_class i ON i.oid=x.indexrelid JOIN pg_class t ON t.oid=x.indrelid
        JOIN pg_namespace n ON n.oid=t.relnamespace JOIN pg_am am ON am.oid=i.relam WHERE i.relkind IN ('i','I') AND {USER_RELATIONS}
        ORDER BY {first} LIMIT {limit}) kept ORDER BY 1,2,3")
}

/// The server is asked about each of them by itself, so the limit comes before that. The rows of a table lie in its primary
/// key, so nobody asks for that one.
fn largest_relations(kinds: &str, limit: usize) -> String {
    format!(
        "(SELECT c.oid,n.nspname AS schema,c.relname AS name,c.relkind AS kind,(count(*) OVER ())::text AS {ALL_ROWS}
        FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE c.relkind IN ({kinds}) AND {USER_RELATIONS}
          AND NOT EXISTS(SELECT 1 FROM pg_index x WHERE x.indexrelid=c.oid AND x.indisprimary)
        ORDER BY {} LIMIT {limit}) kept",
        largest_first("c")
    )
}

pub fn properties_sql(limit: usize) -> String {
    format!(
        "SELECT kept.schema,kept.name,kept.{ALL_ROWS},p.* FROM {} CROSS JOIN LATERAL yb_table_properties(kept.oid) p",
        largest_relations("'r','p','m','i','I'", limit)
    )
}

/// Only partitions hold rows, so nobody asks for the size of a partitioned table or its indexes.
pub fn sizes_sql(limit: usize) -> String {
    format!(
        "SELECT kept.schema,kept.name,kept.{ALL_ROWS},kept.kind::text AS kind,
        pg_table_size(kept.oid)::float8 AS data,
        CASE WHEN kept.kind <> 'i' THEN pg_indexes_size(kept.oid)::float8 END AS indexes,
        CASE WHEN kept.kind <> 'i' THEN pg_total_relation_size(kept.oid)::float8 END AS total FROM {}",
        largest_relations("'r','m','i'", limit)
    )
}

/// What a scan calls a table of this kind of `pg_class`.
fn table_kind(relation_kind: &str) -> &'static str {
    if relation_kind == "p" { culprit_yugabyte_portable::PARTITIONED_TABLE_KIND } else { "docdb" }
}

pub fn table(row: &impl NativeRow) -> Result<TableStat> {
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
        kind: Some(table_kind(&native.relation_kind).into()),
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
        in_row_bytes: None,
        lob_bytes: None,
        overflow_bytes: None,
        counters_since: None,
        counted_from: None,
        unfinished_index_operation: None,
        definition: None,
    })
}

pub fn index(row: &impl NativeRow) -> Result<IndexStat> {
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
            .ok_or_else(invalid)?
            .split_ascii_whitespace()
            .map(|ordinal| ordinal.parse().map_err(|_| invalid()))
            .collect::<Result<_>>()?,
        is_primary: c.flag("pk")?,
        is_unique: c.flag("unique")?,
        ready: c.flag("ready")?,
        valid: c.flag("usable")?,
    };
    let build = IndexBuild::of(native.valid && native.ready, c.value(ANSWER)?);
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
        is_exclusion: false,
        is_clustered: native.is_primary,
        is_unique: native.is_unique,
        is_disabled: build.is_disabled(),
        maintained: Some(native.ready),
        state: build.state(),
        has_statistics: None,
        size_bytes: None,
        reads: None,
        writes: None,
        seeks: None,
        scans: None,
        lookups: None,
        last_read: None,
        created_at_latest: None,
        unread_days: None,
        counters_since: None,
        filter_facts: None,
        missing_parts: index_parts::missing(c.value(MISSING)?),
    })
}

pub struct TableEvidence {
    pub schema: String,
    pub name: String,
    pub facts: DocdbTable,
}

pub struct IndexEvidence {
    pub schema: String,
    pub table: String,
    pub name: String,
    pub facts: DocdbIndex,
}

#[derive(Default)]
pub struct DocdbStorage {
    tables: BTreeMap<usize, TableEvidence>,
    indexes: BTreeMap<usize, IndexEvidence>,
}

impl DocdbStorage {
    pub fn into_parts(self) -> (BTreeMap<usize, TableEvidence>, BTreeMap<usize, IndexEvidence>) {
        (self.tables, self.indexes)
    }
}

/// A missing property leaves storage unqualified. Colocated objects do not own
/// the size of their table group and a primary index uses the base table's sharding.
pub fn apply_storage(
    tables: &mut [TableStat],
    indexes: &mut [IndexStat],
    properties: &[impl NativeRow],
    sizes: &[impl NativeRow],
) -> DocdbStorage {
    let by_name = |schema: Option<&str>, name: Option<&str>| {
        (schema.unwrap_or_default().to_owned(), name.unwrap_or_default().to_owned())
    };
    let properties: BTreeMap<_, _> =
        properties.iter().map(|r| (by_name(r.value("schema").flatten(), r.value("name").flatten()), r)).collect();
    let sizes: BTreeMap<_, _> =
        sizes.iter().map(|r| (by_name(r.value("schema").flatten(), r.value("name").flatten()), r)).collect();
    let mut storage = DocdbStorage::default();
    let mut table_properties = BTreeMap::new();
    for (position, table) in tables.iter_mut().enumerate() {
        let key = (table.schema.clone(), table.name.clone());
        let Some(row) = properties.get(&key) else { continue };
        let Some(colocated) = row.value("is_colocated").flatten() else { continue };
        let native = DocdbTable {
            tablets: row.value("num_tablets").flatten().and_then(|v| v.parse().ok()),
            hash_key_columns: row.value("num_hash_key_columns").flatten().and_then(|v| v.parse().ok()),
            colocated: matches!(colocated, "t" | "true" | "on" | "1"),
            tablegroup: row.value("tablegroup_oid").flatten().map(str::to_owned),
        };
        table.storage = Some(TableStorage::default());
        if !native.colocated
            && let Some(row) = sizes.get(&key)
        {
            table.data_bytes = size(*row, "data");
            table.index_bytes = size(*row, "indexes");
            table.total_bytes = size(*row, "total");
        }
        table_properties.insert(key, (native.hash_key_columns, native.tablets));
        storage
            .tables
            .insert(position, TableEvidence { schema: table.schema.clone(), name: table.name.clone(), facts: native });
    }
    for (position, index) in indexes.iter_mut().enumerate() {
        let key = (index.schema.clone(), index.name.clone());
        let row = properties.get(&key).copied();
        let data = if index.is_primary_key {
            table_properties.get(&(index.schema.clone(), index.table.clone())).copied()
        } else {
            row.map(|row| {
                (
                    row.value("num_hash_key_columns").flatten().and_then(|value| value.parse().ok()),
                    row.value("num_tablets").flatten().and_then(|value| value.parse().ok()),
                )
            })
        };
        if let Some((Some(hash_keys), tablets)) = data
            && let Some(facts) = DocdbIndex::of_key(index, hash_keys as usize, tablets)
        {
            storage.indexes.insert(
                position,
                IndexEvidence {
                    schema: index.schema.clone(),
                    table: index.table.clone(),
                    name: index.name.clone(),
                    facts,
                },
            );
        }
        if !index.is_primary_key
            && row
                .and_then(|row| row.value("is_colocated").flatten())
                .is_some_and(|value| !matches!(value, "t" | "true" | "on" | "1"))
        {
            index.size_bytes = sizes.get(&key).and_then(|r| size(*r, "data"));
        }
    }
    storage
}

fn size(row: &impl NativeRow, field: &str) -> Option<f64> {
    row.value(field).flatten()?.trim().parse::<f64>().ok().filter(|value| value.is_finite())
}

/// Selected catalog originals carry identities and native catalog values. Private DDL
/// belongs to the scan only, so neither of these projections selects it.
#[derive(Clone, Copy)]
pub enum OriginalRelation {
    Table,
    Index,
}

pub struct OriginalCatalogRow {
    pub identity: culprit_model::NativeIdentity,
    pub relation: OriginalRelation,
    pub properties: BTreeMap<String, String>,
    pub digests: BTreeMap<String, culprit_model::OriginalDigest>,
    pub estimate: Option<f64>,
    /// Only of an index.
    pub reads: Option<NodeReads>,
}

/// How often the node that listed an index has read it.
pub struct NodeReads {
    pub count: u64,
    /// It counts at least since then.
    pub since: Option<String>,
}

impl OriginalRelation {
    pub fn object_type(self) -> &'static str {
        match self {
            Self::Table => "docdb-table",
            Self::Index => "docdb-index",
        }
    }

    /// A node keeps no catalog of its own that a new session could use, so each row that a statement looks up by itself can
    /// cost a question to the master. With 2,000 tables, that took 12 s for the indexes, and joining whole sets takes less
    /// than one. `all_rows` says how many the database has, also if the limit leaves out some of them. Nobody compares a
    /// list that was cut with another one, so its order can follow what matters most.
    pub fn sql(self, limit: usize) -> String {
        match self {
            Self::Table => format!(
                "SELECT c.oid::text AS native_id,n.nspname AS schema_name,c.relname AS name,c.relkind::text AS kind,
                keys.indrelid IS NOT NULL AS has_pk,parents.partition_of,
                c.relpersistence::text AS persistence,c.relowner::text AS owner_oid,c.reltuples::text AS row_estimate,
                (count(*) OVER ())::text AS {ALL_ROWS}
                FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
                LEFT JOIN (SELECT x.indrelid FROM pg_catalog.pg_index x WHERE x.indisprimary) keys ON keys.indrelid=c.oid
                LEFT JOIN ({PARENTS}) parents ON parents.inhrelid=c.oid
                WHERE c.relkind IN ('r','p','m') AND {USER_SCHEMA} ORDER BY {} LIMIT {limit}",
                largest_first("c")
            ),
            Self::Index => format!(
                "SELECT i.oid::text AS native_id,{build} AS {ANSWER},{missing_parts} AS {MISSING},
                n.nspname AS schema_name,i.relname AS name,t.relname AS table_name,
                x.indrelid::text AS relation_oid,am.amname AS access_method,
                x.indisprimary AS \"primary\",x.indisunique AS \"unique\",x.indisready AS ready,x.indisvalid AS valid,
                x.indkey::text AS key_numbers,x.indnkeyatts::text AS key_count,x.indnatts::text AS attribute_count,
                x.indoption::text AS options,x.indclass::text AS native_opclasses,x.indcollation::text AS native_collations,
                keys.key_opclasses,parents.partition_of,
                md5(x.indexprs::text) AS expression_md5,md5(x.indpred::text) AS predicate_md5,
                CASE WHEN i.relkind='i' THEN pg_catalog.pg_stat_get_numscans(i.oid)::text END AS idx_scan,
                ({COUNTED_SINCE}) AS counted_since,(count(*) OVER ())::text AS {ALL_ROWS}
                FROM pg_catalog.pg_index x JOIN pg_catalog.pg_class i ON i.oid=x.indexrelid
                JOIN pg_catalog.pg_class t ON t.oid=x.indrelid JOIN pg_catalog.pg_namespace n ON n.oid=t.relnamespace
                JOIN pg_catalog.pg_am am ON am.oid=i.relam
                LEFT JOIN (SELECT x.indexrelid,string_agg(concat_ws(' ',
                        CASE WHEN NOT opc.opcdefault THEN opc.opcname END,
                        CASE WHEN x.indcollation[k - 1] <> 0
                              AND x.indcollation[k - 1] IS DISTINCT FROM coalesce(a.attcollation, 100)
                             THEN 'COLLATE ' || quote_ident(coll.collname) END, {NULL_PLACE}), chr(31) ORDER BY k) AS key_opclasses
                     FROM pg_catalog.pg_index x CROSS JOIN LATERAL generate_series(1, x.indnkeyatts) AS k
                     JOIN pg_catalog.pg_opclass opc ON opc.oid = x.indclass[k - 1]
                     LEFT JOIN pg_catalog.pg_collation coll ON coll.oid = x.indcollation[k - 1]
                     LEFT JOIN pg_catalog.pg_attribute a ON a.attrelid = x.indrelid AND a.attnum = x.indkey[k - 1]
                          AND a.attnum > 0 AND a.attcollation <> 0
                     GROUP BY x.indexrelid) keys ON keys.indexrelid=x.indexrelid
                LEFT JOIN ({PARENTS}) parents ON parents.inhrelid=i.oid
                WHERE {USER_SCHEMA} ORDER BY {first} LIMIT {limit}",
                first = indexes_first(),
                build = build_sql(),
                missing_parts = index_parts::missing_sql()
            ),
        }
    }

    /// How many rows the whole list has, also if the read has only the first ones.
    pub fn all_rows(row: &impl NativeRow) -> Result<u64> {
        Columns(row).required(ALL_ROWS)
    }

    pub fn decode(self, row: &impl NativeRow, database_oid: u32) -> Result<OriginalCatalogRow> {
        let c = Columns(row);
        let identity = culprit_model::NativeIdentity::new(c.text("native_id")?)
            .qualified("database_oid", database_oid.to_string());
        let mut properties = relation_properties(self, row)?;
        let digests = crate::family::catalog::take_digests(
            &mut properties,
            [("predicate_md5", "predicate"), ("expression_md5", "expressions")],
        );
        let estimate = match self {
            Self::Table => c.finite("row_estimate")?.filter(|estimate| *estimate >= 0.0),
            Self::Index => None,
        };
        let reads = match self {
            Self::Table => None,
            Self::Index => c.value("idx_scan")?.map(|count| {
                let count = count.parse().map_err(|_| invalid())?;
                Ok::<_, Error>(NodeReads { count, since: c.value("counted_since")?.map(str::to_owned) })
            }),
        };
        Ok(OriginalCatalogRow { identity, relation: self, properties, digests, estimate, reads: reads.transpose()? })
    }
}

use crate::family::catalog::{NULL_PLACE, USER_SCHEMA};

/// Since when a node counts at least. It can keep its counters over a restart, but nobody knows whether it did.
const COUNTED_SINCE: &str = "SELECT pg_catalog.to_char(greatest(pg_catalog.pg_postmaster_start_time(),
    pg_catalog.pg_stat_get_db_stat_reset_time(d.oid)) AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')
    FROM pg_catalog.pg_database d WHERE d.datname=pg_catalog.current_database()";

/// What each partition is a part of. A partition has one parent.
const PARENTS: &str =
    "SELECT inh.inhrelid,min(pn.nspname || '.' || p.relname) AS partition_of FROM pg_catalog.pg_inherits inh
    JOIN pg_catalog.pg_class p ON p.oid=inh.inhparent JOIN pg_catalog.pg_namespace pn ON pn.oid=p.relnamespace
    GROUP BY inh.inhrelid";

fn relation_properties(kind: OriginalRelation, row: &impl NativeRow) -> Result<BTreeMap<String, String>> {
    let c = Columns(row);
    let mut properties = BTreeMap::new();
    let (required, optional, flags, numbers): (&[&str], &[&str], &[&str], &[&str]) = match kind {
        OriginalRelation::Table => {
            (&["schema_name", "name", "kind", "persistence"], &["partition_of"], &["has_pk"], &["owner_oid"])
        }
        OriginalRelation::Index => (
            &["schema_name", "name", "table_name", "access_method"],
            &["key_opclasses", "partition_of", "expression_md5", "predicate_md5", ANSWER],
            &["primary", "unique", "ready", "valid"],
            &["relation_oid", "key_count", "attribute_count"],
        ),
    };
    for name in required {
        properties.insert((*name).to_owned(), c.text(name)?.to_owned());
    }
    for name in optional {
        if let Some(value) = c.value(name)? {
            properties.insert((*name).to_owned(), value.to_owned());
        }
    }
    for name in flags {
        properties.insert((*name).to_owned(), c.flag(name)?.to_string());
    }
    for name in numbers {
        properties.insert((*name).to_owned(), c.required::<u32>(name)?.to_string());
    }
    if matches!(kind, OriginalRelation::Index) {
        if let Some(answer) = c.value(MISSING)? {
            properties.insert(MISSING.into(), index_parts::to_save(answer).ok_or_else(invalid)?);
        }
        for name in ["key_numbers", "options", "native_opclasses", "native_collations"] {
            // Fixed-type native vectors, including their original textual spelling.
            let value = c.value(name)?.ok_or_else(invalid)?;
            if !value.split_ascii_whitespace().all(|element| element.parse::<i64>().is_ok()) {
                return Err(invalid());
            }
            properties.insert(name.to_owned(), value.to_owned());
        }
    }
    Ok(properties)
}

/// Project index keys from the captured relation OIDs and original partition inventory.
pub fn project_archived_index(
    properties: &BTreeMap<String, String>,
    table_oid: &str,
    texts: crate::family::retained_catalog::IndexTexts,
    columns: &crate::family::retained_catalog::ColumnNames<'_>,
    reads: Option<NodeReads>,
) -> Option<IndexStat> {
    use crate::family::{catalog as family_catalog, retained_catalog::recorded_flag};
    let index_name = properties.get("name").cloned().unwrap_or_default();
    let (key_cols, include_cols) = crate::family::retained_catalog::IndexColumns {
        attributes: properties.get("key_numbers")?,
        key_count: properties.get("key_count")?,
        attribute_count: Some(properties.get("attribute_count")?),
        options: properties.get("options")?,
        expressions: texts.expressions.as_deref(),
    }
    .resolve(table_oid, columns)?;
    let primary = recorded_flag(properties, "primary")?;
    let unique = recorded_flag(properties, "unique")?;
    let ready = recorded_flag(properties, "ready")?;
    let valid = recorded_flag(properties, "valid")?;
    let build = IndexBuild::of(valid && ready, properties.get(ANSWER).map(String::as_str));
    let reads = reads.filter(|_| build.counts_reads());
    let count = reads.as_ref().map(|reads| reads.count as f64);
    let schema = properties.get("schema_name").cloned().unwrap_or_default();
    let table = properties.get("table_name").cloned().unwrap_or_default();
    let opclasses = family_catalog::archived_index_opclasses(properties, key_cols.len());
    Some(IndexStat {
        filter_facts: None,
        missing_parts: index_parts::missing(properties.get(MISSING).map(String::as_str)),
        schema,
        table,
        name: index_name,
        kind: properties.get("access_method").cloned().unwrap_or_default(),
        columns: key_cols,
        include: include_cols,
        filter: texts.filter,
        is_unique: unique,
        is_primary_key: primary,
        is_exclusion: false,
        is_clustered: primary,
        is_disabled: build.is_disabled(),
        state: build.state(),
        maintained: Some(ready),
        has_statistics: None,
        size_bytes: None,
        reads: count,
        writes: None,
        seeks: None,
        scans: count,
        lookups: None,
        last_read: None,
        definition: None,
        created_at_latest: None,
        unread_days: None,
        partition_of: properties.get("partition_of").cloned(),
        opclasses,
        counters_since: reads.and_then(|reads| reads.since),
    })
}

/// A retained catalog identifies the logical table. It cannot supply any counter absent from the capture.
fn project_archived_table(props: &BTreeMap<String, String>, estimated_rows: Option<f64>) -> Option<TableStat> {
    let schema = props.get("schema_name").filter(|name| !name.is_empty())?.clone();
    let name = props.get("name").filter(|name| !name.is_empty())?.clone();
    let has_pk = crate::family::retained_catalog::recorded_flag(props, "has_pk")?;
    let kind = Some(table_kind(props.get("kind").map_or("", String::as_str)).into());
    Some(TableStat {
        schema,
        name,
        kind,
        definition: None,
        rows: estimated_rows.filter(|v| v.is_finite() && *v >= 0.0),
        total_bytes: None,
        data_bytes: None,
        index_bytes: None,
        in_row_bytes: None,
        lob_bytes: None,
        overflow_bytes: None,
        has_primary_key: has_pk,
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
        forwarded_fetches: None,
        xid_age: None,
        storage: None,
        partition_of: props.get("partition_of").cloned(),
        counters_since: None,
        counted_from: None,
        unfinished_index_operation: None,
    })
}

/// Project validation evidence under the native inheritance rules for this catalog.
pub fn project_check_constraint(
    properties: &BTreeMap<String, String>,
) -> Option<culprit_model::catalog::ConstraintIssue> {
    crate::family::catalog::project_constraint_issue(properties, culprit_model::catalog::ConstraintKind::Check, false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_protocol::text_query::Row;

    #[test]
    fn an_index_says_how_often_its_node_read_it() {
        let row = |changes: &[(&str, Option<&str>)]| {
            let shape = [
                ("native_id", Some("24")),
                ("schema_name", Some("shop")),
                ("name", Some("orders_at")),
                ("table_name", Some("orders")),
                ("access_method", Some("lsm")),
                ("relation_oid", Some("23")),
                ("primary", Some("f")),
                ("unique", Some("f")),
                ("ready", Some("t")),
                ("valid", Some("t")),
                ("key_numbers", Some("2")),
                ("key_count", Some("1")),
                ("attribute_count", Some("1")),
                ("options", Some("0")),
                ("native_opclasses", Some("1978")),
                ("native_collations", Some("0")),
                ("key_opclasses", None),
                ("partition_of", None),
                ("expression_md5", None),
                ("predicate_md5", None),
                (crate::family::index_builds::ANSWER, None),
                (crate::family::index_parts::MISSING, None),
            ];
            let fields = shape.iter().chain(changes);
            Row::from_fields(fields.map(|(name, value)| ((*name).to_owned(), value.map(str::to_owned))))
        };
        let since = "2026-05-01T00:00:00Z";
        let decode = |changes: &[(&str, Option<&str>)]| OriginalRelation::Index.decode(&row(changes), 41);
        let read = decode(&[("idx_scan", Some("7")), ("counted_since", Some(since))]).unwrap().reads.unwrap();
        assert_eq!((read.count, read.since.as_deref()), (7, Some(since)));
        // One without storage of its own, because its partitions have it.
        assert!(decode(&[("idx_scan", None), ("counted_since", Some(since))]).unwrap().reads.is_none());
        assert!(decode(&[("idx_scan", Some("-1")), ("counted_since", None)]).is_err());
    }

    #[test]
    fn native_table_properties_preserve_false_and_omit_only_explicit_null() {
        let row = Row::from_fields([
            ("native_id".into(), Some("23".into())),
            ("row_estimate".into(), None),
            ("schema_name".into(), Some("shop".into())),
            ("name".into(), Some("orders".into())),
            ("kind".into(), Some("r".into())),
            ("persistence".into(), Some("p".into())),
            ("partition_of".into(), None),
            ("has_pk".into(), Some("f".into())),
            ("owner_oid".into(), Some("42".into())),
        ]);
        let properties = OriginalRelation::Table.decode(&row, 41).unwrap().properties;
        assert_eq!(properties["has_pk"], "false");
        assert_eq!(properties["owner_oid"], "42");
        assert!(!properties.contains_key("partition_of"));
        assert!(OriginalRelation::Table.decode(&Row::from_fields([]), 41).is_err());
    }

    /// The answers are from a node with 2026.1.
    #[test]
    fn the_index_of_a_partitioned_table_says_which_partitions_lack_their_part() {
        const MISSING_ONE: &str = r#"{"count" : 1, "of_a_constraint" : false, "listed" : [{"schema" : "public",
            "table" : "events_1", "partition" : "table", "part_of" : {"index" : {"schema" : "public",
            "name" : "by_kind"}}, "present" : null}], "foreign" : null, "attach_again" : null}"#;
        let read = |usable: &str, build: Option<&str>, missing: Option<&str>| {
            let said = [
                ("index_oid", "16400"),
                ("relation_oid", "16390"),
                ("schema", "public"),
                ("table", "events"),
                ("name", "by_kind"),
                ("kind", "lsm"),
                ("key_ordinals", "3"),
                ("pk", "f"),
                ("unique", "f"),
                ("ready", "t"),
                ("usable", usable),
                ("keys", r#"["kind"]"#),
                ("opclasses", r#"[""]"#),
                ("included", "[]"),
            ];
            let unsaid = ["definition", "filter", "partition_of"].map(|name| (name.to_owned(), None));
            let own =
                [(ANSWER, build), (MISSING, missing)].map(|(name, value)| (name.into(), value.map(str::to_owned)));
            let said = said.map(|(name, value)| (name.to_owned(), Some(value.to_owned())));
            index(&culprit_protocol::text_query::Row::from_fields(said.into_iter().chain(unsaid).chain(own))).unwrap()
        };
        let incomplete = read("f", Some(INCOMPLETE), Some(MISSING_ONE));
        assert_eq!(incomplete.state, Some(culprit_model::IndexState::Incomplete));
        assert_eq!(incomplete.missing_parts.unwrap().listed[0].table, "events_1");
        let complete = read("t", None, None);
        assert_eq!((complete.is_disabled, complete.state, complete.missing_parts), (false, None, None));
        let of_a_partition = read("f", None, None);
        assert_eq!(of_a_partition.state, Some(culprit_model::IndexState::MaybeBuilding), "nobody asked all nodes");
    }

    #[test]
    fn retained_tables_keep_the_partitioned_parent_distinct_from_its_physical_relations() {
        for (kind, expected) in
            [("p", culprit_yugabyte_portable::PARTITIONED_TABLE_KIND), ("r", "docdb"), ("m", "docdb")]
        {
            let properties = [
                ("schema_name".into(), "public".into()),
                ("name".into(), "orders".into()),
                ("has_pk".into(), "t".into()),
                ("kind".into(), kind.into()),
            ]
            .into();
            let table = project_archived_table(&properties, None).unwrap();
            assert_eq!(table.kind.as_deref(), Some(expected));
        }
    }

    #[test]
    fn a_retained_key_compares_collations_only_against_collatable_user_columns() {
        let sql = OriginalRelation::Index.sql(10);
        assert!(sql.contains("a.attnum > 0 AND a.attcollation <> 0"), "{sql}");
    }

    #[test]
    fn both_reads_of_the_indexes_compare_keys_by_all_that_orders_them() {
        for sql in [indexes_sql(10), OriginalRelation::Index.sql(10)] {
            assert!(
                sql.contains(
                    "THEN 'COLLATE ' || quote_ident(coll.collname) END, \
                     CASE x.indoption[k - 1] & 3 WHEN 1 THEN 'NULLS LAST' WHEN 2 THEN 'NULLS FIRST' END)"
                ),
                "{sql}"
            );
        }
    }
}
