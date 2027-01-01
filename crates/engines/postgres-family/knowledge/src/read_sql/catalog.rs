//! Catalog membership and definition projections. Storage and index usage remain owner evidence.

use std::collections::BTreeMap;

use crate::rights;
use culprit_model::{
    Bounded, Counter, Result,
    catalog::{ColumnInfo, ConstraintIssue, ConstraintKind, ForeignKey},
    error::Held,
};

pub use culprit_protocol::CatalogDefinitionKind as DefinitionKind;

/// The identity carried by a selected catalog result, shared by both family members.
pub trait DefinitionIdentity {
    fn source(self) -> &'static str;
    fn object_type(self) -> &'static str;
}

impl DefinitionIdentity for DefinitionKind {
    fn source(self) -> &'static str {
        source_of(self)
    }
    fn object_type(self) -> &'static str {
        object_type_of(self)
    }
}

/// The view that has the definitions. A declaration says it at compile time.
pub const fn source_of(kind: DefinitionKind) -> &'static str {
    match kind {
        DefinitionKind::Columns => "pg_attribute",
        DefinitionKind::ForeignKeys
        | DefinitionKind::Checks
        | DefinitionKind::UnvalidatedChecks
        | DefinitionKind::UnvalidatedConstraints => "pg_constraint",
        DefinitionKind::Objects | DefinitionKind::Partitions => "pg_class",
        DefinitionKind::Triggers => "pg_trigger",
        DefinitionKind::Statistics => "pg_stats",
    }
}

/// What a saved row calls an object of this kind.
pub const fn object_type_of(kind: DefinitionKind) -> &'static str {
    match kind {
        DefinitionKind::Columns => "column",
        DefinitionKind::ForeignKeys => "foreign-key",
        DefinitionKind::Checks | DefinitionKind::UnvalidatedChecks => "check-constraint",
        DefinitionKind::UnvalidatedConstraints => "constraint",
        DefinitionKind::Objects => "relation",
        DefinitionKind::Triggers => "trigger",
        DefinitionKind::Partitions => "partition",
        DefinitionKind::Statistics => "column-statistics",
    }
}

/// One catalog declaration used by both scan sessions and selected pagers.
/// The provider supplies its observed compatibility version and retains the session.
#[derive(Clone, Copy)]
pub struct DefinitionRead {
    kind: DefinitionKind,
    version: u32,
    text: DefinitionText,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum DefinitionText {
    Withheld,
    Observed,
}

impl DefinitionRead {
    pub fn new(kind: DefinitionKind, version: u32, text: DefinitionText) -> Self {
        Self { kind, version, text }
    }

    pub fn sql(self, limit: usize) -> String {
        definitions(self.kind, self.version, self.text == DefinitionText::Observed, First::Oldest, limit)
    }

    pub fn decode(self, row: &impl culprit_protocol::NativeRow) -> Result<CatalogRow> {
        let native_id = required(row, "native_id")?.to_owned();
        let values: BTreeMap<String, serde_json::Value> =
            serde_json::from_str(required(row, "native_values")?).map_err(|_| invalid())?;
        let mut properties = BTreeMap::new();
        for (name, value) in values {
            let value = match value {
                serde_json::Value::Null => continue,
                serde_json::Value::String(value) => value,
                encoded => serde_json::to_string(&encoded).map_err(|_| invalid())?,
            };
            properties.insert(name, value);
        }
        let digests = take_digests(&mut properties, [("definition_md5", "definition"), ("condition_md5", "condition")]);
        let definition = row.value("definition").ok_or_else(invalid)?.map(str::to_owned);
        if self.text == DefinitionText::Withheld && definition.is_some() {
            return Err(invalid());
        }
        let has_definition = flag(row, "has_definition")?;
        // This is the current native catalog envelope's property budget. The driver
        // independently charges the unprojected byte and row counts.
        if !culprit_model::NativeIdentity::new(&native_id).is_valid()
            || properties.len() > 64
            || !properties
                .iter()
                .all(|(key, value)| culprit_model::ids::valid_evidence_key(key) && value.len() <= 16 * 1024)
        {
            return Err(invalid());
        }
        Ok(CatalogRow { native_id, properties, digests, definition, has_definition })
    }

    /// The rows of the largest tables. The read asks for no more rows than a session takes: one more would stop the
    /// statement, and end its connection.
    pub async fn acquire<R, F>(self, query: impl FnOnce(String, usize) -> F) -> Result<Bounded<CatalogRow>>
    where
        R: culprit_protocol::NativeRow,
        F: std::future::Future<Output = Result<Vec<R>>>,
    {
        let limit = culprit_model::limits::MAX_RESULT_ROWS;
        let sql = definitions(self.kind, self.version, self.text == DefinitionText::Observed, First::Largest, limit);
        let rows = query(sql, limit).await?;
        if rows.len() > limit {
            return Err(culprit_protocol::CollectionStop::RowLimit.error());
        }
        let rows = rows.iter().map(|row| self.decode(row)).collect::<Result<_>>()?;
        Ok(Bounded::of_groups(rows, limit - 1, |a: &CatalogRow, b| {
            a.relation().is_some() && a.relation() == b.relation()
        }))
    }
}

/// Moves what the server digested out of the names, flags and numbers of a row. `columns` pairs the column of a digest
/// with what it covers.
pub fn take_digests<const N: usize>(
    properties: &mut BTreeMap<String, String>,
    columns: [(&str, &str); N],
) -> BTreeMap<String, culprit_model::OriginalDigest> {
    let digests = columns.map(|(column, covers)| Some((covers.to_owned(), properties.remove(column)?.into())));
    digests.into_iter().flatten().collect()
}

fn required<'a>(row: &'a impl culprit_protocol::NativeRow, field: &str) -> Result<&'a str> {
    row.value(field).flatten().filter(|value| !value.is_empty()).ok_or_else(invalid)
}

fn flag(row: &impl culprit_protocol::NativeRow, field: &str) -> Result<bool> {
    match row.value(field).flatten() {
        Some("t" | "true" | "on" | "1") => Ok(true),
        Some("f" | "false" | "off" | "0") => Ok(false),
        _ => Err(invalid()),
    }
}

fn invalid() -> culprit_model::Error {
    culprit_protocol::CollectionStop::InvalidPage.error()
}

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize, ts_rs::TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct TableRow {
    pub relation_oid: u32,
    pub schema_name: String,
    pub table_name: String,
    pub relation_kind: String,
    pub planner_rows: Option<f64>,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize, ts_rs::TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct IndexRow {
    pub index_oid: u32,
    pub relation_oid: u32,
    pub schema_name: String,
    pub table_name: String,
    pub index_name: String,
    pub access_method: String,
    pub key_ordinals: Vec<i16>,
    pub ready: bool,
    pub valid: bool,
    pub is_unique: bool,
    pub is_primary: bool,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize, ts_rs::TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct CatalogRow {
    pub native_id: String,
    pub properties: std::collections::BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    #[ts(as = "Option<std::collections::BTreeMap<String, culprit_model::OriginalDigest>>", optional)]
    pub digests: std::collections::BTreeMap<String, culprit_model::OriginalDigest>,
    pub definition: Option<String>,
    pub has_definition: bool,
}

impl CatalogRow {
    /// The table that the row belongs to.
    fn relation(&self) -> Option<&str> {
        self.properties.get("relation_oid").map(String::as_str)
    }

    /// Bind one selected family row to its admitted database. Retained catalogs never carry private DDL.
    pub fn bind(
        self,
        kind: DefinitionKind,
        database_oid: &str,
    ) -> Result<culprit_model::catalog::NativeCatalogDefinition> {
        use culprit_model::{
            NativeIdentity,
            catalog::{CatalogExpression, NativeCatalogDefinition},
            plan::{DefinitionPayload, PayloadUnavailable},
        };
        if self.definition.is_some() {
            return Err(invalid());
        }
        let definition = self.has_definition.then_some(CatalogExpression {
            native_sha256: None,
            payload: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
        });
        let value = NativeCatalogDefinition {
            identity: NativeIdentity::new(self.native_id).qualified("database_oid", database_oid),
            object_type: kind.object_type().into(),
            properties: self.properties,
            definition,
            predicate: None,
            digests: self.digests,
        };
        value.is_valid().then_some(value).ok_or_else(invalid)
    }
}

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize, ts_rs::TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct SequenceRow {
    pub sequence_oid: u32,
    pub database_oid: u32,
    pub name: String,
    pub table_name: Option<String>,
    pub current_value: Option<String>,
    pub step: String,
    pub min_value: String,
    pub max_value: String,
    pub cycle: bool,
}

impl SequenceRow {
    /// Signed sequence bounds are independent of whether the login can see its current value.
    pub fn remaining(&self) -> Option<Counter> {
        let current = i128::from(self.current_value.as_deref()?.parse::<i64>().ok()?);
        let step = i128::from(self.step.parse::<i64>().ok()?);
        let low = i128::from(self.min_value.parse::<i64>().ok()?);
        let high = i128::from(self.max_value.parse::<i64>().ok()?);
        if self.cycle || step == 0 || current < low || current > high {
            return None;
        }
        let distance = if step > 0 { high - current } else { current - low };
        Some(Counter::new(u64::try_from(distance / step.abs()).ok()?))
    }
}

pub fn tables(limit: u32) -> String {
    format!("SELECT c.oid::text AS relation_oid,n.nspname AS schema_name,c.relname AS table_name,
        c.relkind::text AS relation_kind,CASE WHEN c.reltuples>=0 AND c.relkind<>'p' THEN c.reltuples::float8 END AS planner_rows
        FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
        WHERE c.relkind IN ('r','p','m') AND {USER_SCHEMA} ORDER BY c.oid LIMIT {}", super::bounded_rows(limit))
}

pub fn indexes(limit: u32) -> String {
    format!(
        "SELECT i.indexrelid::text AS index_oid,i.indrelid::text AS relation_oid,n.nspname AS schema_name,
        t.relname AS table_name,c.relname AS index_name,a.amname AS access_method,i.indkey::text AS key_ordinals,
        i.indisready AS ready,i.indisvalid AS valid,i.indisunique AS is_unique,i.indisprimary AS is_primary
        FROM pg_catalog.pg_index i JOIN pg_catalog.pg_class c ON c.oid=i.indexrelid
        JOIN pg_catalog.pg_class t ON t.oid=i.indrelid JOIN pg_catalog.pg_namespace n ON n.oid=t.relnamespace
        JOIN pg_catalog.pg_am a ON a.oid=c.relam
        WHERE t.relkind IN ('r','p','m') AND {USER_SCHEMA} ORDER BY i.indexrelid LIMIT {}",
        super::bounded_rows(limit)
    )
}

pub const USER_SCHEMA: &str = "n.nspname NOT IN ('pg_catalog','information_schema') AND n.nspname NOT LIKE 'pg\\_toast%' AND n.nspname NOT LIKE 'pg\\_temp%'";

/// The order of a list of tables or indexes that can end at a limit, by their row `c` of `pg_class`. The size comes from the
/// catalog, because a function would ask the storage for each of them. A partitioned one has no size of its own, and
/// statements name it and not its partitions. Nobody knows yet how large a new table is, so the newest of the small ones
/// come first.
pub fn largest_first(c: &str) -> String {
    format!("{c}.relkind IN ('p','I') DESC,{c}.relpages DESC,abs({c}.reltuples) DESC,{c}.oid DESC")
}

/// Whose rows a list keeps if it ends at its limit.
#[derive(Clone, Copy, PartialEq, Eq)]
enum First {
    /// Two reads that end at the limit have the same first rows, so they can be compared.
    Oldest,
    /// See [`largest_first`].
    Largest,
}

fn definitions(kind: DefinitionKind, version: u32, deparse: bool, first: First, limit: usize) -> String {
    let limit = super::bounded_rows(u32::try_from(limit).unwrap_or(u32::MAX));
    let generated = if version >= 120_000 { "a.attgenerated::text" } else { "NULL::text" };
    let root_constraint = if version >= 110_000 { "c.conparentid=0" } else { "true" };
    let definition = |expression: &str| if deparse { expression.to_owned() } else { "NULL::text".into() };
    let check_filter = if matches!(kind, DefinitionKind::UnvalidatedChecks | DefinitionKind::UnvalidatedConstraints) {
        "AND NOT k.convalidated"
    } else {
        ""
    };
    let check_type =
        if matches!(kind, DefinitionKind::UnvalidatedConstraints) { "k.contype IN ('c','f')" } else { "k.contype='c'" };
    let relation=match kind {
        DefinitionKind::Columns=>format!("SELECT a.attrelid::text||':'||a.attnum::text AS native_id,
            jsonb_build_object('schema_name',n.nspname,'table_name',c.relname,'column_name',a.attname,
            'relation_oid',a.attrelid::text,'ordinal',a.attnum::text,'type_oid',a.atttypid::text,'type_modifier',a.atttypmod::text,
            'data_type',pg_catalog.format_type(a.atttypid,a.atttypmod),'nullable',NOT a.attnotnull,
            'identity',a.attidentity::text,'generated',{generated},'collation_oid',a.attcollation::text,
            'statistics_target',a.attstattarget::text,'definition_md5',md5(d.adbin::text)) AS native_values,
            {} AS definition, (d.adbin IS NOT NULL) AS has_definition
            FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_class c ON c.oid=a.attrelid
            JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
            LEFT JOIN pg_catalog.pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum
            WHERE c.relkind IN ('r','p','m') AND a.attnum>0 AND NOT a.attisdropped AND {USER_SCHEMA}",definition("pg_catalog.pg_get_expr(d.adbin,d.adrelid)")),
        DefinitionKind::ForeignKeys=>format!("SELECT c.oid::text AS native_id,
            jsonb_build_object('name',c.conname,'schema_name',n.nspname,'table_name',t.relname,
            'relation_oid',c.conrelid::text,'ref_schema',rn.nspname,'ref_table',rt.relname,'ref_relation_oid',c.confrelid::text,
            'column_numbers',c.conkey::text,'ref_column_numbers',c.confkey::text,
            'delete_rule',c.confdeltype::text,'update_rule',c.confupdtype::text,'match_type',c.confmatchtype::text,
            'validated',c.convalidated,'deferrable',c.condeferrable,'deferred',c.condeferred,
            'columns',(SELECT json_agg(a.attname ORDER BY u.ord) FROM unnest(c.conkey) WITH ORDINALITY u(attnum,ord) JOIN pg_catalog.pg_attribute a ON a.attrelid=c.conrelid AND a.attnum=u.attnum),
            'ref_columns',(SELECT json_agg(a.attname ORDER BY u.ord) FROM unnest(c.confkey) WITH ORDINALITY u(attnum,ord) JOIN pg_catalog.pg_attribute a ON a.attrelid=c.confrelid AND a.attnum=u.attnum)) AS native_values,
            NULL::text AS definition,false AS has_definition
            FROM pg_catalog.pg_constraint c JOIN pg_catalog.pg_class t ON t.oid=c.conrelid
            JOIN pg_catalog.pg_namespace n ON n.oid=t.relnamespace JOIN pg_catalog.pg_class rt ON rt.oid=c.confrelid
            JOIN pg_catalog.pg_namespace rn ON rn.oid=rt.relnamespace
            WHERE c.contype='f' AND {root_constraint} AND {USER_SCHEMA}"),
        DefinitionKind::Checks|DefinitionKind::UnvalidatedChecks|DefinitionKind::UnvalidatedConstraints=>format!("SELECT k.oid::text AS native_id,
            jsonb_build_object('name',k.conname,'schema_name',n.nspname,'table_name',c.relname,'relation_oid',k.conrelid::text,
            'constraint_type',k.contype::text,'validated',k.convalidated,'no_inherit',k.connoinherit,'inheritance_count',k.coninhcount::text,
            'inheritance_child',EXISTS (SELECT 1 FROM pg_catalog.pg_inherits i WHERE i.inhrelid=c.oid) AND NOT c.relispartition,
            'column_numbers',k.conkey::text,'definition_md5',md5(k.conbin::text)) AS native_values,
            {} AS definition,(k.conbin IS NOT NULL) AS has_definition
            FROM pg_catalog.pg_constraint k JOIN pg_catalog.pg_class c ON c.oid=k.conrelid
            JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE {check_type} AND {USER_SCHEMA} {check_filter}",definition("pg_catalog.pg_get_expr(k.conbin,k.conrelid)")),
        DefinitionKind::Objects|DefinitionKind::Partitions=>format!("SELECT c.oid::text AS native_id,
            jsonb_build_object('name',c.relname,'schema_name',n.nspname,'kind',c.relkind::text,
            'owner_oid',c.relowner::text,'persistence',c.relpersistence::text,'access_method_oid',c.relam::text,
            'replica_identity',c.relreplident::text,'options',c.reloptions::text,'partition_key',p.partattrs::text,
            'partition_strategy',p.partstrat::text,
            'parents',(SELECT array_agg(i.inhparent ORDER BY i.inhseqno)::text FROM pg_catalog.pg_inherits i WHERE i.inhrelid=c.oid)) AS native_values,
            NULL::text AS definition,{} AS has_definition
            FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
            LEFT JOIN pg_catalog.pg_partitioned_table p ON p.partrelid=c.oid
            WHERE c.relkind IN ('r','p','v','m','i','I','S','f') AND {USER_SCHEMA} {}",
            if matches!(kind,DefinitionKind::Partitions) {"c.relpartbound IS NOT NULL"} else {"false"},
            if matches!(kind,DefinitionKind::Partitions) {"AND (c.relispartition OR p.partrelid IS NOT NULL)"} else {""}),
        DefinitionKind::Triggers=>format!("SELECT t.oid::text AS native_id,
            jsonb_build_object('name',t.tgname,'schema_name',n.nspname,'table_name',c.relname,'relation_oid',t.tgrelid::text,
            'function_oid',t.tgfoid::text,'enabled',t.tgenabled::text,'internal',t.tgisinternal,'type',t.tgtype::text,
            'deferrable',t.tgdeferrable,'deferred',t.tginitdeferred,'columns',t.tgattr::text,
            'condition_md5',md5(t.tgqual::text)) AS native_values,NULL::text AS definition,false AS has_definition
            FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_class c ON c.oid=t.tgrelid
            JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE NOT t.tgisinternal AND {USER_SCHEMA}"),
        DefinitionKind::Statistics=>"SELECT c.oid::text||':'||a.attnum::text||':'||s.inherited::text AS native_id,
            jsonb_build_object('schema_name',s.schemaname,'table_name',s.tablename,'column_name',s.attname,
            'inherited',s.inherited,'null_frac',s.null_frac::text,'average_width',s.avg_width::text,
            'distinct_values',s.n_distinct::text,'correlation',s.correlation::text) AS native_values,
            NULL::text AS definition,false AS has_definition FROM pg_catalog.pg_stats s
            JOIN pg_catalog.pg_namespace n ON n.nspname=s.schemaname
            JOIN pg_catalog.pg_class c ON c.relnamespace=n.oid AND c.relname=s.tablename
            JOIN pg_catalog.pg_attribute a ON a.attrelid=c.oid AND a.attname=s.attname
            WHERE s.schemaname NOT IN ('pg_catalog','information_schema')".into(),
    };
    let order = match kind {
        DefinitionKind::Columns => "a.attrelid,a.attnum",
        DefinitionKind::ForeignKeys => "c.conrelid,c.oid",
        DefinitionKind::Checks | DefinitionKind::UnvalidatedChecks | DefinitionKind::UnvalidatedConstraints => {
            "k.conrelid,k.oid"
        }
        DefinitionKind::Objects | DefinitionKind::Partitions => "c.oid",
        DefinitionKind::Triggers => "t.tgrelid,t.oid",
        DefinitionKind::Statistics => "c.oid,a.attnum,s.inherited",
    };
    let largest = match first {
        First::Oldest => String::new(),
        First::Largest => largest_first(if kind == DefinitionKind::ForeignKeys { "t" } else { "c" }) + ",",
    };
    format!(
        "SELECT native_id,native_values::text,definition,has_definition
         FROM ({relation} ORDER BY {largest}{order} LIMIT {limit}) native_catalog"
    )
}

/// The objects of this database about which the server says less to this login, and doesn't say that.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Withheld {
    tables: bool,
    /// Of tables that it may read, but not each of their rows.
    filtered: bool,
    sequences: bool,
}

/// One question for all lists. A name that isn't a sequence would be an error for `has_sequence_privilege`.
pub fn withheld_sql() -> String {
    format!(
        "SELECT COALESCE(pg_catalog.bool_or(NOT o.readable) FILTER (WHERE o.relkind<>'S'),false) AS tables,
        COALESCE(pg_catalog.bool_or(o.readable AND pg_catalog.row_security_active(o.oid)) FILTER (WHERE o.relkind<>'S'),false) AS filtered,
        COALESCE(pg_catalog.bool_or(NOT o.readable) FILTER (WHERE o.relkind='S'),false) AS sequences
        FROM (SELECT c.oid,c.relkind,CASE WHEN c.relkind='S' THEN pg_catalog.has_sequence_privilege(c.oid,'SELECT,USAGE')
            ELSE pg_catalog.has_table_privilege(c.oid,'SELECT') END AS readable
          FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
          WHERE c.relkind IN ('r','p','m','S') AND {USER_SCHEMA}) o"
    )
}

impl Withheld {
    pub async fn read<R, F>(query: impl FnOnce(String, usize) -> F) -> Result<Self>
    where
        R: culprit_protocol::NativeRow,
        F: std::future::Future<Output = Result<Vec<R>>>,
    {
        let rows = query(withheld_sql(), 2).await?;
        let [row] = rows.as_slice() else { return Err(invalid()) };
        Ok(Self { tables: flag(row, "tables")?, filtered: flag(row, "filtered")?, sequences: flag(row, "sequences")? })
    }

    /// Whether the login has this right on every object.
    pub fn held(self, right: &str) -> Held {
        match right {
            rights::EVERY_TABLE if self.tables => Held::No,
            rights::EVERY_TABLE if self.filtered => Held::Lacks(rights::PAST_POLICIES),
            rights::EVERY_SEQUENCE if self.sequences => Held::No,
            rights::EVERY_TABLE | rights::EVERY_SEQUENCE => Held::Yes,
            _ => Held::NotKnown,
        }
    }
}

pub fn project_columns(rows: Vec<CatalogRow>) -> Result<Vec<ColumnInfo>> {
    rows.into_iter().map(|row| project_column(&row.properties, row.definition).ok_or_else(invalid)).collect()
}

pub fn project_foreign_keys(rows: Vec<CatalogRow>) -> Result<Vec<ForeignKey>> {
    rows.iter().map(|row| project_foreign_key(&row.properties).ok_or_else(invalid)).collect()
}

/// Project a column with its explicitly supplied definition, if available.
pub fn project_column(properties: &BTreeMap<String, String>, default: Option<String>) -> Option<ColumnInfo> {
    let prop = |name: &str| properties.get(name).cloned().unwrap_or_default();
    let ordinal = prop("ordinal").parse::<u32>().ok()?;
    Some(ColumnInfo {
        schema: prop("schema_name"),
        table: prop("table_name"),
        name: prop("column_name"),
        data_type: prop("data_type"),
        nullable: prop("nullable") == "true",
        generated: !prop("identity").is_empty()
            || !prop("generated").is_empty()
            || default.as_deref().is_some_and(|value| value.starts_with("nextval(")),
        default,
        ordinal,
    })
}

/// Projects a PostgreSQL/YSQL `NativeCatalogDefinition` (`foreign-key`) into `ForeignKey`.
pub fn project_foreign_key(properties: &BTreeMap<String, String>) -> Option<ForeignKey> {
    let prop = |name: &str| properties.get(name).cloned().unwrap_or_default();
    let columns: Vec<String> = serde_json::from_str(&prop("columns")).ok()?;
    let ref_columns: Vec<String> = serde_json::from_str(&prop("ref_columns")).ok()?;
    Some(ForeignKey {
        name: prop("name"),
        schema: prop("schema_name"),
        table: prop("table_name"),
        columns,
        ref_schema: prop("ref_schema"),
        ref_table: prop("ref_table"),
        ref_columns,
        delete_rule: match prop("delete_rule").as_str() {
            "c" => Some("CASCADE".into()),
            "n" => Some("SET NULL".into()),
            "d" => Some("SET DEFAULT".into()),
            "r" => Some("RESTRICT".into()),
            _ => None,
        },
    })
}

/// Projects an unvalidated PostgreSQL/YSQL constraint (`NOT VALID`) into `ConstraintIssue`.
pub fn project_constraint_issue(
    properties: &BTreeMap<String, String>,
    default_kind: ConstraintKind,
    allow_inheritance_child: bool,
) -> Option<ConstraintIssue> {
    let prop = |name: &str| properties.get(name).cloned().unwrap_or_default();
    if prop("validated") != "false" {
        return None;
    }
    let kind = match prop("constraint_type").as_str() {
        "f" => ConstraintKind::ForeignKey,
        "c" => ConstraintKind::Check,
        _ => default_kind,
    };
    Some(ConstraintIssue {
        schema: prop("schema_name"),
        table: prop("table_name"),
        name: prop("name"),
        kind,
        disabled: false,
        inheritance_child: allow_inheritance_child && prop("inheritance_child") == "true",
    })
}

/// Catalog surfaces shared by both family members' editors.
pub const EDITOR_COLUMNS: &str =
    "/* culprit */ SELECT c.table_schema, c.table_name, t.table_type, c.column_name, c.data_type
               FROM information_schema.columns c
               JOIN information_schema.tables t ON t.table_schema = c.table_schema AND t.table_name = c.table_name
              WHERE c.table_schema NOT IN ('pg_catalog', 'information_schema') AND c.table_schema NOT LIKE 'pg_toast%'
              ORDER BY c.table_schema, c.table_name, c.ordinal_position";
pub const EDITOR_DATABASES: &str =
    "/* culprit */ SELECT datname FROM pg_database WHERE NOT datistemplate ORDER BY datname";

pub const EDITOR_CATALOG: culprit_protocol::editor::EditorCatalogQueries =
    culprit_protocol::editor::EditorCatalogQueries {
        columns: EDITOR_COLUMNS,
        databases: EDITOR_DATABASES,
        supplemental: None,
    };

#[cfg(test)]
mod tests {
    use super::*;

    struct WireRow<'a> {
        values: &'a str,
        definition: Option<&'a str>,
    }

    impl culprit_protocol::NativeRow for WireRow<'_> {
        fn value(&self, field: &str) -> Option<Option<&str>> {
            match field {
                "native_id" => Some(Some("42:1")),
                "native_values" => Some(Some(self.values)),
                "definition" => Some(self.definition),
                "has_definition" => Some(Some("t")),
                _ => None,
            }
        }
    }

    fn ready<T>(future: impl std::future::Future<Output = T>) -> T {
        let mut future = std::pin::pin!(future);
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        match future.as_mut().poll(&mut context) {
            std::task::Poll::Ready(result) => result,
            std::task::Poll::Pending => panic!("the fake native read must be ready"),
        }
    }

    #[test]
    fn one_declared_acquisition_decodes_live_and_withheld_catalog_rows() {
        let scan = DefinitionRead::new(DefinitionKind::Columns, 160_000, DefinitionText::Observed);
        let capture = DefinitionRead::new(DefinitionKind::Columns, 160_000, DefinitionText::Withheld);
        let values =
            r#"{"ordinal":"1","schema_name":"public","table_name":"items","column_name":"id","collation_oid":null}"#;
        let native = ready(scan.acquire(|sql, limit| {
            assert!(sql.contains("pg_catalog.pg_get_expr(d.adbin,d.adrelid)"));
            assert!(sql.ends_with(
                "ORDER BY c.relkind IN ('p','I') DESC,c.relpages DESC,abs(c.reltuples) DESC,c.oid DESC,a.attrelid,a.attnum LIMIT 10000) native_catalog"
            ));
            assert_eq!(limit, culprit_model::limits::MAX_RESULT_ROWS);
            std::future::ready(Ok(vec![WireRow { values, definition: Some("private-default") }]))
        }))
        .unwrap()
        .into_parts()
        .0
        .pop()
        .unwrap();

        assert!(!capture.sql(1_000).contains("pg_catalog.pg_get_expr(d.adbin,d.adrelid)"));
        assert!(capture.sql(1_000).ends_with("ORDER BY a.attrelid,a.attnum LIMIT 1000) native_catalog"));
        let selected = capture.decode(&WireRow { values, definition: None }).unwrap();
        assert_eq!(native.properties, selected.properties);
        assert!(native.definition.is_some() && selected.definition.is_none() && selected.has_definition);
        assert!(!selected.properties.contains_key("collation_oid"));
        assert_eq!(
            project_column(&native.properties, native.definition).unwrap().ordinal,
            project_column(&selected.properties, selected.definition).unwrap().ordinal,
        );
        assert!(capture.decode(&WireRow { values, definition: Some("private-default") }).is_err());
    }

    #[test]
    fn a_list_that_was_cut_has_whole_tables_and_a_failed_read_has_nothing() {
        use culprit_protocol::CollectionStop;
        let read = DefinitionRead::new(DefinitionKind::UnvalidatedConstraints, 150_000, DefinitionText::Withheld);
        let of = |table: &'static str| WireRow { values: table, definition: None };
        let [orders, lines] = [r#"{"relation_oid":"42"}"#, r#"{"relation_oid":"43"}"#].map(|table| move || of(table));
        let limit = culprit_model::limits::MAX_RESULT_ROWS;
        let kept = |rows: Vec<WireRow<'static>>| {
            ready(read.acquire(|_, _| std::future::ready(Ok(rows)))).map(|rows| {
                let (rows, more) = rows.into_parts();
                (rows.len(), more)
            })
        };
        let sent = |first: usize, second: usize| {
            std::iter::repeat_with(orders).take(first).chain(std::iter::repeat_with(lines).take(second)).collect()
        };
        assert_eq!(kept(sent(limit - 1, 0)).unwrap(), (limit - 1, false));
        assert_eq!(kept(sent(limit - 1, 1)).unwrap(), (limit - 1, true), "the last row only says that there are more");
        assert_eq!(kept(sent(limit - 3, 3)).unwrap(), (limit - 3, true), "the second table can have a fourth row");
        assert_eq!(
            kept(sent(limit, 1)).map_err(|error| CollectionStop::from_error(&error)),
            Err(CollectionStop::RowLimit)
        );
        for stop in [CollectionStop::TimedOut, CollectionStop::Cancelled, CollectionStop::CancellationUnconfirmed] {
            let error =
                ready(read.acquire(|_, _| std::future::ready(Err::<Vec<WireRow<'_>>, _>(stop.error())))).unwrap_err();
            assert_eq!(CollectionStop::from_error(&error), stop);
        }
        let malformed =
            ready(read.acquire(|_, _| std::future::ready(Ok(vec![WireRow { values: "not JSON", definition: None }]))))
                .unwrap_err();
        assert_eq!(CollectionStop::from_error(&malformed), CollectionStop::InvalidPage);
    }

    struct Told(&'static [(&'static str, Option<&'static str>)]);
    impl culprit_protocol::NativeRow for Told {
        fn value(&self, field: &str) -> Option<Option<&str>> {
            self.0.iter().find(|(name, _)| *name == field).map(|(_, value)| *value)
        }
    }

    fn withheld(rows: Vec<Told>) -> Result<Withheld> {
        ready(Withheld::read(|sql, limit| {
            assert_eq!((sql, limit), (withheld_sql(), 2));
            std::future::ready(Ok(rows))
        }))
    }

    #[test]
    fn one_answer_says_what_the_server_keeps_back_and_which_right_is_missing() {
        use culprit_model::error::Held::*;
        for (tables, filtered, sequences, of_tables, of_sequences) in [
            ("f", "f", "f", Yes, Yes),
            ("t", "f", "f", No, Yes),
            ("f", "t", "f", Lacks("BYPASSRLS"), Yes),
            ("t", "t", "f", No, Yes),
            ("f", "f", "t", Yes, No),
        ] {
            let row = [("tables", Some(tables)), ("filtered", Some(filtered)), ("sequences", Some(sequences))];
            let withheld = withheld(vec![Told(Box::leak(Box::new(row)))]).unwrap();
            assert_eq!(withheld.held("SELECT ON ALL TABLES"), of_tables, "{row:?}");
            assert_eq!(withheld.held("SELECT ON ALL SEQUENCES"), of_sequences, "{row:?}");
            assert_eq!(withheld.held("pg_read_all_stats"), NotKnown, "that isn't what the question is about");
        }
    }

    #[test]
    fn an_answer_that_nobody_can_read_proves_nothing() {
        const NOTHING: &[(&str, Option<&str>)] =
            &[("tables", Some("f")), ("filtered", Some("f")), ("sequences", Some("f"))];
        for rows in [vec![], vec![Told(&NOTHING[..2])], vec![Told(NOTHING), Told(NOTHING)]] {
            let error = withheld(rows).unwrap_err();
            assert_eq!(
                culprit_protocol::CollectionStop::from_error(&error),
                culprit_protocol::CollectionStop::InvalidPage
            );
        }
    }

    #[test]
    fn catalog_meaning_uses_recorded_columns_and_the_callers_inheritance_policy() {
        let properties = [
            ("ordinal".into(), "2".into()),
            ("column_name".into(), "user_id".into()),
            ("schema_name".into(), "public".into()),
            ("table_name".into(), "events".into()),
            ("nullable".into(), "false".into()),
            ("validated".into(), "false".into()),
            ("inheritance_child".into(), "true".into()),
            ("constraint_type".into(), "f".into()),
            ("columns".into(), r#"["user_id", "region"]"#.into()),
            ("ref_columns".into(), r#"["id", "region"]"#.into()),
            ("delete_rule".into(), "r".into()),
        ]
        .into();
        let column = project_column(&properties, None).unwrap();
        assert_eq!(column.ordinal, 2);
        assert!(column.default.is_none() && !column.generated && !column.nullable);

        let key = project_foreign_key(&properties).unwrap();
        assert_eq!(key.columns, ["user_id", "region"]);
        assert_eq!(key.ref_columns, ["id", "region"]);
        assert_eq!(key.delete_rule.as_deref(), Some("RESTRICT"));
        let parent = project_constraint_issue(&properties, ConstraintKind::Check, false).unwrap();
        let inherited = project_constraint_issue(&properties, ConstraintKind::Check, true).unwrap();
        assert!(matches!(parent.kind, ConstraintKind::ForeignKey));
        assert!(!parent.inheritance_child && inherited.inheritance_child);
        assert_eq!(DefinitionKind::ForeignKeys.source(), "pg_constraint");
        assert_eq!(DefinitionKind::ForeignKeys.object_type(), "foreign-key");
    }
}

/// Where key `k` puts its NULLs, unless that is the default of its direction: last for ASC, first for DESC. An index
/// with another place for them serves another ORDER BY. YugabyteDB marks a hash key with a further bit.
pub const NULL_PLACE: &str = "CASE x.indoption[k - 1] & 3 WHEN 1 THEN 'NULLS LAST' WHEN 2 THEN 'NULLS FIRST' END";

/// Parses a `chr(31)`-separated PostgreSQL/YSQL `key_opclasses` string, returning `None` when every key uses defaults.
pub fn index_opclasses(list: Option<&str>) -> Option<Vec<String>> {
    let keys: Vec<String> = list?.split('\u{1f}').map(|k| k.trim().to_string()).collect();
    keys.iter().any(|k| !k.is_empty()).then_some(keys)
}

/// Reconstructs per-key operator-class/collation markers from archived PostgreSQL/YSQL index catalog properties.
/// Prefers human `key_opclasses` when present (`None` if all keys use defaults); falls back to raw `native_opclasses`
/// and `native_collations` OID vectors on older captures so distinct operator classes never compare equal.
pub fn archived_index_opclasses(
    properties: &std::collections::BTreeMap<String, String>,
    key_count: usize,
) -> Option<Vec<String>> {
    if let Some(raw) = properties.get("key_opclasses") {
        return index_opclasses(Some(raw));
    }
    let opc: Vec<&str> = properties.get("native_opclasses").map_or("", String::as_str).split_whitespace().collect();
    let coll: Vec<&str> = properties.get("native_collations").map_or("", String::as_str).split_whitespace().collect();
    if opc.is_empty() && coll.is_empty() {
        return None;
    }
    let n = key_count.max(opc.len()).max(coll.len());
    Some(
        (0..n)
            .map(|i| format!("oid:{}:{}", opc.get(i).copied().unwrap_or("0"), coll.get(i).copied().unwrap_or("0")))
            .collect(),
    )
}

/// `name` is asked for the number of each column that isn't an expression. Without an answer there is no index.
pub(crate) fn resolve_index_columns(
    key_nums: &[i32],
    key_count: usize,
    options: &[i32],
    expressions: Option<&str>,
    name: impl Fn(u32) -> Option<String>,
) -> Option<(Vec<String>, Vec<String>)> {
    if !(1..=key_nums.len()).contains(&key_count)
        || key_nums.iter().any(|&attnum| attnum < 0)
        || key_nums[key_count..].contains(&0)
        || options.len() != key_count
    {
        return None;
    }
    let mut key_cols = Vec::new();
    let mut include_cols = Vec::new();
    for (pos, &attnum) in key_nums.iter().enumerate() {
        let col_name = if attnum == 0 {
            // Two indexes with the same expressions have the same label, so their keys still compare.
            format!("({}:{pos})", expressions.filter(|label| !label.is_empty())?)
        } else {
            name(u32::try_from(attnum).ok()?)?
        };
        if pos < key_count {
            let desc = (options[pos] & 1) == 1;
            key_cols.push(if desc { format!("{col_name} DESC") } else { col_name });
        } else {
            include_cols.push(col_name);
        }
    }
    Some((key_cols, include_cols))
}

#[cfg(test)]
mod retained_index_tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn retained_index_keys_require_columns_from_the_original_relation() {
        let columns = BTreeMap::from([
            (("42".into(), 1), "tenant_id".into()),
            (("42".into(), 2), "amount".into()),
            (("73".into(), 3), "unrelated".into()),
        ]);
        let name = |number: u32| columns.get(&("42".to_owned(), number)).cloned();
        assert_eq!(
            resolve_index_columns(&[1, 0, 2], 2, &[1, 0], Some("[expression]#1"), name),
            Some((vec!["tenant_id DESC".into(), "([expression]#1:1)".into()], vec!["amount".into()])),
        );
        assert!(resolve_index_columns(&[3], 1, &[0], None, name).is_none());
        assert!(resolve_index_columns(&[1], 1, &[], None, name).is_none());
    }

    #[test]
    fn expression_keys_require_the_original_expression_identity() {
        for digest in [None, Some("")] {
            assert!(resolve_index_columns(&[0], 1, &[0], digest, |_| None).is_none());
        }
    }
}

#[cfg(test)]
mod family_catalog_tests {
    use culprit_model::{
        NativeIdentity,
        plan::{DefinitionPayload, PayloadUnavailable},
    };

    use super::{CatalogRow, DefinitionKind};

    #[test]
    fn catalog_reads_take_neither_a_partition_boundary_nor_its_digest() {
        for kind in [DefinitionKind::Objects, DefinitionKind::Partitions] {
            let sql = super::definitions(kind, 170_000, true, super::First::Oldest, 10);
            assert!(!sql.replace("c.relpartbound IS NOT NULL", "").contains("relpartbound"), "{sql}");
        }
    }

    #[test]
    fn catalog_binding_records_withholding_without_fabricating_a_digest() {
        let row = CatalogRow {
            native_id: "42:1".into(),
            properties: [("column_name".into(), "status".into())].into(),
            definition: None,
            has_definition: true,
            digests: [("definition".to_owned(), "9e107d9d372bb6826bd81d3542a419d6".into())].into(),
        };
        let bound = row.clone().bind(DefinitionKind::Columns, "12").unwrap();
        assert_eq!(bound.identity, NativeIdentity::new("42:1").qualified("database_oid", "12"));
        assert_eq!(bound.object_type, "column");
        assert_eq!(bound.digests, row.digests);
        let expression = bound.definition.unwrap();
        assert!(expression.native_sha256.is_none());
        assert_eq!(expression.payload, DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected });
        let private = CatalogRow { definition: Some("'private'".into()), ..row };
        assert!(private.bind(DefinitionKind::Columns, "12").is_err());
    }
}
