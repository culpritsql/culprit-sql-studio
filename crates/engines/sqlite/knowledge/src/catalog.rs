//! File catalog queries and native row contracts. The reader binds pragma arguments.

use culprit_model::{Counter, EngineOwners, Result, catalog::NativeCatalogDefinition};
use culprit_protocol::CollectionStop;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{
    invalid, label,
    selected::{definition, zero_or_one},
    session::{NativeRow, Session},
};

pub mod columns;
pub mod foreign_keys;
pub mod indexes;
pub mod objects;
pub mod sequences;
pub mod statistics;
pub mod tables;
pub mod triggers;

pub const EDITOR_COLUMNS: &str =
    "/* culprit */ SELECT 'main', m.name, CASE m.type WHEN 'view' THEN 'VIEW' ELSE 'BASE TABLE' END, p.name, p.type
               FROM main.sqlite_schema m
               JOIN pragma_table_list t ON t.schema = 'main' AND t.name = m.name AND t.type <> 'shadow'
               JOIN pragma_table_xinfo(CASE WHEN t.type = 'virtual' THEN NULL ELSE m.name END) p
              WHERE m.type IN ('table', 'view') AND m.name NOT LIKE 'sqlite\\_%' ESCAPE '\\' AND p.hidden <> 1
              ORDER BY m.name, p.cid";
pub const EDITOR_DATABASES: &str = "/* culprit */ SELECT name FROM pragma_database_list ORDER BY seq";
pub const EDITOR_VIRTUAL_TABLES: &str =
    "/* culprit */ SELECT name FROM pragma_table_list WHERE schema = 'main' AND type = 'virtual' ORDER BY name";

/// Compatibility builder for callers that still execute unparameterized `Provider::run` SQL.
pub fn editor_virtual_columns(name: &str) -> String {
    let quoted = format!("'{}'", name.replace('\'', "''"));
    format!(
        "/* culprit */ SELECT 'main', {quoted}, 'BASE TABLE', name, type FROM pragma_table_xinfo({quoted}) WHERE hidden <> 1 ORDER BY cid"
    )
}

macro_rules! schema {
    () => {
        "/* culprit */ SELECT s.type, s.name, s.sql, t.type, t.wr, s.tbl_name, s.rootpage
 FROM main.sqlite_schema s LEFT JOIN pragma_table_list t ON t.schema='main' AND t.name=s.name AND s.type='table'
 WHERE s.type IN ('table','index','view','trigger') AND s.name NOT LIKE 'sqlite\\_%' ESCAPE '\\'
 AND coalesce(t.type,'') <> 'shadow' ORDER BY s.name"
    };
}
pub const SCHEMA: &str = schema!();
pub const COLUMNS: &str =
    "/* culprit */ SELECT cid,name,type,\"notnull\",dflt_value,pk,hidden FROM pragma_table_xinfo(?1)";
/// Keep the table census and its key flags in one bounded statement.
pub const TABLES_WITH_KEYS: &str = concat!(
    "/* culprit */ WITH catalog_rows(kind,name,definition,table_kind,without_rowid,table_name,root_page)
         AS (",
    schema!(),
    ")
         SELECT catalog_rows.*,
             CASE WHEN table_kind='table'
                  THEN EXISTS (SELECT 1 FROM pragma_table_xinfo(catalog_rows.name) WHERE pk>0) END
         FROM catalog_rows WHERE kind='table' ORDER BY name"
);

pub const INDEXES: &str = "/* culprit */ SELECT name,\"unique\",origin,partial FROM pragma_index_list(?1)";
pub const INDEX_KEYS: &str =
    "/* culprit */ SELECT seqno,name,\"desc\",coll,cid,key FROM pragma_index_xinfo(?1) WHERE key=1 ORDER BY seqno";
pub const FOREIGN_KEYS: &str = "/* culprit */ SELECT id,seq,\"table\",\"from\",\"to\",on_delete,on_update,match FROM pragma_foreign_key_list(?1) ORDER BY id,seq";
pub const STATISTICS: &str = "/* culprit */ SELECT tbl,idx,stat FROM main.sqlite_stat1";

pub const SCHEMA_CONTAINS: &str = "/* culprit */ SELECT 1 FROM main.sqlite_schema WHERE type='table' AND name=?1";
pub const TRIGGERS: &str =
    "/* culprit */ SELECT name, tbl_name, sql FROM main.sqlite_schema WHERE type = 'trigger' ORDER BY tbl_name, name";

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum ObjectKind {
    Table,
    Index,
    View,
    Trigger,
}

impl ObjectKind {
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Table => "table",
            Self::Index => "index",
            Self::View => "view",
            Self::Trigger => "trigger",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct SchemaRow {
    pub kind: ObjectKind,
    pub name: String,
    pub table: String,
    pub root_page: Option<Counter>,
    pub without_rowid: Option<bool>,
    pub virtual_table: bool,
    /// Original definition is private and is never part of a public catalog row.
    pub definition: Option<String>,
}

impl SchemaRow {
    pub fn is_valid(&self) -> bool {
        label(&self.name)
            && label(&self.table)
            && !self.name.to_ascii_lowercase().starts_with("sqlite_")
            && (!self.virtual_table || self.kind == ObjectKind::Table)
    }

    /// What a capture keeps of it. Its SQL, with every CHECK in it, stays behind. Only the digest tells two versions apart.
    fn recorded(self) -> NativeCatalogDefinition {
        let table_kind = if self.virtual_table { "virtual" } else { "table" };
        let id = self.name.clone();
        let properties = [
            ("name", Some(self.name)),
            ("table_kind", (self.kind == ObjectKind::Table).then(|| table_kind.into())),
            ("without_rowid", self.without_rowid.map(zero_or_one)),
            ("table_name", Some(self.table)),
            ("root_page", self.root_page.map(|page| page.get().to_string())),
        ];
        definition(self.kind.name(), id, properties, self.definition.as_deref())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct ColumnRow {
    pub table: String,
    pub ordinal: u32,
    pub name: String,
    pub declared_type: String,
    pub not_null: bool,
    pub default_expression: Option<String>,
    pub primary_key_position: u32,
    /// 0 is an ordinary column, 1 hidden, 2/3 generated.
    pub hidden: u8,
}

impl ColumnRow {
    pub fn is_valid(&self) -> bool {
        label(&self.table) && label(&self.name) && self.hidden <= 3
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum IndexOrigin {
    Create,
    Unique,
    PrimaryKey,
}

impl IndexOrigin {
    const fn name(self) -> &'static str {
        match self {
            Self::Create => "c",
            Self::Unique => "u",
            Self::PrimaryKey => "pk",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct IndexRow {
    pub table: String,
    pub name: String,
    pub unique: bool,
    pub origin: IndexOrigin,
    pub partial: bool,
    pub keys: Vec<IndexKey>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct IndexKey {
    pub ordinal: u32,
    /// Expression and rowid keys do not supply a named column.
    pub column: Option<String>,
    pub column_id: i32,
    pub descending: bool,
    pub collation: Option<String>,
}

impl IndexRow {
    pub fn is_valid(&self) -> bool {
        label(&self.table)
            && label(&self.name)
            && !self.keys.is_empty()
            && self.keys.iter().enumerate().all(|(ordinal, key)| {
                key.ordinal as usize == ordinal
                    && key.column_id >= -2
                    && key.collation.as_deref().is_none_or(label)
                    && if key.column_id >= 0 { key.column.as_deref().is_some_and(label) } else { key.column.is_none() }
            })
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct ForeignKeyRow {
    pub table: String,
    pub id: u32,
    pub ordinal: u32,
    pub column: String,
    pub parent_table: String,
    /// An implicit reference to the parent primary key has no named column.
    pub parent_column: Option<String>,
    pub on_delete: String,
    pub on_update: String,
    /// SQLite reads a MATCH clause, but never follows it.
    pub match_rule: Option<String>,
}

impl ForeignKeyRow {
    pub fn is_valid(&self) -> bool {
        [&self.table, &self.column, &self.parent_table].into_iter().all(|value| label(value))
            && self.parent_column.as_deref().is_none_or(label)
            && [&self.on_delete, &self.on_update]
                .into_iter()
                .all(|rule| matches!(rule.as_str(), "NO ACTION" | "RESTRICT" | "CASCADE" | "SET NULL" | "SET DEFAULT"))
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct Stat1Row {
    pub table: String,
    pub index: Option<String>,
    pub estimates: Vec<Counter>,
}

impl Stat1Row {
    pub fn decode(table: String, index: Option<String>, stat: &str) -> Result<Self> {
        let row = Self { table, index, estimates: statistics_estimates(stat)? };
        row.is_valid().then_some(row).ok_or_else(invalid)
    }

    pub fn is_valid(&self) -> bool {
        label(&self.table) && self.index.as_deref().is_none_or(label) && (1..=128).contains(&self.estimates.len())
    }
}

pub fn statistics_estimates(stat: &str) -> Result<Vec<Counter>> {
    let mut numbers = Vec::new();
    let mut flags = false;
    for field in stat.split_whitespace() {
        if let Ok(value) = field.parse::<u64>() {
            if flags || numbers.len() >= 128 {
                return Err(invalid());
            }
            numbers.push(Counter::new(value));
        } else if matches!(field, "unordered" | "noskipscan")
            || field.strip_prefix("sz=").is_some_and(|value| value.parse::<u64>().is_ok())
        {
            flags = true;
        } else {
            return Err(invalid());
        }
    }
    if numbers.is_empty() {
        return Err(invalid());
    }
    Ok(numbers)
}

pub(crate) fn optional(row: &NativeRow, index: usize) -> Result<Option<&str>> {
    row.get(index).map(Option::as_deref).ok_or_else(invalid)
}

pub(crate) fn value(row: &NativeRow, index: usize) -> Result<&str> {
    optional(row, index)?.ok_or_else(invalid)
}
pub(crate) fn field<T: std::str::FromStr>(row: &NativeRow, index: usize) -> Result<T> {
    value(row, index)?.parse().map_err(|_| invalid())
}

fn flag(row: &NativeRow, index: usize) -> Result<bool> {
    match value(row, index)? {
        "0" => Ok(false),
        "1" => Ok(true),
        _ => Err(invalid()),
    }
}

pub(crate) fn schema_row(row: &NativeRow) -> Result<SchemaRow> {
    let kind = match value(row, 0)? {
        "table" => ObjectKind::Table,
        "index" => ObjectKind::Index,
        "view" => ObjectKind::View,
        "trigger" => ObjectKind::Trigger,
        _ => return Err(invalid()),
    };
    Ok(SchemaRow {
        kind,
        name: value(row, 1)?.into(),
        table: value(row, 5)?.into(),
        root_page: optional(row, 6)?.map(|_| field::<u64>(row, 6).map(Counter::new)).transpose()?,
        without_rowid: optional(row, 4)?.map(|_| flag(row, 4)).transpose()?,
        virtual_table: optional(row, 3)? == Some("virtual"),
        definition: optional(row, 2)?.map(str::to_owned),
    })
}

pub(crate) fn index_row(table: &str, row: &NativeRow, keys: &[NativeRow]) -> Result<IndexRow> {
    let origin = match value(row, 2)? {
        "c" => IndexOrigin::Create,
        "u" => IndexOrigin::Unique,
        "pk" => IndexOrigin::PrimaryKey,
        _ => return Err(invalid()),
    };
    Ok(IndexRow {
        table: table.into(),
        name: value(row, 0)?.into(),
        unique: flag(row, 1)?,
        origin,
        partial: flag(row, 3)?,
        keys: keys
            .iter()
            .map(|key| {
                Ok(IndexKey {
                    ordinal: field(key, 0)?,
                    column: optional(key, 1)?.map(str::to_owned),
                    descending: flag(key, 2)?,
                    collation: optional(key, 3)?.map(str::to_owned),
                    column_id: field(key, 4)?,
                })
            })
            .collect::<Result<_>>()?,
    })
}

pub(crate) fn column_row(table: &str, row: &NativeRow) -> Result<ColumnRow> {
    Ok(ColumnRow {
        table: table.into(),
        ordinal: field(row, 0)?,
        name: value(row, 1)?.into(),
        declared_type: value(row, 2)?.into(),
        not_null: flag(row, 3)?,
        default_expression: optional(row, 4)?.map(str::to_owned),
        primary_key_position: field(row, 5)?,
        hidden: field(row, 6)?,
    })
}

pub(crate) fn foreign_key_row(table: &str, row: &NativeRow) -> Result<ForeignKeyRow> {
    Ok(ForeignKeyRow {
        table: table.into(),
        id: field(row, 0)?,
        ordinal: field(row, 1)?,
        parent_table: value(row, 2)?.into(),
        column: value(row, 3)?.into(),
        parent_column: optional(row, 4)?.map(str::to_owned),
        on_delete: value(row, 5)?.into(),
        on_update: value(row, 6)?.into(),
        match_rule: optional(row, 7)?.map(str::to_owned),
    })
}

pub(crate) fn objects(session: &mut impl Session) -> Result<Vec<SchemaRow>> {
    session.query(SCHEMA, &[])?.iter().map(schema_row).collect()
}

pub(crate) fn columns(session: &mut impl Session, table: &str) -> Result<Vec<ColumnRow>> {
    session.query(COLUMNS, &[table])?.iter().map(|row| column_row(table, row)).collect()
}

pub(crate) fn indexes(session: &mut impl Session, table: &str) -> Result<Vec<IndexRow>> {
    session
        .query(INDEXES, &[table])?
        .into_iter()
        .map(|row| {
            let keys = session.query(INDEX_KEYS, &[value(&row, 0)?])?;
            index_row(table, &row, &keys)
        })
        .collect()
}

pub(crate) fn foreign_keys(session: &mut impl Session, table: &str) -> Result<Vec<ForeignKeyRow>> {
    session.query(FOREIGN_KEYS, &[table])?.iter().map(|row| foreign_key_row(table, row)).collect()
}

/// Asks for the rows of one table after the other. The driver stops once there are more than the capture may publish.
fn of_each_table<File: Session, Row>(
    file: &mut File,
    rows: impl Fn(&mut File, &str) -> Result<Vec<Row>>,
) -> Result<Vec<Row>> {
    let mut found = Vec::new();
    for table in objects(file)?.iter().filter(|object| object.kind == ObjectKind::Table) {
        // Only its module knows what is in a virtual table.
        if table.virtual_table {
            return Err(CollectionStop::SourceUnavailable.error());
        }
        found.extend(rows(file, &table.name)?);
    }
    Ok(found)
}

pub(crate) fn exists(session: &mut impl Session, name: &str) -> Result<bool> {
    Ok(!session.query(SCHEMA_CONTAINS, &[name])?.is_empty())
}

pub(crate) fn statistics(session: &mut impl Session) -> Result<Option<Vec<Stat1Row>>> {
    if !exists(session, crate::reads::STAT_SOURCE)? {
        return Ok(None);
    }
    let rows = session
        .query(STATISTICS, &[])?
        .iter()
        .map(|row| Stat1Row::decode(value(row, 0)?.into(), optional(row, 1)?.map(str::to_owned), value(row, 2)?))
        .collect::<Result<_>>()?;
    Ok(Some(rows))
}

pub const EDITOR_CATALOG: culprit_protocol::editor::EditorCatalogQueries =
    culprit_protocol::editor::EditorCatalogQueries {
        columns: EDITOR_COLUMNS,
        databases: EDITOR_DATABASES,
        supplemental: Some(culprit_protocol::editor::SupplementalCatalogQueries {
            list_tables: EDITOR_VIRTUAL_TABLES,
            columns_for: editor_virtual_columns,
        }),
    };
