//! File catalog queries and native row contracts. The reader binds pragma arguments.

use culprit_model::{Counter, EngineOwners, Result};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{invalid, label};

pub const SCHEMA: &str = "/* culprit */ SELECT s.type, s.name, s.sql, t.type, t.wr, s.tbl_name, s.rootpage
 FROM main.sqlite_schema s LEFT JOIN pragma_table_list t ON t.schema='main' AND t.name=s.name AND s.type='table'
 WHERE s.type IN ('table','index','view','trigger') AND s.name NOT LIKE 'sqlite\\_%' ESCAPE '\\'
 AND coalesce(t.type,'') <> 'shadow' ORDER BY s.name";
pub const COLUMNS: &str =
    "/* culprit */ SELECT cid,name,type,\"notnull\",dflt_value,pk,hidden FROM pragma_table_xinfo(?1)";
pub const INDEXES: &str = "/* culprit */ SELECT name,\"unique\",origin,partial FROM pragma_index_list(?1)";
pub const INDEX_KEYS: &str =
    "/* culprit */ SELECT seqno,name,\"desc\",coll,cid,key FROM pragma_index_xinfo(?1) WHERE key=1 ORDER BY seqno";
pub const FOREIGN_KEYS: &str = "/* culprit */ SELECT id,seq,\"table\",\"from\",\"to\",on_delete,on_update,match FROM pragma_foreign_key_list(?1) ORDER BY id,seq";
pub const STATISTICS: &str = "/* culprit */ SELECT tbl,idx,stat FROM main.sqlite_stat1";
pub const FILE_PRAGMAS: &[&str] =
    &["journal_mode", "auto_vacuum", "page_size", "page_count", "freelist_count", "encoding"];

pub const SCHEMA_CONTAINS: &str = "/* culprit */ SELECT 1 FROM main.sqlite_schema WHERE type='table' AND name=?1";
pub const SEQUENCES: &str = "/* culprit */ SELECT name,seq FROM main.sqlite_sequence";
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

    pub fn into_shared(mut self, mask_name: impl Fn(&str) -> String) -> Self {
        self.name = mask_name(&self.name);
        self.table = mask_name(&self.table);
        self.definition = None;
        self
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

    pub fn into_shared(mut self, mask_name: impl Fn(&str) -> String) -> Self {
        self.table = mask_name(&self.table);
        self.name = mask_name(&self.name);
        self.default_expression = None;
        self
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

    pub fn into_shared(mut self, mask_name: impl Fn(&str) -> String) -> Self {
        self.table = mask_name(&self.table);
        self.name = mask_name(&self.name);
        for key in &mut self.keys {
            key.column = key.column.as_deref().map(&mask_name);
            key.collation = key.collation.as_deref().map(&mask_name);
        }
        self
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
}

impl ForeignKeyRow {
    pub fn is_valid(&self) -> bool {
        [&self.table, &self.column, &self.parent_table].into_iter().all(|value| label(value))
            && self.parent_column.as_deref().is_none_or(label)
            && [&self.on_delete, &self.on_update]
                .into_iter()
                .all(|rule| matches!(rule.as_str(), "NO ACTION" | "RESTRICT" | "CASCADE" | "SET NULL" | "SET DEFAULT"))
    }

    pub fn into_shared(mut self, mask_name: impl Fn(&str) -> String) -> Self {
        self.table = mask_name(&self.table);
        self.column = mask_name(&self.column);
        self.parent_table = mask_name(&self.parent_table);
        self.parent_column = self.parent_column.as_deref().map(mask_name);
        self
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

    pub fn into_shared(mut self, mask_name: impl Fn(&str) -> String) -> Self {
        self.table = mask_name(&self.table);
        self.index = self.index.as_deref().map(mask_name);
        self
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

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct SequenceRow {
    pub table: String,
    /// The stored high-water rowid, not the next value.
    pub last_rowid: Counter,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct SizeRow {
    pub object: String,
    pub bytes: Counter,
    pub rows: Option<Counter>,
}
