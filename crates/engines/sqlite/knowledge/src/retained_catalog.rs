//! Project only the catalog facts present in one original selected read.

use std::collections::BTreeMap;

use culprit_model::{
    NativeIdentity, Result,
    catalog::{ColumnInfo, ForeignKey, IndexStat, TableStat},
    finding::CatalogObjectRef,
};

use serde::{Deserialize, de::value::StrDeserializer};

use crate::{
    catalog::{self, ForeignKeyRow, IndexOrigin, ObjectKind, SchemaRow},
    invalid,
    reads::FileDataset,
    scan,
    selected::accepts_catalog_kind,
    session::NativeRow,
};

pub struct RecordedRow<'a> {
    pub identity: &'a NativeIdentity,
    pub kind: &'a str,
    pub properties: &'a BTreeMap<String, String>,
}

pub enum CatalogRow {
    Table(Box<TableStat>),
    Index(Box<IndexStat>),
    Column(ColumnInfo),
    ForeignKey(ForeignKey),
}

impl CatalogRow {
    /// The projected name is authoritative for provenance, including reconstructed multi-row keys.
    pub fn object_reference(&self) -> CatalogObjectRef {
        match self {
            Self::Table(table) => CatalogObjectRef::Table { schema: table.schema.clone(), table: table.name.clone() },
            Self::Index(index) => CatalogObjectRef::Index {
                schema: index.schema.clone(),
                table: index.table.clone(),
                index: index.name.clone(),
            },
            Self::Column(column) => CatalogObjectRef::Column {
                schema: column.schema.clone(),
                table: column.table.clone(),
                column: column.name.clone(),
            },
            Self::ForeignKey(key) => CatalogObjectRef::ForeignKey {
                schema: key.schema.clone(),
                table: key.table.clone(),
                name: key.name.clone(),
            },
        }
    }
}

pub struct Projection {
    pub rows: Vec<(Vec<usize>, CatalogRow)>,
    pub complete: bool,
}

impl RecordedRow<'_> {
    fn property(&self, name: &str) -> Option<&str> {
        self.properties.get(name).map(String::as_str)
    }

    fn required(&self, name: &str) -> Result<&str> {
        self.property(name).ok_or_else(invalid)
    }

    fn cells(&self, keys: &[&str]) -> NativeRow {
        keys.iter().map(|name| self.properties.get(*name).cloned()).collect()
    }

    fn flag(&self, name: &str) -> Result<Option<bool>> {
        match self.property(name) {
            Some("0") => Ok(Some(false)),
            Some("1") => Ok(Some(true)),
            None => Ok(None),
            _ => Err(invalid()),
        }
    }

    fn matches(&self, dataset: FileDataset) -> bool {
        accepts_catalog_kind(dataset, self.kind)
            && self.identity.qualifiers.len() == 1
            && self.identity.qualifiers.get("schema").is_some_and(|schema| schema == "main")
    }

    fn table(self) -> Result<Option<TableStat>> {
        let name = self.required("name")?;
        if self.identity.id != name || self.required("table_name")? != name {
            return Err(invalid());
        }
        let Some(has_key) = self.flag("has_primary_key")? else { return Ok(None) };
        let row = SchemaRow {
            kind: ObjectKind::Table,
            name: name.into(),
            table: name.into(),
            root_page: None,
            without_rowid: self.flag("without_rowid")?,
            virtual_table: self.property("table_kind") == Some("virtual"),
            definition: None,
        };
        if !row.is_valid() || row.virtual_table || self.property("table_kind") != Some("table") {
            return Err(invalid());
        }
        Ok(Some(scan::table(&row, None, None, 0.0, has_key)))
    }

    fn index(self) -> Result<Option<IndexStat>> {
        if self.identity.id != self.required("name")? {
            return Err(invalid());
        }
        let keys: Vec<NativeRow> = serde_json::from_str(self.required("keys")?).map_err(|_| invalid())?;
        if !keys.iter().all(|key| key.len() == 6 && key[5].as_deref() == Some("1")) {
            return Err(invalid());
        }
        let row = catalog::index_row(
            self.required("table_name")?,
            &self.cells(&["name", "unique", "origin", "partial"]),
            &keys,
        )?;
        if !row.is_valid() {
            return Err(invalid());
        }
        // A digest does not establish an expression or a filter. A partial index
        // without its filter cannot be presented as a general access path.
        if row.partial || row.keys.iter().any(|key| key.column.is_none()) {
            return Ok(None);
        }
        let without_rowid = match (row.origin, self.flag("without_rowid")?) {
            (IndexOrigin::PrimaryKey, None) => return Ok(None),
            (_, without_rowid) => without_rowid.unwrap_or(false),
        };
        Ok(Some(scan::project_index(row, without_rowid, None, None)))
    }

    fn column(self) -> Result<Option<ColumnInfo>> {
        let ordinal = self.required("ordinal")?;
        let (table, key, sequence) = self.child_identity()?;
        if key != ordinal || sequence.is_some() {
            return Err(invalid());
        }
        let mut cells = self.cells(&["ordinal", "name", "declared_type", "not_null", "primary_key_order", "hidden"]);
        // The selected capture withholds the default expression.
        cells.insert(4, None);
        let row = catalog::column_row(&table, &cells)?;
        if !row.is_valid() {
            return Err(invalid());
        }
        (row.hidden != 1).then(|| scan::project_column(row)).transpose()
    }

    fn foreign_key(self) -> Result<ForeignKeyRow> {
        let (table, id, sequence) = self.child_identity()?;
        if id != self.required("id")? || sequence.as_deref() != Some(self.required("sequence")?) {
            return Err(invalid());
        }
        let row = catalog::foreign_key_row(
            &table,
            &self.cells(&["id", "sequence", "parent_table", "column", "parent_column", "on_delete", "on_update"]),
        )?;
        row.is_valid().then_some(row).ok_or_else(invalid)
    }

    fn child_identity(&self) -> Result<(String, String, Option<String>)> {
        serde_json::from_str(&self.identity.id).map_err(|_| invalid())
    }
}

/// Each position refers to the authenticated row in the same original. Missing
/// portable prerequisites leave that part of the catalog partial.
pub fn project<'a>(
    dataset: &str,
    rows: impl IntoIterator<Item = Option<RecordedRow<'a>>>,
) -> Result<Option<Projection>> {
    let dataset =
        FileDataset::deserialize(StrDeserializer::<serde::de::value::Error>::new(dataset)).map_err(|_| invalid())?;
    if !matches!(dataset, FileDataset::Tables | FileDataset::Indexes | FileDataset::Columns | FileDataset::ForeignKeys)
    {
        return Ok(None);
    }
    let mut projection = Projection { rows: Vec::new(), complete: true };
    let mut keys = BTreeMap::<(String, u32), Vec<(usize, ForeignKeyRow)>>::new();
    for (position, row) in rows.into_iter().enumerate() {
        let row = row.filter(|row| row.matches(dataset)).ok_or_else(invalid)?;
        let value = match dataset {
            FileDataset::Tables => row.table()?.map(Box::new).map(CatalogRow::Table),
            FileDataset::Indexes => row.index()?.map(Box::new).map(CatalogRow::Index),
            FileDataset::Columns => {
                if let Some(column) = row.column()? {
                    projection.rows.push((vec![position], CatalogRow::Column(column)));
                }
                continue;
            }
            FileDataset::ForeignKeys => {
                let key = row.foreign_key()?;
                keys.entry((key.table.clone(), key.id)).or_default().push((position, key));
                continue;
            }
            _ => unreachable!(),
        };
        match value {
            Some(value) => projection.rows.push((vec![position], value)),
            None => projection.complete = false,
        }
    }
    for ((table, id), mut key) in keys {
        key.sort_by_key(|(_, row)| row.ordinal);
        let (positions, rows): (Vec<_>, Vec<_>) = key.into_iter().unzip();
        let first = &rows[0];
        if rows.iter().enumerate().any(|(ordinal, row)| {
            row.ordinal as usize != ordinal
                || row.parent_table != first.parent_table
                || row.on_delete != first.on_delete
                || row.on_update != first.on_update
        }) {
            return Err(invalid());
        }
        if let Some(columns) = rows.iter().map(|row| row.parent_column.clone()).collect::<Option<Vec<_>>>() {
            let key = scan::project_foreign_key(&table, id, &rows, columns);
            projection.rows.push((positions, CatalogRow::ForeignKey(key)));
        } else {
            // The original names no parent columns for an implicit reference.
            // A separately acquired catalog cannot establish that binding.
            projection.complete = false;
        }
    }
    Ok(Some(projection))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn withheld_and_uncollected_table_facts_do_not_become_a_no_key_claim() {
        let identity = NativeIdentity::new("contact").qualified("schema", "main");
        let mut properties = [
            ("name".into(), "contact".into()),
            ("table_name".into(), "contact".into()),
            ("table_kind".into(), "table".into()),
            ("without_rowid".into(), "0".into()),
        ]
        .into();
        let project_table = |properties: &std::collections::BTreeMap<String, String>| {
            project("tables", [Some(RecordedRow { identity: &identity, kind: "table", properties })])
        };
        let missing = project_table(&properties).unwrap().unwrap();
        assert!(!missing.complete);
        assert!(missing.rows.is_empty());

        properties.insert("has_primary_key".into(), "0".into());
        let present = project_table(&properties).unwrap().unwrap();
        let CatalogRow::Table(table) = &present.rows[0].1 else { panic!("table point") };
        assert!(present.complete);
        assert_eq!(present.rows[0].0, [0]);
        assert_eq!(
            present.rows[0].1.object_reference(),
            CatalogObjectRef::Table { schema: "main".into(), table: "contact".into() }
        );
        assert!(!table.has_primary_key && table.definition.is_none());

        properties.insert("table_name".into(), "other".into());
        assert!(project_table(&properties).is_err());
    }
}
