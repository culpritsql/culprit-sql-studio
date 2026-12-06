//! Select and decode the original node-local catalog row.
use super::{metadata::Metadata, *};
pub(crate) use culprit_yugabyte_knowledge::paged_capture::SchemaRead as Kind;
use culprit_yugabyte_knowledge::{
    catalog_scan::OriginalRelation,
    family::catalog::{DefinitionRead, DefinitionText},
    paged_capture::PageRow,
};

pub(crate) fn query(kind: Kind, meta: &Metadata, limit: usize) -> String {
    match kind {
        Kind::Settings => culprit_yugabyte_knowledge::settings::READ.sql(limit),
        Kind::Catalog(kind) => {
            DefinitionRead::new(kind, meta.probe.compatibility, DefinitionText::Withheld, limit).sql()
        }
        Kind::Tables => OriginalRelation::Table.sql(limit),
        Kind::Indexes => OriginalRelation::Index.sql(limit),
    }
}
pub(crate) fn decode(kind: Kind, row: &Row, meta: &Metadata, limit: usize) -> Result<PageRow> {
    Ok(match kind {
        Kind::Settings => PageRow::Setting(culprit_yugabyte_knowledge::settings::READ.decode(row)?),
        Kind::Catalog(kind) => PageRow::Catalog(
            kind,
            DefinitionRead::new(kind, meta.probe.compatibility, DefinitionText::Withheld, limit).decode(row)?,
        ),
        Kind::Tables => PageRow::Relation(OriginalRelation::Table.decode(row, meta.probe.oid)?),
        Kind::Indexes => PageRow::Relation(OriginalRelation::Index.decode(row, meta.probe.oid)?),
    })
}
#[cfg(test)]
mod tests {
    use super::*;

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
}
