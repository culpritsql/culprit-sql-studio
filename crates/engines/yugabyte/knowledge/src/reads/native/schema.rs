//! Select and decode the original node-local catalog row.
use super::{metadata::Metadata, *};
pub use crate::paged_capture::SchemaRead as Kind;
use crate::{
    catalog_scan::OriginalRelation,
    family::catalog::{DefinitionRead, DefinitionText},
    paged_capture::PageRow,
    probe::Probe,
};

pub fn query(kind: Kind, probe: &Probe, limit: usize) -> String {
    match kind {
        Kind::Settings => crate::settings::READ.sql(limit),
        Kind::Catalog(kind) => DefinitionRead::new(kind, probe.compatibility, DefinitionText::Withheld).sql(limit),
        Kind::Tables => OriginalRelation::Table.sql(limit),
        Kind::Indexes => OriginalRelation::Index.sql(limit),
    }
}
pub fn decode(kind: Kind, row: &Row, meta: &Metadata) -> Result<PageRow> {
    Ok(match kind {
        Kind::Settings => PageRow::Setting(crate::settings::READ.decode(row)?),
        Kind::Catalog(kind) => PageRow::Catalog(
            kind,
            DefinitionRead::new(kind, meta.probe.compatibility, DefinitionText::Withheld).decode(row)?,
        ),
        Kind::Tables => PageRow::Relation(OriginalRelation::Table.decode(row, meta.probe.oid)?),
        Kind::Indexes => PageRow::Relation(OriginalRelation::Index.decode(row, meta.probe.oid)?),
    })
}
#[cfg(test)]
mod tests {
    use super::*;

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
}
