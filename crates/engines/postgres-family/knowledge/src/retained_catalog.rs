//! Original column and constraint definitions shared by both family members.
//! Relation numbers are local to the authenticated catalog selection.
use crate::catalog::{self, DefinitionIdentity, DefinitionKind};
use culprit_model::{
    catalog::{ConstraintIssue, ConstraintKind, IndexStat, NativeCatalogCounters, NativeCatalogDefinition},
    redact::HiddenValues,
};
use culprit_protocol::{
    ProjectedCatalog as Projection, ProjectedCatalogRow as Row,
    saved_catalog::CatalogUse,
    synthesis_catalog::{SavedNumbers, SavedObject, TableNumber},
};
use std::{cell::Cell, collections::BTreeMap};

type AttributeNames = BTreeMap<(String, u32), String>;

/// An index knows its columns only by their numbers. Another read of the catalog has their names, if somebody made it.
pub struct ColumnNames<'a> {
    known: &'a AttributeNames,
    used: CatalogUse,
    missed: Cell<bool>,
}

impl<'a> ColumnNames<'a> {
    pub fn new(known: &'a AttributeNames, used: CatalogUse) -> Self {
        Self { known, used, missed: Cell::new(false) }
    }

    /// `None` leaves the index out.
    fn of(&self, table_oid: &str, number: u32) -> Option<String> {
        self.known.get(&(table_oid.to_owned(), number)).cloned().or_else(|| {
            self.missed.set(true);
            self.used.withheld()
        })
    }
}

/// Original catalog vectors share an ordinal. Dropping a bad element would shift
/// sort flags or promote an included column into the searchable key.
#[derive(Clone, Copy)]
pub struct IndexColumns<'a> {
    pub attributes: &'a str,
    pub key_count: &'a str,
    pub attribute_count: Option<&'a str>,
    pub options: &'a str,
    /// The label that [`Relations::indexes`] gave the expressions among the keys.
    pub expressions: Option<&'a str>,
}

impl IndexColumns<'_> {
    pub fn resolve(self, table_oid: &str, names: &ColumnNames<'_>) -> Option<(Vec<String>, Vec<String>)> {
        let attributes = original_vector(self.attributes)?;
        if self.attribute_count.is_some_and(|count| count.parse::<usize>().ok() != Some(attributes.len())) {
            return None;
        }
        catalog::resolve_index_columns(
            &attributes,
            self.key_count.parse().ok()?,
            &original_vector(self.options)?,
            self.expressions,
            |number| names.of(table_oid, number),
        )
    }
}

/// Only recorded booleans can establish the state of an archived table or index.
pub fn recorded_flag(properties: &BTreeMap<String, String>, name: &str) -> Option<bool> {
    match properties.get(name)?.as_str() {
        "t" | "true" => Some(true),
        "f" | "false" => Some(false),
        _ => None,
    }
}

/// The OIDs in a saved row. Rows of settings and of replication have none, and neither has a capture without rows.
pub fn numbers<'a>(row: SavedObject<'a>) -> SavedNumbers<'a> {
    let qualifier = |name: &str| row.qualifiers.get(name).map(String::as_str);
    let property = |name: &str| row.properties?.get(name).map(String::as_str);
    let table = |schema: &str, name: Option<&'a str>, number: Option<&'a str>| {
        Some(TableNumber { schema: property(schema)?, name: name?, number: number? })
    };
    // What has no table of its own is a table, or else its ID begins with the number of its table.
    let of_the_row = || row.id.split(':').next().filter(|id| id.parse::<u32>().is_ok());
    let own = qualifier("table_oid").or_else(|| property("relation_oid")).or_else(of_the_row);
    SavedNumbers {
        database: qualifier("database_oid").or_else(|| qualifier("dbid")),
        table: table("schema_name", property("table_name").or_else(|| property("name")), own),
        referenced: table("ref_schema", property("ref_table"), property("ref_relation_oid")),
    }
}

/// Which table a row of a list in parts is about, by the number that the list names it with.
pub fn listed_table<'a>(row: SavedObject<'a>) -> Option<&'a str> {
    Some(numbers(row).table?.number)
}

fn original_vector(text: &str) -> Option<Vec<i32>> {
    text.split_ascii_whitespace().map(|value| value.parse().ok()).collect()
}

/// What a recorded index has in place of a name: the filter of a partial one, and the label of the expressions among its
/// keys.
pub struct IndexTexts {
    pub filter: Option<String>,
    pub expressions: Option<String>,
}

#[derive(Default)]
pub struct Relations {
    names: AttributeNames,
}

fn constraint_is_recorded(def: &NativeCatalogDefinition) -> bool {
    ["schema_name", "table_name", "name"]
        .iter()
        .all(|key| def.properties.get(*key).is_some_and(|value| !value.is_empty()))
        && matches!(def.properties.get("validated").map(String::as_str), Some("true" | "false"))
}

impl Relations {
    /// A withheld default says nothing about the names, so no check needs it.
    pub fn columns<'a>(
        &mut self,
        used: CatalogUse,
        rows: impl IntoIterator<Item = Option<&'a NativeCatalogDefinition>>,
    ) -> Projection {
        let mut names = BTreeMap::new();
        let projected = Projection::from_rows(rows, |def| {
            if def.object_type != DefinitionKind::Columns.object_type() {
                return None;
            }
            let col =
                catalog::project_column(&def.properties, def.definition.as_ref().and_then(|text| used.text(text)))?;
            if col.ordinal == 0 || col.schema.is_empty() || col.table.is_empty() || col.name.is_empty() {
                return None;
            }
            if let Some(oid) = def.properties.get("relation_oid").filter(|s| !s.is_empty())
                && names.insert((oid.clone(), col.ordinal), col.name.clone()).is_some()
            {
                return None;
            }
            Some(Row::Column(col))
        });
        // A missing or ambiguous attribute cannot prove a later index's keys.
        self.names = if projected.complete { names } else { BTreeMap::new() };
        projected
    }

    /// An absent predicate and an unavailable predicate are distinct. A digest alone
    /// proves a partial index exists but cannot authorize treating it as unfiltered.
    /// A finding names the keys of an index, so an expression among them gets a label in place of its digest.
    /// Whoever only looks at the indexes also gets one whose columns nobody read.
    pub fn indexes<'a>(
        &self,
        used: CatalogUse,
        rows: impl IntoIterator<Item = Option<&'a NativeCatalogCounters>>,
        mut project: impl FnMut(&NativeCatalogCounters, IndexTexts, &ColumnNames<'_>) -> Option<IndexStat>,
    ) -> Projection {
        let mut hidden = HiddenValues::default();
        Projection::from_rows(rows, |native| {
            let filter = match &native.catalog.predicate {
                Some(expression) => Some(used.text(expression)?),
                None if native.catalog.digests.contains_key("predicate") => Some(used.withheld()?),
                None => None,
            };
            let expressions =
                native.catalog.digests.get("expressions").map(|digest| hidden.label("expression", digest));
            let names = ColumnNames::new(&self.names, used);
            let index = project(native, IndexTexts { filter, expressions }, &names)?;
            if index.name.is_empty() || index.table.is_empty() || index.schema.is_empty() || index.columns.is_empty() {
                return None;
            }
            let row = if names.missed.get() { Row::IndexWithoutNames } else { Row::Index };
            Some(row(Box::new(index)))
        })
    }
}

pub fn foreign_keys<'a>(rows: impl IntoIterator<Item = Option<&'a NativeCatalogDefinition>>) -> Projection {
    Projection::from_records(rows, |def| {
        if def.object_type != DefinitionKind::ForeignKeys.object_type() || !constraint_is_recorded(def) {
            return None;
        }
        let key = catalog::project_foreign_key(&def.properties)?;
        if key.columns.is_empty()
            || key.columns.len() != key.ref_columns.len()
            || key.ref_table.is_empty()
            || key.ref_schema.is_empty()
        {
            return None;
        }
        let issue = catalog::project_constraint_issue(&def.properties, ConstraintKind::ForeignKey, false);
        Some(issue.map(Row::Constraint).into_iter().chain(std::iter::once(Row::ForeignKey(key))))
    })
}

pub fn checks<'a>(
    rows: impl IntoIterator<Item = Option<&'a NativeCatalogDefinition>>,
    project: fn(&BTreeMap<String, String>) -> Option<ConstraintIssue>,
) -> Projection {
    Projection::from_records(rows, |def| {
        if ![DefinitionKind::Checks.object_type(), DefinitionKind::UnvalidatedConstraints.object_type()]
            .contains(&def.object_type.as_str())
            || !constraint_is_recorded(def)
        {
            return None;
        }
        Some(project(&def.properties).map(Row::Constraint))
    })
}

#[cfg(test)]
mod tests {
    use super::{
        AttributeNames, CatalogUse, ColumnNames, DefinitionIdentity, DefinitionKind, IndexColumns,
        NativeCatalogDefinition, Relations, Row, foreign_keys,
    };
    use culprit_model::NativeIdentity;

    fn definition(kind: DefinitionKind, properties: &[(&str, &str)]) -> NativeCatalogDefinition {
        NativeCatalogDefinition {
            object_type: kind.object_type().into(),
            identity: NativeIdentity::new("source-row"),
            properties: properties.iter().map(|(key, value)| (key.to_string(), value.to_string())).collect(),
            definition: None,
            predicate: None,
            digests: Default::default(),
        }
    }

    #[test]
    fn every_saved_row_says_the_number_of_its_database_and_of_its_table_wherever_the_engine_wrote_it() {
        let read = |id: &str, qualifiers: &[(&str, &str)], properties: &[(&str, &str)]| {
            let texts = |pairs: &[(&str, &str)]| -> std::collections::BTreeMap<String, String> {
                pairs.iter().map(|(key, value)| (key.to_string(), value.to_string())).collect()
            };
            let (qualifiers, properties) = (texts(qualifiers), texts(properties));
            let row = super::SavedObject { id, qualifiers: &qualifiers, properties: Some(&properties) };
            let numbers = super::numbers(row);
            let said = |table: Option<super::TableNumber<'_>>| {
                table.map(|table| format!("{}.{} {}", table.schema, table.name, table.number))
            };
            (numbers.database.map(str::to_owned), said(numbers.table), said(numbers.referenced))
        };
        let database = ("database_oid", "16384");
        let in_sales = |rest: &[(&'static str, &'static str)]| [&[("schema_name", "sales")][..], rest].concat();
        let table = (Some("16384".to_owned()), Some("sales.invoice 42".to_owned()), None);
        assert_eq!(read("42", &[database], &in_sales(&[("table_name", "invoice")])), table);
        assert_eq!(read("42", &[database], &in_sales(&[("name", "invoice")])), table);
        assert_eq!(read("7", &[database, ("table_oid", "42")], &in_sales(&[("table_name", "invoice")])), table);
        let index = in_sales(&[("name", "by_total"), ("table_name", "invoice"), ("relation_oid", "42")]);
        assert_eq!(read("7", &[database], &index), table);
        assert_eq!(read("42:1:false", &[database], &in_sales(&[("table_name", "invoice")])), table, "statistics");
        let parent = [("ref_schema", "crm"), ("ref_table", "customer"), ("ref_relation_oid", "5")];
        let (_, own, referenced) = read("9", &[database], &[&index[..], &parent[..]].concat());
        assert_eq!((own, referenced), (table.1, Some("crm.customer 5".into())));
        assert_eq!(read("orders", &[], &in_sales(&[("table_name", "invoice")])), (None, None, None), "not a number");
        let sequence = read("8", &[database], &[("name", "sales.invoice_id"), ("table_name", "sales.invoice")]);
        assert_eq!(sequence, (Some("16384".into()), None, None));
        assert_eq!(read("-77", &[("dbid", "16384"), ("userid", "10")], &[]).0.as_deref(), Some("16384"));
    }

    #[test]
    fn original_vectors_keep_ordinals_and_refuse_malformed_or_displaced_keys() {
        let known = AttributeNames::from([(("42".into(), 1), "owner_id".into()), (("42".into(), 2), "total".into())]);
        let names = ColumnNames::new(&known, CatalogUse::Judged);
        let original = IndexColumns {
            attributes: "1 0 2",
            key_count: "2",
            attribute_count: Some("3"),
            options: "1 0",
            expressions: Some("[expression]#1"),
        };
        assert_eq!(
            original.resolve("42", &names),
            Some((vec!["owner_id DESC".into(), "([expression]#1:1)".into()], vec!["total".into()]))
        );
        for malformed in [
            IndexColumns { attributes: "1 ? 2", ..original },
            IndexColumns { attributes: "1 2 0", ..original },
            IndexColumns { options: "1 ? 0", ..original },
            IndexColumns { options: "1", ..original },
            IndexColumns { attribute_count: Some("4"), ..original },
            IndexColumns { key_count: "missing", ..original },
            IndexColumns { key_count: "4", ..original },
            IndexColumns { key_count: "0", ..original },
        ] {
            assert!(malformed.resolve("42", &names).is_none());
        }
        let single =
            IndexColumns { attributes: "1", key_count: "1", attribute_count: None, options: "0", expressions: None };
        assert_eq!(single.resolve("42", &names), Some((vec!["owner_id".into()], vec![])));
    }

    /// A check compares the keys of two indexes, so it never gets one without a name.
    #[test]
    fn only_a_person_gets_an_index_with_a_mark_for_the_name_that_nobody_read() {
        let known = AttributeNames::from([(("42".into(), 1), "owner_id".into())]);
        let index = IndexColumns {
            attributes: "1 2 3",
            key_count: "2",
            attribute_count: Some("3"),
            options: "0 1",
            expressions: None,
        };
        let resolved = |used| {
            let names = ColumnNames::new(&known, used);
            (index.resolve("42", &names), names.missed.get())
        };
        let shown = (vec!["owner_id".into(), "? DESC".into()], vec!["?".into()]);
        assert_eq!(resolved(CatalogUse::Shown), (Some(shown), true));
        assert_eq!(resolved(CatalogUse::Judged), (None, true));
        let first = IndexColumns { attributes: "1", key_count: "1", attribute_count: Some("1"), options: "0", ..index };
        let names = ColumnNames::new(&known, CatalogUse::Shown);
        assert_eq!((first.resolve("42", &names), names.missed.get()), (Some((vec!["owner_id".into()], vec![])), false));
    }

    #[test]
    fn one_original_supports_both_the_foreign_key_and_its_unvalidated_state() {
        let mut row = definition(
            DefinitionKind::ForeignKeys,
            &[
                ("schema_name", "sales"),
                ("table_name", "invoice"),
                ("name", "fk_customer"),
                ("validated", "false"),
                ("columns", r#"["customer_id"]"#),
                ("ref_columns", r#"["id"]"#),
                ("ref_schema", "sales"),
                ("ref_table", "customer"),
            ],
        );
        let projected = foreign_keys([Some(&row)]);
        assert!(projected.complete);
        let [(a, Row::Constraint(_)), (b, Row::ForeignKey(_))] = projected.rows.as_slice() else {
            panic!("both facts")
        };
        assert_eq!(a, b);
        assert_eq!(a, &[0]);
        row.properties.remove("validated");
        let refused = foreign_keys([Some(&row)]);
        assert!(!refused.complete && refused.rows.is_empty());
    }

    #[test]
    fn a_source_table_label_cannot_identify_a_column_definition() {
        let kind = DefinitionKind::Columns;
        let mut row = definition(
            kind,
            &[
                ("relation_oid", "42"),
                ("schema_name", "sales"),
                ("table_name", "invoice"),
                ("column_name", "account"),
                ("ordinal", "1"),
            ],
        );
        let mut relations = Relations::default();
        assert!(relations.columns(CatalogUse::Judged, [Some(&row)]).complete);
        row.object_type = kind.source().into();
        let mismatched = relations.columns(CatalogUse::Judged, [Some(&row)]);
        assert!(!mismatched.complete && mismatched.rows.is_empty());
        assert!(relations.names.is_empty());
    }

    #[test]
    fn the_same_attribute_of_different_relations_does_not_collide_but_ambiguous_names_are_not_joined() {
        let column = |oid: &str, name: &str| {
            definition(
                DefinitionKind::Columns,
                &[
                    ("schema_name", "sales"),
                    ("table_name", "invoice"),
                    ("column_name", name),
                    ("ordinal", "1"),
                    ("relation_oid", oid),
                ],
            )
        };
        let mut relations = Relations::default();
        let first = column("42", "id");
        let other = column("73", "account");
        let duplicate = column("42", "other_id");
        assert!(relations.columns(CatalogUse::Judged, [Some(&first), Some(&other)]).complete);
        assert_eq!(relations.names[&("42".into(), 1)], "id");
        assert_eq!(relations.names[&("73".into(), 1)], "account");
        assert!(!relations.columns(CatalogUse::Judged, [Some(&first), Some(&duplicate)]).complete);
        assert!(relations.names.is_empty());
    }
}
