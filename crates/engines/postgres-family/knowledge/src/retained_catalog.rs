//! Original column and constraint definitions shared by both family members.
//! Relation numbers are local to the authenticated catalog selection.
use crate::catalog::{self, DefinitionIdentity, DefinitionKind};
use culprit_model::{
    catalog::{
        CatalogExpression, ConstraintIssue, ConstraintKind, IndexStat, NativeCatalogCounters, NativeCatalogDefinition,
    },
    plan::DefinitionPayload,
};
use culprit_protocol::{ProjectedCatalog as Projection, ProjectedCatalogRow as Row};
use std::collections::BTreeMap;

type AttributeNames = BTreeMap<(String, u32), String>;

#[derive(Default)]
pub struct Relations {
    names: AttributeNames,
}

fn expression_text(expression: &CatalogExpression) -> Option<String> {
    match &expression.payload {
        DefinitionPayload::Available { text, .. } => Some(text.clone()),
        _ => None,
    }
}

fn constraint_is_recorded(def: &NativeCatalogDefinition) -> bool {
    ["schema_name", "table_name", "name"]
        .iter()
        .all(|key| def.properties.get(*key).is_some_and(|value| !value.is_empty()))
        && matches!(def.properties.get("validated").map(String::as_str), Some("true" | "false"))
}

impl Relations {
    pub fn columns<'a>(&mut self, rows: impl IntoIterator<Item = Option<&'a NativeCatalogDefinition>>) -> Projection {
        let mut names = BTreeMap::new();
        let projected = Projection::from_rows(rows, |def| {
            if def.object_type != DefinitionKind::Columns.object_type() {
                return None;
            }
            let col = catalog::project_column(&def.properties, def.definition.as_ref().and_then(expression_text))?;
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
    pub fn indexes<'a>(
        &self,
        rows: impl IntoIterator<Item = Option<&'a NativeCatalogCounters>>,
        mut project: impl FnMut(&NativeCatalogCounters, Option<String>, &AttributeNames) -> Option<IndexStat>,
    ) -> Projection {
        Projection::from_rows(rows, |native| {
            let filter = match &native.catalog.predicate {
                Some(expression) => Some(expression_text(expression)?),
                None if native.catalog.properties.contains_key("predicate_md5") => return None,
                None => None,
            };
            let index = project(native, filter, &self.names)?;
            if index.name.is_empty() || index.table.is_empty() || index.schema.is_empty() || index.columns.is_empty() {
                return None;
            }
            Some(Row::Index(Box::new(index)))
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
    use super::{DefinitionIdentity, DefinitionKind, NativeCatalogDefinition, Relations, Row, foreign_keys};
    use culprit_model::NativeIdentity;

    fn definition(kind: DefinitionKind, properties: &[(&str, &str)]) -> NativeCatalogDefinition {
        NativeCatalogDefinition {
            object_type: kind.object_type().into(),
            identity: NativeIdentity::new("source-row"),
            properties: properties.iter().map(|(key, value)| (key.to_string(), value.to_string())).collect(),
            definition: None,
            predicate: None,
        }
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
        assert!(relations.columns([Some(&first), Some(&other)]).complete);
        assert_eq!(relations.names[&("42".into(), 1)], "id");
        assert_eq!(relations.names[&("73".into(), 1)], "account");
        assert!(!relations.columns([Some(&first), Some(&duplicate)]).complete);
        assert!(relations.names.is_empty());
    }
}
