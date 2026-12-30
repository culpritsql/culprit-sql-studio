//! A row whose type belongs to another package.
use serde::{Deserialize, Serialize};
use std::ops::{Deref, DerefMut};

/// Only a type of this package can say here what it is as a row. It's saved and published as the row alone.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, culprit_model::EngineOwners)]
#[serde(transparent)]
#[engine_owners(api = culprit_model)]
pub struct ForeignRow<Row>(pub Row);

impl<Row> From<Row> for ForeignRow<Row> {
    fn from(row: Row) -> Self {
        Self(row)
    }
}

impl<Row> Deref for ForeignRow<Row> {
    type Target = Row;
    fn deref(&self) -> &Row {
        &self.0
    }
}

impl<Row> DerefMut for ForeignRow<Row> {
    fn deref_mut(&mut self) -> &mut Row {
        &mut self.0
    }
}

#[ts_rs::writer]
impl<Row: ts_rs::TS> ts_rs::TS for ForeignRow<Row> {
    type WithoutGenerics = Row::WithoutGenerics;
    type OptionInnerType = Self;

    fn name(config: &ts_rs::Config) -> String {
        Row::name(config)
    }

    fn inline(config: &ts_rs::Config) -> String {
        Row::inline(config)
    }

    fn visit_dependencies(visitor: &mut impl ts_rs::TypeVisitor)
    where
        Self: 'static,
    {
        Row::visit_dependencies(visitor);
    }

    fn visit_generics(visitor: &mut impl ts_rs::TypeVisitor)
    where
        Self: 'static,
    {
        Row::visit_generics(visitor);
        visitor.visit::<Row>();
    }
}

#[cfg(test)]
#[test]
fn a_foreign_row_is_saved_as_the_row_alone() {
    let row = std::collections::BTreeMap::from([("position", 1)]);
    let saved = serde_json::to_string(&ForeignRow(row.clone())).unwrap();
    assert_eq!(saved, serde_json::to_string(&row).unwrap());
    assert_eq!(serde_json::from_str::<ForeignRow<_>>(&saved).unwrap(), ForeignRow(row));
}
