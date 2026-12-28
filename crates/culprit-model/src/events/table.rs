//! A timeline table belongs to a schema. Keep their spellings separate for every comparison.
use crate::GrammarProfile;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use ts_rs::TS;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, TS, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct EventTable {
    pub schema: String,
    pub name: String,
}

impl std::fmt::Display for EventTable {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.qualified())
    }
}

impl EventTable {
    pub fn new(schema: impl Into<String>, name: impl Into<String>) -> Self {
        Self { schema: schema.into(), name: name.into() }
    }

    pub fn matches(&self, schema: &str, name: &str) -> bool {
        self.schema.eq_ignore_ascii_case(schema) && self.name.eq_ignore_ascii_case(name)
    }

    pub fn same_table(&self, other: &Self) -> bool {
        self.matches(&other.schema, &other.name)
    }

    /// The timeline uses two-part labels and one additional component for an index or constraint.
    /// Quote only when the component would otherwise be confused with the separator or a quote.
    pub fn qualified(&self) -> String {
        qualified_subject(&self.schema, &self.name)
    }

    pub fn object_subject(&self, object: &str) -> String {
        format!("{}.{}", self.qualified(), component(object))
    }

    pub fn mentioned_in(text: &str, grammar: &GrammarProfile) -> Vec<Self> {
        let mut tables = Vec::new();
        for reference in crate::sql::table_refs_for_grammar(text, grammar) {
            let schema = reference.schema.unwrap_or_default();
            if !tables.iter().any(|table: &Self| table.matches(schema, reference.name)) {
                tables.push(Self::new(schema, reference.name));
            }
        }
        tables
    }

    /// A query may use an unqualified reference. A supplied schema must agree with the catalog.
    pub fn referenced_by(&self, query: &Self) -> bool {
        (query.schema.is_empty() || self.schema.eq_ignore_ascii_case(&query.schema))
            && self.name.eq_ignore_ascii_case(&query.name)
    }
}

/// A login can silently lose visibility of catalog rows even when the query succeeds.
/// Treat the loss of a majority in a substantial list as a coverage gap.
pub fn lost_catalog_visibility(before: usize, after: usize, missing: usize) -> bool {
    const SMALL_ROSTER: usize = 20;
    after == 0 || (before > SMALL_ROSTER && missing > before / 2)
}

/// A catalog object's timeline subject, preserving delimiters inside either part.
pub fn qualified_subject(schema: &str, name: &str) -> String {
    if schema.is_empty() {
        return component(name).into_owned();
    }
    format!("{}.{}", component(schema), component(name))
}

fn component(value: &str) -> Cow<'_, str> {
    if value.contains(['.', '"']) { format!("\"{}\"", value.replace('"', "\"\"")).into() } else { value.into() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lost_visibility_is_total_or_a_majority_of_a_large_population() {
        assert!(lost_catalog_visibility(1, 0, 1));
        assert!(!lost_catalog_visibility(20, 1, 19));
        assert!(!lost_catalog_visibility(22, 11, 11));
        assert!(lost_catalog_visibility(21, 10, 11));
        assert!(lost_catalog_visibility(21, 21, 11));
    }

    #[test]
    fn event_names_separate_delimiters_inside_identifiers_from_part_boundaries() {
        let left = EventTable::new("a.b", "c");
        let right = EventTable::new("a", "b.c");
        assert!(!left.same_table(&right));
        assert!(!left.referenced_by(&right));
        assert!(right.referenced_by(&EventTable::new("", "B.C")));
        assert!(!right.referenced_by(&EventTable::new("", "c")));
        assert_eq!(left.qualified(), r#""a.b".c"#);
        assert_eq!(right.qualified(), r#"a."b.c""#);
        assert_eq!(left.object_subject("i.x"), r#""a.b".c."i.x""#);
        assert_eq!(EventTable::new("a", "b\"c").qualified(), r#"a."b""c""#);
        assert_eq!(EventTable::new("public", "t").object_subject("ix"), "public.t.ix");
    }
}
