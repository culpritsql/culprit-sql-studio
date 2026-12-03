//! Corroborate display names against the admitted catalog. The original finding and its reference keys are untouched.

use crate::{CatalogObjectRef, Finding, Snapshot, SubjectKind, dialect::GrammarProfile};

pub(super) fn redact_display_names(finding: &mut Finding, snapshot: Option<&Snapshot>, grammars: &[&GrammarProfile]) {
    let evidence = snapshot.map(|snapshot| NameEvidence { snapshot, refs: &finding.facts.catalog_refs });
    let kind = finding.subject.kind;
    mask(&mut finding.subject.name, grammars, |name| {
        evidence.as_ref().is_some_and(|evidence| evidence.subject(kind, name))
    });
    if let Some(table) = &mut finding.facts.table {
        mask(table, grammars, |name| evidence.as_ref().is_some_and(|evidence| evidence.table(name)));
    }
    for name in finding.facts.histogram_columns.iter_mut().chain(&mut finding.facts.index_keys) {
        mask(name, grammars, |name| evidence.as_ref().is_some_and(|evidence| evidence.column(name)));
    }
}

fn mask(name: &mut String, grammars: &[&GrammarProfile], corroborated: impl FnOnce(&str) -> bool) {
    if grammars.iter().any(|grammar| {
        super::sql::redact_strings_for_grammar(name, grammar) != *name
            || super::redact_prose_for_grammar(name, grammar) != *name
    }) && !corroborated(name)
    {
        *name = "…".into();
    }
}

struct NameEvidence<'a> {
    snapshot: &'a Snapshot,
    refs: &'a [CatalogObjectRef],
}

impl NameEvidence<'_> {
    fn subject(&self, kind: SubjectKind, name: &str) -> bool {
        match kind {
            SubjectKind::Query => self.snapshot.queries().iter().any(|query| query.id == name),
            SubjectKind::Database => self.snapshot.server.database == name,
            SubjectKind::Setting => self.snapshot.settings.iter().any(|setting| setting.name == name),
            SubjectKind::Table => self.table(name),
            SubjectKind::Index => self.snapshot.indexes.iter().any(|index| {
                (name == index.name || name == format!("{}.{}.{}", index.schema, index.table, index.name))
                    && (self.refs.is_empty()
                        || self.refs.iter().any(|r| {
                            matches!(r, CatalogObjectRef::Index { schema, table, index: actual }
                            if schema == &index.schema && table == &index.table && actual == &index.name)
                        }))
            }),
        }
    }

    fn table(&self, name: &str) -> bool {
        self.snapshot.tables.iter().any(|table| {
            (name == table.name || name == format!("{}.{}", table.schema, table.name))
                && self.relation(&table.schema, &table.name)
        }) || self.snapshot.sequences().any(|sequence| {
            name == sequence.name
                && (self.refs.is_empty()
                    || self
                        .refs
                        .iter()
                        .any(|r| matches!(r, CatalogObjectRef::Sequence { name } if name == &sequence.name)))
        })
    }

    fn column(&self, name: &str) -> bool {
        self.snapshot.columns.iter().any(|column| {
            name == column.name
                && self.relation(&column.schema, &column.table)
                && (self.refs.iter().all(|r| !matches!(r, CatalogObjectRef::Column { .. }))
                    || self.refs.iter().any(|r| {
                        matches!(r, CatalogObjectRef::Column { schema, table, column: actual }
                            if schema == &column.schema && table == &column.table && actual == &column.name)
                    }))
        })
    }

    fn relation(&self, schema: &str, table: &str) -> bool {
        self.refs.is_empty() || self.refs.iter().any(|reference| self.recorded_in(reference, schema, table))
    }

    fn recorded_in(&self, reference: &CatalogObjectRef, schema: &str, table: &str) -> bool {
        use CatalogObjectRef::*;

        let pair = |s: &str, t: &str| s == schema && t == table;
        let snapshot = self.snapshot;
        match reference {
            Table { schema, table } => {
                pair(schema, table) && snapshot.tables.iter().any(|row| row.schema == *schema && row.name == *table)
            }
            Index { schema, table, index } => {
                pair(schema, table)
                    && snapshot
                        .indexes
                        .iter()
                        .any(|row| row.schema == *schema && row.table == *table && row.name == *index)
            }
            Column { schema, table, column } => {
                pair(schema, table)
                    && snapshot
                        .columns
                        .iter()
                        .any(|row| row.schema == *schema && row.table == *table && row.name == *column)
            }
            ForeignKey { schema, table, name } => {
                pair(schema, table)
                    && snapshot
                        .foreign_keys
                        .iter()
                        .any(|row| row.schema == *schema && row.table == *table && row.name == *name)
            }
            Constraint { schema, table, name } => {
                pair(schema, table)
                    && snapshot
                        .constraints
                        .iter()
                        .any(|row| row.schema == *schema && row.table == *table && row.name == *name)
            }
            Statistics { schema, table, name } => {
                pair(schema, table)
                    && snapshot
                        .statistics
                        .iter()
                        .any(|row| row.schema == *schema && row.table == *table && row.name == *name)
            }
            Sequence { name } => snapshot
                .sequences()
                .any(|row| row.name == *name && row.table.as_deref() == Some(format!("{schema}.{table}").as_str())),
        }
    }
}
