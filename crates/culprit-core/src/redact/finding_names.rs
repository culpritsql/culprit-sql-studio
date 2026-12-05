//! Corroborate display names against the admitted catalog. The original finding and its reference keys are untouched.

use crate::{CatalogObjectRef, Finding, SnapshotDraft as Snapshot, SubjectKind, dialect::GrammarProfile};

pub(super) fn redact_display_names(finding: &mut Finding, snapshot: Option<&Snapshot>, grammars: &[&GrammarProfile]) {
    let kind = finding.subject.kind;
    let subject_name = finding.base.subject.name.as_str();
    let evidence = snapshot.map(|snapshot| NameEvidence {
        snapshot,
        refs: &finding.base.facts.base.catalog_refs,
        table_name: finding.base.facts.base.table.as_deref().or((kind == SubjectKind::Table).then_some(subject_name)),
        index_name: (kind == SubjectKind::Index).then_some(subject_name),
    });
    for name in finding.base.facts.base.histogram_columns.iter_mut().chain(&mut finding.base.facts.base.index_keys) {
        mask(name, grammars, |name| evidence.as_ref().is_some_and(|evidence| evidence.column(name)));
    }
    let mask_subject = needs_mask(subject_name, grammars)
        && !evidence.as_ref().is_some_and(|evidence| evidence.subject(kind, subject_name));
    let mask_table = finding.facts.table.as_deref().is_some_and(|name| {
        needs_mask(name, grammars) && !evidence.as_ref().is_some_and(|evidence| evidence.table(name))
    });
    if mask_subject {
        finding.subject.name = "…".into();
    }
    if mask_table {
        finding.facts.table = Some("…".into());
    }
}

fn mask(name: &mut String, grammars: &[&GrammarProfile], corroborated: impl FnOnce(&str) -> bool) {
    if needs_mask(name, grammars) && !corroborated(name) {
        *name = "…".into();
    }
}

fn needs_mask(name: &str, grammars: &[&GrammarProfile]) -> bool {
    grammars.iter().any(|grammar| {
        super::sql::redact_strings_for_grammar(name, grammar) != name
            || super::redact_prose_for_grammar(name, grammar) != name
    })
}

struct NameEvidence<'a> {
    snapshot: &'a Snapshot,
    refs: &'a [CatalogObjectRef],
    table_name: Option<&'a str>,
    index_name: Option<&'a str>,
}

impl NameEvidence<'_> {
    fn subject(&self, kind: SubjectKind, name: &str) -> bool {
        match kind {
            SubjectKind::Query => self.snapshot.queries().iter().any(|query| query.id == name),
            SubjectKind::Database => self.snapshot.server.database == name || self.linked_sequence(name),
            SubjectKind::Setting => self.snapshot.settings.iter().any(|setting| setting.name == name),
            SubjectKind::Table => self.table(name),
            SubjectKind::Index => self.index(name),
        }
    }

    fn table(&self, name: &str) -> bool {
        self.snapshot
            .tables
            .iter()
            .any(|table| name == table.name || name == format!("{}.{}", table.schema, table.name))
    }

    fn linked_sequence(&self, name: &str) -> bool {
        // Sequence findings use the database subject on the wire and carry an exact sequence link.
        self.refs
            .iter()
            .any(|reference| matches!(reference, CatalogObjectRef::Sequence { name: linked } if linked == name))
            && self.snapshot.sequences().any(|sequence| sequence.name == name)
    }

    fn column(&self, name: &str) -> bool {
        self.snapshot.columns.iter().any(|column| {
            name == column.name
                && self.bound_object(&column.schema, &column.table, name, |reference| match reference {
                    CatalogObjectRef::Column { schema, table, column } => Some((schema, table, column)),
                    _ => None,
                })
        })
    }

    fn index(&self, name: &str) -> bool {
        self.snapshot.indexes.iter().any(|index| {
            index_name_matches(name, &index.schema, &index.table, &index.name)
                && self.bound_object(&index.schema, &index.table, &index.name, |reference| match reference {
                    CatalogObjectRef::Index { schema, table, index } => Some((schema, table, index)),
                    _ => None,
                })
        })
    }

    fn bound_object(
        &self,
        schema: &str,
        table: &str,
        name: &str,
        object: impl Fn(&CatalogObjectRef) -> Option<(&String, &String, &String)>,
    ) -> bool {
        let mut bindings = self.refs.iter().filter_map(object).peekable();
        (bindings.peek().is_none()
            || bindings.any(|(s, t, n)| (s.as_str(), t.as_str(), n.as_str()) == (schema, table, name)))
            && self.bound_relation(schema, table)
    }

    fn bound_relation(&self, schema: &str, table: &str) -> bool {
        // A table link anchors an identified subject or affected table. A link to a different
        // object may supply supporting evidence without binding the display name to that object.
        let mut tables = self
            .refs
            .iter()
            .filter_map(|reference| match reference {
                CatalogObjectRef::Table { schema, table }
                    if self.table_name.is_some_and(|name| name == table || name == format!("{schema}.{table}")) =>
                {
                    Some((schema, table))
                }
                _ => None,
            })
            .peekable();
        let matches = |(s, t): (&String, &String)| {
            (s.as_str(), t.as_str()) == (schema, table) && self.snapshot.table(schema, table).is_some()
        };
        if tables.peek().is_some() {
            return tables.any(matches);
        }
        let mut indexes = self
            .refs
            .iter()
            .filter_map(|reference| match reference {
                CatalogObjectRef::Index { schema, table, index }
                    if self.index_name.is_some_and(|name| index_name_matches(name, schema, table, index)) =>
                {
                    Some((schema, table, index))
                }
                _ => None,
            })
            .peekable();
        indexes.peek().is_none()
            || indexes.any(|(s, t, name)| {
                (s.as_str(), t.as_str()) == (schema, table)
                    && self.snapshot.indexes.iter().any(|row| row.schema == *s && row.table == *t && row.name == *name)
            })
    }
}

fn index_name_matches(name: &str, schema: &str, table: &str, index: &str) -> bool {
    name == index || name == format!("{schema}.{table}.{index}")
}
