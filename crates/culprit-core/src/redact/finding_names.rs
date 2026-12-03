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
            SubjectKind::Database => self.snapshot.server.database == name || self.linked_sequence(name),
            SubjectKind::Setting => self.snapshot.settings.iter().any(|setting| setting.name == name),
            SubjectKind::Table => self.table(name),
            SubjectKind::Index => {
                self.snapshot.indexes.iter().any(|index| {
                    name == index.name || name == format!("{}.{}.{}", index.schema, index.table, index.name)
                })
            }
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
        self.snapshot.columns.iter().any(|column| name == column.name)
    }
}
