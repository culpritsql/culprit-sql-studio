//! Portable finding text redaction and catalog-corroborated display-name masking.
//! The original finding and its reference keys stay untouched; only shareable copies are masked.

use culprit_model::dialect::GrammarProfile;
use culprit_model::finding::{CatalogObjectRef, Finding, FindingFacts, QueryRef, Subject, SubjectKind};
use culprit_model::sql::{ProseSource, redact_prose_for_grammar, redact_sql_for_grammar, redact_strings_for_grammar};
use culprit_model::{AdviceDisclosure, AdviceSql, Profile, SuggestedSql};

mod text;

/// Borrowed catalog names from an admitted scan used to corroborate display names on a shared finding.
pub struct CatalogNameEvidence<'a> {
    pub database: &'a str,
    pub storage: Option<crate::slow_storage::StorageEvidence<'a>>,
    /// Only labels corroborated by the source of this finding.
    pub prose_labels: culprit_model::sql::FindingProseLabels,
    /// A source, a wait or another word of the engine, as a shared scan shows it.
    pub native_name: &'a dyn Fn(&str) -> Option<String>,
    /// Every other name a shared scan shows: plans, constraints, types, rules, the log it read and the server's product.
    pub other_names: Vec<&'a str>,
    pub query_ids: Vec<&'a str>,
    /// The statements this finding is about. A shared scan shows them without their values.
    pub statements: Vec<&'a str>,
    pub tables: Vec<(&'a str, &'a str)>,
    pub columns: Vec<(&'a str, &'a str, &'a str)>,
    pub indexes: Vec<(&'a str, &'a str, &'a str)>,
    pub settings: Vec<&'a str>,
    pub sequences: Vec<&'a str>,
}

impl<'a> CatalogNameEvidence<'a> {
    /// The objects and queries a finding links to. A stored finding has no scan beside it.
    fn linked(links: &'a [CatalogObjectRef], queries: &'a [QueryRef]) -> Self {
        let mut names = Self {
            database: "",
            storage: None,
            prose_labels: Default::default(),
            native_name: &|_| None,
            other_names: Vec::new(),
            query_ids: queries.iter().map(|query| query.id.as_str()).collect(),
            statements: Vec::new(),
            tables: Vec::new(),
            columns: Vec::new(),
            indexes: Vec::new(),
            settings: Vec::new(),
            sequences: Vec::new(),
        };
        for reference in links {
            match reference {
                CatalogObjectRef::Table { .. } => {}
                CatalogObjectRef::Index { schema, table, index } => names.indexes.push((schema, table, index)),
                CatalogObjectRef::Column { schema, table, column } => names.columns.push((schema, table, column)),
                CatalogObjectRef::Sequence { name } => names.sequences.push(name),
                CatalogObjectRef::ForeignKey { name, .. }
                | CatalogObjectRef::Constraint { name, .. }
                | CatalogObjectRef::Statistics { name, .. } => names.other_names.push(name),
            }
            names.tables.extend(reference.table());
        }
        names
    }

    /// `name` as a shared copy shows it, when the scan holds it. A list needs every one of its names.
    fn shown(&self, name: &str, grammar: &GrammarProfile) -> Option<String> {
        if let Some(projected) = self.prose_labels.projected_display_name(name) {
            return Some(projected.to_owned());
        }
        if let Some(object) = self.object(name, grammar) {
            return Some(object);
        }
        let others = [&self.settings, &self.sequences, &self.query_ids, &self.other_names];
        if others.into_iter().any(|names| names.contains(&name)) {
            return Some(name.to_owned());
        }
        if let Some(native) = (self.native_name)(name) {
            return Some(native);
        }
        let list = name.contains(", ").then(|| name.split(", ").map(|name| self.shown(name, grammar)));
        Some(list?.collect::<Option<Vec<_>>>()?.join(", "))
    }

    /// A table, column or index as one of its qualified names. Where the schema is a database, the name keeps `….`.
    fn object(&self, name: &str, grammar: &GrammarProfile) -> Option<String> {
        let private = |schema: &str| {
            grammar.two_part_relation_leads_with_database
                && !grammar.redact_two_part_builtin_qualifiers.iter().any(|public| public.eq_ignore_ascii_case(schema))
        };
        let mut objects = (self.tables.iter().map(|&(schema, table)| (schema, table, None)))
            .chain(self.indexes.iter().map(|&(schema, table, index)| (schema, table, Some(index))))
            .chain(self.columns.iter().map(|&(schema, table, column)| (schema, table, Some(column))));
        objects.find_map(|(schema, table, member)| {
            let member_only =
                member == Some(name) || member.is_none() && (name == table || name == schema && !private(schema));
            let (qualifier, rest) = name
                .strip_prefix(schema)
                .or_else(|| name.strip_prefix("…"))
                .and_then(|rest| rest.strip_prefix('.'))
                .map_or((None, name), |rest| (Some(schema), rest));
            let rest_of = rest.strip_prefix(table);
            let whole = match member {
                None => qualifier.is_some() && rest_of == Some(""),
                Some(member) => rest_of.and_then(|rest| rest.strip_prefix('.')) == Some(member),
            };
            match qualifier {
                _ if member_only => Some(name.to_owned()),
                Some(schema) if whole && (private(schema) || name.starts_with("….")) => Some(format!("….{rest}")),
                _ => whole.then(|| name.to_owned()),
            }
        })
    }

    /// A finding can name its affected table directly or through an index. Match the complete
    /// stored spelling against the catalog before granting any visible portion of a name.
    pub fn bind_display_names(&mut self, subject: &Subject, facts: &FindingFacts, grammar: &GrammarProfile) {
        let evidence = NameEvidence {
            catalog: self,
            refs: &facts.catalog_refs,
            table_name: facts
                .table
                .as_deref()
                .or((subject.kind == SubjectKind::Table).then_some(subject.name.as_str())),
            index_name: (subject.kind == SubjectKind::Index).then_some(subject.name.as_str()),
        };
        let table = evidence.table_name.and_then(|name| {
            self.tables.iter().copied().find(|&(schema, table)| {
                name.strip_prefix(schema).and_then(|tail| tail.strip_prefix('.')) == Some(table)
                    || name.strip_prefix("….") == Some(table)
            })
        });
        let index = evidence.index_name.and_then(|name| {
            self.indexes.iter().copied().find(|&(schema, table, index)| {
                if name == index {
                    return false;
                }
                let raw = format!("{schema}.{table}.{index}");
                (name == raw || name == format!("….{table}.{index}")) && evidence.index(&raw)
            })
        });
        if let Some((schema, table)) = table {
            self.prose_labels.include_catalog_object(schema, table, None, grammar);
        }
        if let Some((schema, table, index)) = index {
            self.prose_labels.include_catalog_object(schema, table, Some(index), grammar);
        }
    }
}

/// Redact every portable text field, display name, and storage-file label on a finding.
pub fn redact_finding_fields<F>(
    finding: &mut Finding<F>,
    base_facts: impl Fn(&mut F) -> &mut FindingFacts,
    grammars: &[&GrammarProfile],
    display_grammars: &[&GrammarProfile],
    evidence: Option<&CatalogNameEvidence<'_>>,
    native_name: &dyn Fn(&str) -> Option<String>,
    owner: &Profile,
) -> culprit_model::Result<()> {
    // Refuse the entire projection before changing any public field if a typed step is invalid.
    if let Some(fix) = &mut finding.fix
        && let Some(sql) = &fix.sql
    {
        fix.sql = project_fix_sql(sql, owner, grammars)?;
    }
    redact_finding_text(finding, base_facts, display_grammars, evidence, native_name, owner);
    Ok(())
}

fn project_fix_sql(
    sql: &SuggestedSql,
    owner: &Profile,
    grammars: &[&GrammarProfile],
) -> culprit_model::Result<Option<SuggestedSql>> {
    let redact = |step: &AdviceSql| step.redact(AdviceDisclosure::Redacted, owner.dialect(), owner.grammar());
    match sql {
        SuggestedSql::Advice(step) => Ok(Some(SuggestedSql::Advice(redact(step)?))),
        SuggestedSql::Statement { text, source, follow_up } => {
            // Validate product guidance even when the evidence grammars disagree on the captured statement.
            let follow_up = follow_up.as_ref().map(redact).transpose()?;
            Ok(mask_finding_text(text, grammars, redact_sql_for_grammar).map(|text| SuggestedSql::Statement {
                text,
                source: *source,
                follow_up,
            }))
        }
    }
}

fn redact_finding_text<F>(
    finding: &mut Finding<F>,
    base_facts: impl Fn(&mut F) -> &mut FindingFacts,
    display_grammars: &[&GrammarProfile],
    evidence: Option<&CatalogNameEvidence<'_>>,
    native_name: &dyn Fn(&str) -> Option<String>,
    owner: &Profile,
) {
    let facts = base_facts(&mut finding.facts);
    let (recorded, links) = (std::mem::take(&mut facts.messages), facts.catalog_refs.clone());
    let queries = finding.queries.clone();
    let linked = CatalogNameEvidence { native_name, ..CatalogNameEvidence::linked(&links, &queries) };
    // A shared copy shows the finding's links too, and a retained scan can lack the catalog they come from.
    let names: Vec<_> = evidence.into_iter().chain([&linked]).collect();
    let messages = text::withhold_private_text(finding, recorded, &names, owner);
    let facts = base_facts(&mut finding.facts);
    facts.messages = messages;
    // Original editor locations authorize edits only in the original private document.
    facts.statement = None;
    facts.storage_point = None;
    facts.deadlock_group = None;
    redact_display_names(&mut finding.subject, facts, evidence, display_grammars);
    if !facts.storage_files.is_empty() {
        // A filename or native epoch can be ordinary prose. Rebuild the wording
        // from the matching public observation instead of scanning the sentence.
        let published = evidence
            .and_then(|catalog| catalog.storage.as_ref())
            .and_then(|storage| storage.published(&facts.storage_files));
        (facts.messages.title, facts.messages.summary) = (None, None);
        facts.messages.metric_texts.clear();
        let names = if let Some(published) = published {
            finding.title = published.title.render();
            finding.summary = published.summary.render();
            finding.subject.name = published.subject_name;
            (facts.messages.title, facts.messages.summary) = (Some(published.title), Some(published.summary));
            facts.storage_files = published.files;
            facts.storage_files.iter().map(|file| file.name.as_str()).collect::<Vec<_>>().join(", ")
        } else {
            for text in [&mut finding.title, &mut finding.summary, &mut finding.subject.name] {
                *text = "…".into();
            }
            facts.storage_files.clear();
            "…".to_owned()
        };
        for metric in &mut finding.metrics {
            if metric.text.is_some() && metric.key.is_empty() {
                metric.text = Some(names.clone());
            }
        }
    }
    if finding.subject.kind == SubjectKind::Table {
        project_database_qualifier(&mut finding.subject.name, owner.grammar());
    }
    if let Some(table) = &mut facts.table {
        project_database_qualifier(table, owner.grammar());
    }
}

fn project_database_qualifier(value: &mut String, owner: &GrammarProfile) {
    if owner.two_part_relation_leads_with_database && value.contains('.') {
        *value = culprit_model::sql::redact_identifier_chain_for_grammar(value, owner).unwrap_or_else(|| "…".into());
    }
}

pub fn mask_finding_text(
    text: &str,
    grammars: &[&GrammarProfile],
    redact: impl Fn(&str, &GrammarProfile) -> String,
) -> Option<String> {
    let mut masked = None;
    for grammar in grammars {
        let candidate = redact(text, grammar);
        if candidate == text {
            continue;
        }
        // Every reader sees the original bytes. If two masks disagree, withhold the field
        // so an earlier substitution cannot hide a literal from another reader.
        if masked.as_ref().is_some_and(|previous| previous != &candidate) {
            return None;
        }
        masked = Some(candidate);
    }
    Some(masked.unwrap_or_else(|| text.to_owned()))
}

pub fn redact_display_names(
    subject: &mut Subject,
    facts: &mut FindingFacts,
    catalog: Option<&CatalogNameEvidence<'_>>,
    grammars: &[&GrammarProfile],
) {
    let kind = subject.kind;
    let subject_name = subject.name.as_str();
    let evidence = catalog.map(|catalog| NameEvidence {
        catalog,
        refs: &facts.catalog_refs,
        table_name: facts.table.as_deref().or((kind == SubjectKind::Table).then_some(subject_name)),
        index_name: (kind == SubjectKind::Index).then_some(subject_name),
    });
    for name in facts.histogram_columns.iter_mut().chain(&mut facts.index_keys) {
        mask(name, grammars, |name| evidence.as_ref().is_some_and(|evidence| evidence.column(name)));
    }
    let mask_subject = needs_mask(subject_name, grammars)
        && !evidence.as_ref().is_some_and(|evidence| evidence.subject(kind, subject_name));
    let mask_table = facts.table.as_deref().is_some_and(|name| {
        needs_mask(name, grammars) && !evidence.as_ref().is_some_and(|evidence| evidence.table(name))
    });
    let project = |name: &mut String, corroborated: bool, mask: bool| {
        if corroborated
            && let Some(label) = catalog.and_then(|catalog| catalog.prose_labels.projected_display_name(name))
        {
            *name = label.to_owned();
        } else if mask {
            *name = "…".into();
        }
    };
    let labeled_subject = matches!(kind, SubjectKind::Table | SubjectKind::Index)
        || (kind == SubjectKind::Database && subject_name.contains(['/', '\\']));
    project(&mut subject.name, labeled_subject, mask_subject);
    if let Some(table) = &mut facts.table {
        project(table, true, mask_table);
    }
}

fn mask(name: &mut String, grammars: &[&GrammarProfile], corroborated: impl FnOnce(&str) -> bool) {
    if needs_mask(name, grammars) && !corroborated(name) {
        *name = "…".into();
    }
}

fn needs_mask(name: &str, grammars: &[&GrammarProfile]) -> bool {
    grammars.iter().any(|grammar| {
        redact_strings_for_grammar(name, grammar) != name
            || redact_prose_for_grammar(name, grammar, ProseSource::User) != name
    })
}

struct NameEvidence<'a> {
    catalog: &'a CatalogNameEvidence<'a>,
    refs: &'a [CatalogObjectRef],
    table_name: Option<&'a str>,
    index_name: Option<&'a str>,
}

impl NameEvidence<'_> {
    fn subject(&self, kind: SubjectKind, name: &str) -> bool {
        match kind {
            SubjectKind::Query => self.catalog.query_ids.contains(&name),
            SubjectKind::Database => self.catalog.database == name || self.linked_sequence(name),
            SubjectKind::Setting => self.catalog.settings.contains(&name),
            SubjectKind::Table => self.table(name),
            SubjectKind::Index => self.index(name),
        }
    }

    fn table(&self, name: &str) -> bool {
        self.catalog.tables.iter().any(|&(schema, table)| name == table || name == format!("{schema}.{table}"))
    }

    fn linked_sequence(&self, name: &str) -> bool {
        // Sequence findings use the database subject on the wire and carry an exact sequence link.
        self.refs
            .iter()
            .any(|reference| matches!(reference, CatalogObjectRef::Sequence { name: linked } if linked == name))
            && self.catalog.sequences.contains(&name)
    }

    fn column(&self, name: &str) -> bool {
        self.catalog.columns.iter().any(|&(schema, table, col)| {
            name == col
                && self.bound_object(schema, table, name, |reference| match reference {
                    CatalogObjectRef::Column { schema, table, column } => Some((schema, table, column)),
                    _ => None,
                })
        })
    }

    fn index(&self, name: &str) -> bool {
        self.catalog.indexes.iter().any(|&(schema, table, index)| {
            index_name_matches(name, schema, table, index)
                && self.bound_object(schema, table, index, |reference| match reference {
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
            (s.as_str(), t.as_str()) == (schema, table)
                && self.catalog.tables.iter().any(|&(row_s, row_t)| row_s == *s && row_t == *t)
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
                    && self
                        .catalog
                        .indexes
                        .iter()
                        .any(|&(row_s, row_t, row_name)| row_s == *s && row_t == *t && row_name == *name)
            })
    }
}

fn index_name_matches(name: &str, schema: &str, table: &str, index: &str) -> bool {
    name == index || name == format!("{schema}.{table}.{index}")
}

/// Plan engine and identifier references on one workload query for evidence-grammar collection.
pub struct FindingQueryEvidence<'a> {
    pub id: &'a str,
    pub current_plan: Option<(&'a culprit_model::EngineId, Option<&'a str>)>,
    pub retained_plan: Option<(&'a culprit_model::EngineId, Option<&'a str>)>,
}

/// Collect every SQL grammar required to safely mask `finding` against its referenced plans and native facts.
pub fn collect_finding_evidence_grammars<'a, F: culprit_model::EngineOwners<culprit_model::EngineId>>(
    finding: &Finding<F>,
    base_facts: &FindingFacts,
    queries: impl IntoIterator<Item = FindingQueryEvidence<'a>>,
    roster: &culprit_model::Roster,
    grammars: &mut Vec<&'static GrammarProfile>,
) -> culprit_model::Result<()> {
    use std::collections::BTreeSet;

    let mut add = |grammar: &'static GrammarProfile| {
        if !grammars.iter().any(|existing| std::ptr::eq(*existing, grammar)) {
            grammars.push(grammar);
        }
    };
    let native_claims = culprit_model::OwnerVisitor::collect(&finding.facts)
        .map_err(|_| culprit_model::EngineRefusal::InvalidSource)?;
    let has_native_evidence = !native_claims.owners().is_empty();
    for owner_id in native_claims.owners() {
        add(roster.require(owner_id)?.grammar());
    }

    let primary_query = finding
        .queries
        .first()
        .map(|query| query.id.as_str())
        .filter(|id| finding.queries.iter().all(|query| query.id == *id));
    let baseline = base_facts.plan_baseline.as_ref().map(|baseline| baseline.query.as_str());
    let disjoint_baseline = baseline.is_some_and(|id| Some(id) != primary_query);
    let referenced: BTreeSet<_> = finding.queries.iter().map(|query| query.id.as_str()).chain(baseline).collect();
    let mut missing = referenced.clone();
    let mut linked = Vec::new();
    let unbound_node = finding.queries.iter().any(|query| query.plan_node.is_some());
    let timing_comparison = matches!(
        base_facts.runtime_variation,
        Some(culprit_model::finding::FindingRuntimeVariation::PlanAverages { .. })
    );
    let mut plan_ids: BTreeSet<_> = base_facts
        .plan_change
        .iter()
        .flat_map(|change| [change.from.as_str(), change.to.as_str()])
        .chain(base_facts.recommended_plan.iter().map(|plan| plan.plan.as_str()))
        .collect();
    let unbound_text = plan_ids.is_empty();

    for query in queries {
        if !referenced.contains(query.id) {
            continue;
        }
        linked.push(query.id);
        if query.current_plan.is_some() {
            missing.remove(query.id);
        }
        for (engine_id, plan_id) in query.current_plan.into_iter().chain(query.retained_plan) {
            add(roster.require(engine_id)?.grammar());
            if primary_query == Some(query.id)
                && let Some(id) = plan_id
            {
                plan_ids.remove(id);
            }
        }
    }
    if has_native_evidence
        || unbound_text
        || unbound_node
        || timing_comparison
        || disjoint_baseline
        || !culprit_model::workload::QueryPositions::new(linked).is_complete()
        || !missing.is_empty()
        || !plan_ids.is_empty()
    {
        for engine in roster.engines() {
            add(engine.grammar());
        }
    }
    Ok(())
}

/// Borrowed snapshot inputs used to corroborate object and file labels in a finding's prose.
pub struct FindingProseInput<'a> {
    pub redaction_stamps: Option<&'a culprit_model::RedactionStamps>,
    pub deadlocks: Option<&'a culprit_model::deadlock::DeadlockReport>,
    pub spaces: Vec<&'a culprit_model::resources::SpaceUsage>,
    /// The procedure or view that holds the finding's one query.
    pub query_object: Option<&'a str>,
}

pub fn finding_prose_labels<F>(
    finding: &Finding<F>,
    input: FindingProseInput<'_>,
    profile: &Profile,
) -> culprit_model::sql::FindingProseLabels {
    let mut labels = culprit_model::sql::FindingProseLabels::default();
    if let Some(name) = input.query_object {
        labels.include_query_object(name, profile.grammar());
    }
    // The shared snapshot shows these tables under the same names.
    let deadlocks = input.deadlocks.filter(|report| report.has_database_scope());
    for name in deadlocks.iter().flat_map(|report| &report.deadlocks).flat_map(|deadlock| &deadlock.objects) {
        labels.include_deadlock_object(name, profile);
    }
    bind_file_labels(finding, &input, &mut labels);
    labels
}

fn bind_file_labels<F>(
    finding: &Finding<F>,
    input: &FindingProseInput<'_>,
    labels: &mut culprit_model::sql::FindingProseLabels,
) {
    if finding.subject.kind != SubjectKind::Database {
        return;
    }
    let subject = &finding.subject.name;
    let stamps = input.redaction_stamps.map(culprit_model::RedactionStamps::lookup).unwrap_or_default();
    let mut bind = |name: &str, token: Option<&culprit_model::RedactionToken>| {
        let confirmed =
            token.filter(|token| stamps.mask(culprit_model::SensitiveKind::FilePath, name) == token.as_str());
        labels.include_file(name, confirmed);
    };
    for space in &input.spaces {
        if subject != &space.name && space.name_token.as_ref().is_none_or(|token| subject != token.as_str()) {
            continue;
        }
        bind(&space.name, space.name_token.as_ref());
        for part in &space.parts {
            bind(&part.name, part.name_token.as_ref());
        }
    }
}

#[cfg(test)]
mod tests;
