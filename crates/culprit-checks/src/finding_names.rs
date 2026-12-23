//! Portable finding text redaction and catalog-corroborated display-name masking.
//! The original finding and its reference keys stay untouched; only shareable copies are masked.

use culprit_model::dialect::GrammarProfile;
use culprit_model::finding::{CatalogObjectRef, Finding, FindingFacts, Subject, SubjectKind};
use culprit_model::sql::{
    ProseSource, redact_finding_label_for_grammar, redact_prose_for_grammar, redact_sql_for_grammar,
    redact_strings_for_grammar,
};
use culprit_model::{AdviceDisclosure, AdviceSql, Profile, SuggestedSql};

/// Closed positive allowlist of built-in checks whose `impact.label` is constructed solely from product words and
/// measured numbers (rulings.md:59, R43b-H1). Explicitly excludes `log-reuse-blocked` (embeds SQL Server's raw
/// `log_reuse_wait_desc`), unknown checks, future checks, and external plugins — all of which default to `User`.
const PRODUCT_IMPACT_LABEL_CHECKS: &[&str] = &[
    "audit-disabled",
    "backup-retention-short",
    "big-result",
    "chatty-query",
    "checkpoint-pressure",
    "cluster-health",
    "compilation-policy",
    "compile-pressure",
    "compile-queue",
    "config",
    "connection-churn",
    "dead-rows",
    "deadlocks",
    "duplicate-index",
    "failing-query",
    "filtered-scan",
    "heap-table",
    "heavy-query",
    "held-cleanup",
    "hot-rows",
    "hot-updates",
    "integrity-check-overdue",
    "internal-retries",
    "jit-overhead",
    "large-rows",
    "last-actual-plans",
    "last-page-insert",
    "lock-escalations",
    "lock-time",
    "log-volume",
    "logged-errors",
    "memory-grant",
    "memory-queue",
    "missing-histogram",
    "missing-index",
    "multixact-age",
    "network-wait",
    "operational-errors",
    "over-indexed",
    "overlapping-index",
    "parallel-worker-shortfall",
    "parameter-sensitive",
    "password-auth-enabled",
    "plan-insights",
    "plan-regression",
    "plan-warnings",
    "planning-time",
    "public-endpoint",
    "query-family",
    "regression",
    "repeated-request",
    "replica-lag",
    "row-lock-waits",
    "scan-heavy",
    "sequence-capacity",
    "slow-storage",
    "sql-lint",
    "stale-stats",
    "storage-capacity",
    "sync-stats-refresh",
    "table-bloat",
    "temp-spill",
    "tier-limit",
    "tuning-advice",
    "unencrypted-connections",
    "unindexed-fk",
    "unstable-query",
    "untrusted-constraint",
    "unused-index",
    "worker-pressure",
    "xid-age",
];

/// Closed positive allowlist of built-in checks whose keyed metrics (when `m.key` is also a registered catalog key and
/// not `check.slow_storage.metric.native_file`) carry product metric labels.
const PRODUCT_KEYED_METRIC_LABEL_CHECKS: &[&str] = &[
    "audit-disabled",
    "backup-retention-short",
    "big-result",
    "chatty-query",
    "checkpoint-pressure",
    "cluster-health",
    "compilation-policy",
    "compile-pressure",
    "compile-queue",
    "config",
    "connection-churn",
    "dead-rows",
    "deadlocks",
    "duplicate-index",
    "failing-query",
    "filtered-scan",
    "heap-table",
    "heavy-query",
    "held-cleanup",
    "hot-rows",
    "hot-updates",
    "integrity-check-overdue",
    "internal-retries",
    "jit-overhead",
    "large-rows",
    "last-actual-plans",
    "last-page-insert",
    "lock-escalations",
    "lock-time",
    "log-reuse-blocked",
    "log-volume",
    "logged-errors",
    "memory-grant",
    "memory-queue",
    "missing-histogram",
    "missing-index",
    "multixact-age",
    "network-wait",
    "operational-errors",
    "over-indexed",
    "overlapping-index",
    "parallel-worker-shortfall",
    "parameter-sensitive",
    "password-auth-enabled",
    "plan-insights",
    "plan-regression",
    "plan-warnings",
    "planning-time",
    "public-endpoint",
    "query-family",
    "regression",
    "repeated-request",
    "replica-lag",
    "row-lock-waits",
    "scan-heavy",
    "sequence-capacity",
    "slow-storage",
    "sql-lint",
    "stale-stats",
    "storage-capacity",
    "sync-stats-refresh",
    "table-bloat",
    "temp-spill",
    "tier-limit",
    "tuning-advice",
    "unencrypted-connections",
    "unindexed-fk",
    "unstable-query",
    "untrusted-constraint",
    "unused-index",
    "worker-pressure",
    "xid-age",
];

/// Closed positive allowlist of built-in checks whose unkeyed metrics (`m.key.is_empty()`) carry product labels only.
/// Explicitly excludes `memory-queue`, `slow-storage`, `storage-capacity`, and all unknown/plugin/future checks.
const PRODUCT_UNKEYED_METRIC_LABEL_CHECKS: &[&str] = &[
    "audit-disabled",
    "backup-retention-short",
    "big-result",
    "chatty-query",
    "checkpoint-pressure",
    "cluster-health",
    "compilation-policy",
    "compile-pressure",
    "compile-queue",
    "config",
    "connection-churn",
    "dead-rows",
    "deadlocks",
    "duplicate-index",
    "failing-query",
    "filtered-scan",
    "heap-table",
    "heavy-query",
    "held-cleanup",
    "hot-rows",
    "hot-updates",
    "integrity-check-overdue",
    "internal-retries",
    "jit-overhead",
    "large-rows",
    "last-actual-plans",
    "last-page-insert",
    "lock-escalations",
    "lock-time",
    "log-reuse-blocked",
    "log-volume",
    "logged-errors",
    "memory-grant",
    "missing-histogram",
    "missing-index",
    "multixact-age",
    "network-wait",
    "operational-errors",
    "over-indexed",
    "overlapping-index",
    "parallel-worker-shortfall",
    "parameter-sensitive",
    "password-auth-enabled",
    "plan-insights",
    "plan-regression",
    "plan-warnings",
    "planning-time",
    "public-endpoint",
    "query-family",
    "regression",
    "repeated-request",
    "replica-lag",
    "row-lock-waits",
    "scan-heavy",
    "sequence-capacity",
    "sql-lint",
    "stale-stats",
    "sync-stats-refresh",
    "table-bloat",
    "temp-spill",
    "tier-limit",
    "tuning-advice",
    "unencrypted-connections",
    "unindexed-fk",
    "unstable-query",
    "untrusted-constraint",
    "unused-index",
    "worker-pressure",
    "xid-age",
];

fn impact_label_source(check_id: &str) -> ProseSource {
    if PRODUCT_IMPACT_LABEL_CHECKS.binary_search(&check_id).is_ok() { ProseSource::Product } else { ProseSource::User }
}

fn metric_label_source(check_id: &str, metric_key: &str) -> ProseSource {
    if metric_key == "check.slow_storage.metric.native_file" {
        return ProseSource::Engine;
    }
    if metric_key.is_empty() {
        return if PRODUCT_UNKEYED_METRIC_LABEL_CHECKS.binary_search(&check_id).is_ok() {
            ProseSource::Product
        } else {
            ProseSource::User
        };
    }
    if PRODUCT_KEYED_METRIC_LABEL_CHECKS.binary_search(&check_id).is_ok()
        && culprit_model::i18n::english().message(metric_key).is_some()
    {
        ProseSource::Product
    } else {
        ProseSource::User
    }
}

/// Borrowed catalog names from an admitted scan used to corroborate display names on a shared finding.
pub struct CatalogNameEvidence<'a> {
    pub database: &'a str,
    pub storage: Option<crate::slow_storage::StorageEvidence<'a>>,
    /// Only labels corroborated by the source of this finding.
    pub prose_labels: culprit_model::sql::FindingProseLabels,
    pub query_ids: Vec<&'a str>,
    pub tables: Vec<(&'a str, &'a str)>,
    pub columns: Vec<(&'a str, &'a str, &'a str)>,
    pub indexes: Vec<(&'a str, &'a str, &'a str)>,
    pub settings: Vec<&'a str>,
    pub sequences: Vec<&'a str>,
}

impl CatalogNameEvidence<'_> {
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
    base_facts: impl FnOnce(&mut F) -> &mut FindingFacts,
    grammars: &[&GrammarProfile],
    display_grammars: &[&GrammarProfile],
    evidence: Option<&CatalogNameEvidence<'_>>,
    owner: &Profile,
) -> culprit_model::Result<()> {
    // Refuse the entire projection before changing any public field if a typed step is invalid.
    if let Some(fix) = &mut finding.fix
        && let Some(sql) = &fix.sql
    {
        fix.sql = project_fix_sql(sql, owner, grammars)?;
    }
    redact_finding_text(finding, base_facts, grammars, display_grammars, evidence, owner.grammar());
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
    base_facts: impl FnOnce(&mut F) -> &mut FindingFacts,
    grammars: &[&GrammarProfile],
    display_grammars: &[&GrammarProfile],
    evidence: Option<&CatalogNameEvidence<'_>>,
    owner: &GrammarProfile,
) {
    let user_prose = |text: &str| {
        mask_finding_text(text, grammars, |text, grammar| redact_prose_for_grammar(text, grammar, ProseSource::User))
            .unwrap_or_else(|| "…".into())
    };
    let finding_prose = |text: &str| match evidence {
        Some(catalog) => catalog.prose_labels.redact_prose(text),
        None => user_prose(text),
    };
    // A native event can establish a table without a table inventory. A whole qualified
    // argument still follows the owner's relation rules. Never interpret a sentence as SQL.
    let recorded_prose = |text: &str| {
        let mut projected = finding_prose(text);
        if finding.subject.kind == SubjectKind::Table
            && owner.two_part_relation_leads_with_database
            && text.split_once('.').is_some_and(|(schema, table)| {
                owner.is_regular_identifier(schema) && owner.is_regular_identifier(table)
            })
        {
            project_database_qualifier(&mut projected, owner);
        }
        projected
    };
    let redact_label = |text: &mut String, source: ProseSource| {
        if text.contains(['/', '\\'])
            && let Some(projected) = evidence.and_then(|catalog| catalog.prose_labels.projected_display_name(text))
        {
            *text = projected.to_owned();
            return;
        }
        if display_grammars.iter().any(|grammar| redact_finding_label_for_grammar(text, grammar, source) != *text) {
            *text = "…".into();
        }
    };
    let check_id = finding.check.as_str();
    let facts = base_facts(&mut finding.facts);
    // Original editor locations authorize edits only in the original private document.
    facts.statement = None;
    facts.storage_point = None;
    facts.deadlock_group = None;
    if let Some(title) = &mut facts.messages.title {
        culprit_model::redact::redact_recorded_message(title, &recorded_prose);
        finding.title = title.render();
    } else {
        finding.title = finding_prose(&finding.title);
    }
    if let Some(summary) = &mut facts.messages.summary {
        culprit_model::redact::redact_recorded_message(summary, &recorded_prose);
        finding.summary = summary.render();
    } else {
        finding.summary = finding_prose(&finding.summary);
    }
    finding.caveats = finding.caveats.iter().map(|c| finding_prose(c)).collect();
    facts.messages.verify.truncate(finding.verify.len());
    for (idx, v) in finding.verify.iter_mut().enumerate() {
        if let Some(recorded) = facts.messages.verify.get_mut(idx) {
            culprit_model::redact::redact_recorded_message(recorded, &recorded_prose);
            *v = recorded.render();
        } else {
            *v = finding_prose(v);
        }
    }
    let impact_source = impact_label_source(check_id);
    redact_label(&mut finding.impact.label, impact_source);
    facts.messages.metric_texts.retain(|&idx, _| {
        usize::try_from(idx).ok().and_then(|i| finding.metrics.get(i)).is_some_and(|m| m.text.is_some())
    });
    for (idx, m) in finding.metrics.iter_mut().enumerate() {
        let metric_source = metric_label_source(check_id, &m.key);
        redact_label(&mut m.label, metric_source);
        if m.text.is_some()
            && let Some(recorded) = u32::try_from(idx).ok().and_then(|i| facts.messages.metric_texts.get_mut(&i))
        {
            culprit_model::redact::redact_recorded_value(recorded, &user_prose);
            m.text = Some(recorded.render_text());
        } else {
            m.text = m.text.as_deref().map(user_prose);
        }
    }
    for q in &mut finding.queries {
        q.note = q.note.as_deref().map(user_prose);
    }
    if let Some(fix) = &mut finding.fix {
        if let Some(recorded) = &mut facts.messages.fix_summary {
            culprit_model::redact::redact_recorded_message(recorded, &recorded_prose);
            fix.summary = recorded.render();
        } else {
            fix.summary = finding_prose(&fix.summary);
        }
        fix.cost = fix.cost.as_deref().map(finding_prose);
    } else {
        facts.messages.fix_summary = None;
    }
    redact_display_names(&mut finding.subject, facts, evidence, display_grammars);
    if !facts.storage_files.is_empty() {
        // A filename or native epoch can be ordinary prose. Rebuild the wording
        // from the matching public observation instead of scanning the sentence.
        let published = evidence
            .and_then(|catalog| catalog.storage.as_ref())
            .and_then(|storage| storage.published(&facts.storage_files));
        facts.messages.title = None;
        facts.messages.summary = None;
        facts.messages.metric_texts.clear();
        let names = if let Some((labels, files)) = published {
            finding.title = labels.title;
            finding.summary = labels.summary;
            finding.subject.name = labels.subject_name.unwrap_or_default();
            facts.storage_files = files;
            facts.storage_files.iter().map(|file| file.name.as_str()).collect::<Vec<_>>().join(", ")
        } else {
            finding.title = "…".into();
            finding.summary = "…".into();
            finding.subject.name = "…".into();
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
        project_database_qualifier(&mut finding.subject.name, owner);
    }
    if let Some(table) = &mut facts.table {
        project_database_qualifier(table, owner);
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

/// Primary query and decoded plan-node relations for display-label corroboration.
pub struct FindingQueryLabelInput<'a> {
    pub object_name: Option<&'a str>,
    pub plan_engine: Option<&'a culprit_model::EngineId>,
    pub plan_nodes: Vec<&'a culprit_model::plan::PlanNode>,
}

pub type TableLookup<'a> = dyn Fn(&str, &str) -> Option<(&'a str, &'a str)> + 'a;

/// Borrowed snapshot inputs used to corroborate object and file labels in a finding's prose.
pub struct FindingProseInput<'a> {
    pub database: &'a str,
    pub engine: &'a culprit_model::EngineId,
    pub redaction_stamps: Option<&'a culprit_model::RedactionStamps>,
    pub deadlocks: Option<&'a culprit_model::deadlock::DeadlockReport>,
    pub spaces: Vec<&'a culprit_model::resources::SpaceUsage>,
    pub primary_query: Option<FindingQueryLabelInput<'a>>,
    pub lookup_table: &'a TableLookup<'a>,
}

pub fn finding_prose_labels<F>(
    finding: &Finding<F>,
    base_facts: &FindingFacts,
    input: FindingProseInput<'_>,
    profile: &Profile,
) -> culprit_model::sql::FindingProseLabels {
    let mut labels = culprit_model::sql::FindingProseLabels::default();
    bind_query_labels(finding, &input, profile, &mut labels);
    if let Some(group) = base_facts.deadlock_group()
        && input.deadlocks.is_some_and(|report| {
            report.has_database_scope() && report.deadlocks.iter().any(|graph| group.contains(graph))
        })
    {
        for name in &group.objects {
            labels.include_deadlock_object(name, profile);
        }
    }
    bind_file_labels(finding, &input, &mut labels);
    labels
}

fn bind_query_labels<F>(
    finding: &Finding<F>,
    input: &FindingProseInput<'_>,
    profile: &Profile,
    labels: &mut culprit_model::sql::FindingProseLabels,
) {
    let Some(reference) = finding.queries.first() else { return };
    if finding.queries.iter().any(|other| other.id != reference.id) {
        return;
    }
    let Some(query) = &input.primary_query else { return };
    if let Some(name) = query.object_name {
        labels.include_query_object(name, profile.grammar());
    }
    if query.plan_engine != Some(input.engine) {
        return;
    }
    let Some(step) = reference.plan_node else { return };
    if finding.queries.iter().any(|other| other.plan_node != Some(step)) {
        return;
    }
    let Some(relation) =
        query.plan_nodes.iter().find(|node| node.id == step).and_then(|node| node.names.relation.as_ref())
    else {
        return;
    };
    let Some(schema) = relation.schema.as_ref() else { return };
    let Some((row_schema, row_name)) = (input.lookup_table)(schema.as_str(), relation.relation.as_str()) else {
        return;
    };
    let target = culprit_check_kit::statement_handle::TableTarget::new(input.database, row_schema, row_name, false);
    if target.matches_relation(relation) {
        labels.include_catalog_object(row_schema, row_name, None, profile.grammar());
    }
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
