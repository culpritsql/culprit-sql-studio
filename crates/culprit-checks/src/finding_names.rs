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

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::dialect::{
        Backslash, DashCommentRule, DollarQuote, DoubleQuote, HashLineComment, IdentifierQuote, LineCommentEnd,
        PredicateCase, PreviewLimit, SettingTextLiteral, SqlMode,
    };

    static TEST_GRAMMAR: GrammarProfile = GrammarProfile {
        editor_batch_word: None,
        editor_configuration_section: None,
        strict_identifier_quote: IdentifierQuote::DoubleQuoteDoubling,
        modes: &[
            SqlMode { backslash: Backslash::Literal, double_quote: DoubleQuote::Identifier },
            SqlMode { backslash: Backslash::Literal, double_quote: DoubleQuote::String },
        ],
        default_double_quote: DoubleQuote::Identifier,
        default_string_backslash_escapes: false,
        ansi_quotes_sql_mode: false,
        accept_bracket_identifiers: false,
        accept_backtick_identifiers: false,
        unambiguous_double_quoted_identifiers: true,
        backtick_identifier_backslash_escapes: false,
        double_quoted_identifier_backslash_escapes: false,
        reject_identifier_backslashes_for_catalog_lookup: false,
        lowercase_bare_catalog_identifiers: false,
        catalog_identifier_case_may_be_ambiguous: false,
        statement_word_extra_continue: b"",
        predicate_case: PredicateCase::FoldAll,
        bare_predicate_keywords: &[],
        reserved_identifiers: &[],
        regular_identifier: culprit_model::dialect::RegularIdentifier::ASCII_WORD,
        dollar_quote: DollarQuote::Disabled,
        as_dollar_routine_bodies: false,
        unicode_quotes: None,
        parenthesized_parameter_prefixes: b"",
        e_prefixed_string_escapes: false,
        escape_string_continuation_space: b"",
        hash_line_comment: HashLineComment::Disabled,
        slash_line_comments: false,
        line_comment_end: LineCommentEnd::Lf,
        read_dash_comment: DashCommentRule::Always,
        span_dash_comment: DashCommentRule::Always,
        nested_block_comments: false,
        executable_comments: false,
        unclosed_quote_after_separator_is_error: false,
        fingerprint_named_parameters: b"",
        fingerprint_dollar_number_parameters: false,
        fingerprint_fold_unary_sign: true,
        fingerprint_interval_unit_prefix: None,
        insert_format_has_raw_payload: false,
        setting_text_literal: SettingTextLiteral::DoubledQuote,
        preview_limit: PreviewLimit::TrailingLimit,
        limit_offset_comma: false,
        counter_update_last_insert_id: false,
        implicit_statement_boundary: None,
        maintenance: None,
        redact_template_leads: &[],
        redact_ddl_modifiers: &[],
        redact_parameter_header: false,
        redact_explain_forms: &[],
        redact_explain_paren_options: &[],
        redact_known_non_template_leads: &[],
        redact_batch_terminator: None,
        redact_implicit_boundary_words: &[],
        redact_implicit_boundary_exceptions: &[],
        redact_cut_clauses: &[],
        redact_external_relation_functions: &[],
        redact_parameter_markers: &[],
        redact_pattern_operators: &[],
        two_part_relation_leads_with_database: false,
        redact_two_part_builtin_qualifiers: &[],
        compilation_recheck_directive: None,
    };

    #[test]
    fn uncorroborated_quoted_subject_and_table_names_are_masked_while_catalog_names_survive() {
        let mut subject = Subject { kind: SubjectKind::Table, name: "app.'uncorroborated'".into() };
        let mut facts = FindingFacts {
            table: Some("app.'uncorroborated'".into()),
            index_keys: vec!["'secret_col'".into()],
            ..Default::default()
        };
        redact_display_names(&mut subject, &mut facts, None, &[&TEST_GRAMMAR]);
        assert_eq!(subject.name, "…");
        assert_eq!(facts.table.as_deref(), Some("…"));
        assert_eq!(facts.index_keys, ["…"]);

        let catalog = CatalogNameEvidence {
            database: "shop",
            storage: None,
            prose_labels: Default::default(),
            query_ids: vec![],
            tables: vec![("app", "'real_table'")],
            columns: vec![],
            indexes: vec![],
            settings: vec![],
            sequences: vec![],
        };
        let mut verified_subject = Subject { kind: SubjectKind::Table, name: "app.'real_table'".into() };
        let mut verified_facts = FindingFacts { table: Some("app.'real_table'".into()), ..Default::default() };
        redact_display_names(&mut verified_subject, &mut verified_facts, Some(&catalog), &[&TEST_GRAMMAR]);
        assert_eq!(verified_subject.name, "app.'real_table'");
        assert_eq!(verified_facts.table.as_deref(), Some("app.'real_table'"));
    }

    #[test]
    fn unknown_and_plugin_check_labels_default_to_user_source_and_mask_numbers_r43b_h1() {
        use culprit_model::finding::{Actionability, Category, Confidence, Impact, VerificationBasis};
        use culprit_model::{CheckId, FindingId, Metric, Severity, Unit};
        let mut finding = Finding {
            id: FindingId::parse("custom-plugin-check:orders").unwrap(),
            check: CheckId::parse("custom-plugin-check").unwrap(),
            category: Category::Indexes,
            severity: Severity::Medium,
            actionability: Actionability::NeedsAttention,
            confidence: Confidence::High,
            title: "Plugin title".into(),
            summary: "Plugin summary".into(),
            subject: Subject { kind: SubjectKind::Table, name: "orders".into() },
            impact: Impact { score: 1.0, label: "7 tables affected (42 ms)".into(), ..Default::default() },
            metrics: vec![Metric::new("250 rows scanned", 250.0, Unit::Count)],
            queries: vec![],
            fix: None,
            verify: vec![],
            verification_basis: VerificationBasis::Rescan,
            caveats: vec![],
            last_seen: None,
            inactive: false,
            facts: FindingFacts::default(),
        };
        redact_finding_text(&mut finding, |f| f, &[&TEST_GRAMMAR], &[&TEST_GRAMMAR], None, &TEST_GRAMMAR);
        assert_eq!(finding.impact.label, "…", "unknown/plugin check impact label must not get ProseSource::Product");
        assert_eq!(
            finding.metrics[0].label, "…",
            "unknown/plugin check metric label must not get ProseSource::Product"
        );
        for list in
            [PRODUCT_IMPACT_LABEL_CHECKS, PRODUCT_KEYED_METRIC_LABEL_CHECKS, PRODUCT_UNKEYED_METRIC_LABEL_CHECKS]
        {
            assert!(list.windows(2).all(|w| w[0] < w[1]), "producer allowlist must be strictly sorted");
        }
        assert_eq!(impact_label_source("log-reuse-blocked"), ProseSource::User);
        assert_eq!(metric_label_source("slow-storage", "check.slow_storage.metric.native_file"), ProseSource::Engine);
        assert_eq!(metric_label_source("storage-capacity", ""), ProseSource::User);
        assert_eq!(metric_label_source("memory-queue", ""), ProseSource::User);
        assert_eq!(metric_label_source("memory-queue", "request-context:1"), ProseSource::User);
        assert_eq!(metric_label_source("heavy-query", "unregistered.fake.key"), ProseSource::User);
        assert_eq!(impact_label_source("heavy-query"), ProseSource::Product);
    }

    #[test]
    fn tampered_orphaned_recorded_messages_are_cleared_on_redaction_r44b_h9() {
        use culprit_model::finding::{Actionability, Category, Confidence, Impact, VerificationBasis};
        use culprit_model::i18n::{Message, MessageValue};
        use culprit_model::{CheckId, FindingId, Fix, Metric, Severity, Unit};

        let mut tampered = Finding {
            id: FindingId::parse("deadlocks:counter").unwrap(),
            check: CheckId::parse("deadlocks").unwrap(),
            category: Category::Queries,
            severity: Severity::Medium,
            actionability: Actionability::NeedsAttention,
            confidence: Confidence::High,
            title: "Deadlocks recorded".into(),
            summary: "Summary".into(),
            subject: Subject { kind: SubjectKind::Database, name: "shop".into() },
            impact: Impact::default(),
            metrics: vec![Metric::new("Count", 3.0, Unit::Count)],
            queries: vec![],
            fix: None,
            verify: vec![],
            verification_basis: VerificationBasis::Rescan,
            caveats: vec![],
            last_seen: None,
            inactive: false,
            facts: FindingFacts::default(),
        };
        tampered.facts.messages.fix_summary = Some(Message::from("CANARY_FIX_999"));
        tampered.facts.messages.verify = vec![Message::from("CANARY_VERIFY_999")];
        tampered.facts.messages.metric_texts.insert(0, MessageValue::Text("CANARY_TEXTLESS_METRIC_999".into()));
        tampered.facts.messages.metric_texts.insert(5, MessageValue::Text("CANARY_OOB_METRIC_999".into()));

        redact_finding_text(&mut tampered, |f| f, &[&TEST_GRAMMAR], &[&TEST_GRAMMAR], None, &TEST_GRAMMAR);
        let debug = format!("{tampered:?}");
        assert!(!debug.contains("CANARY_FIX_999"), "orphaned fix_summary leaked: {debug}");
        assert!(!debug.contains("CANARY_VERIFY_999"), "out-of-bounds verify message leaked: {debug}");
        assert!(!debug.contains("CANARY_TEXTLESS_METRIC_999"), "orphaned metric_text leaked: {debug}");
        assert!(!debug.contains("CANARY_OOB_METRIC_999"), "out-of-bounds metric_text leaked: {debug}");
        assert!(tampered.facts.messages.fix_summary.is_none());
        assert!(tampered.facts.messages.verify.is_empty());
        assert!(tampered.facts.messages.metric_texts.is_empty());

        // Partial out-of-bounds verify alongside real A2 catalog messages: real step survives, extra entry truncated.
        let last_run_verify = culprit_model::message!(
            "check.last_actual_plans.last_query_plan_stats.verify",
            queries = culprit_model::message!("ui.common.view.queries"),
            last_run = culprit_model::message!("ui.common.last_run")
        );
        let deadlock_verify = culprit_model::message!("check.deadlocks.counter.verify");
        let deadlock_fix = culprit_model::message!("check.deadlocks.counter.fix");
        let mut a2 = Finding {
            id: FindingId::parse("deadlocks:counter").unwrap(),
            check: CheckId::parse("deadlocks").unwrap(),
            category: Category::Queries,
            severity: Severity::Medium,
            actionability: Actionability::NeedsAttention,
            confidence: Confidence::High,
            title: "Deadlocks".into(),
            summary: "Summary".into(),
            subject: Subject { kind: SubjectKind::Database, name: "shop".into() },
            impact: Impact::default(),
            metrics: vec![],
            queries: vec![],
            fix: Some(Fix { summary: deadlock_fix.render(), sql: None, cost: None }),
            verify: vec![last_run_verify.render(), deadlock_verify.render()],
            verification_basis: VerificationBasis::Rescan,
            caveats: vec![],
            last_seen: None,
            inactive: false,
            facts: FindingFacts::default(),
        };
        a2.facts.messages.fix_summary = Some(deadlock_fix);
        a2.facts.messages.verify = vec![last_run_verify, deadlock_verify, Message::from("CANARY_TRAILING_VERIFY_999")];

        redact_finding_text(&mut a2, |f| f, &[&TEST_GRAMMAR], &[&TEST_GRAMMAR], None, &TEST_GRAMMAR);
        let debug_a2 = format!("{a2:?}");
        assert!(!debug_a2.contains("CANARY_TRAILING_VERIFY_999"), "trailing verify leaked: {debug_a2}");
        assert_eq!(a2.facts.messages.verify.len(), 2);
        assert!(a2.verify[0].contains("pick \"Last run\""), "A2 Last run lost: {}", a2.verify[0]);
        assert!(
            a2.fix.as_ref().unwrap().summary.contains("Find \"deadlock detected\""),
            "A2 deadlock detected lost: {}",
            a2.fix.as_ref().unwrap().summary
        );
        assert_eq!(a2.verify[1], "Re-scan later: the counter stops growing.");
    }
}
