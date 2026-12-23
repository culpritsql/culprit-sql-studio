//! Keep the admitted finding order and mask fields before a client formats them.

use culprit_core::{Finding, FindingFacts, Report};
use culprit_model::redact::public;
use culprit_model::{
    Fix, Metric, Severity,
    finding::{CatalogObjectRef, Category, Impact, QueryRef, Subject, SubjectKind},
};
use culprit_model::{SensitiveKind, disclosure::SqlDisclosure};

use crate::presentation::mask::{IdentityMasker, mask_finding_id};

pub fn select(report: &Report, category: Option<Category>, min: Severity) -> impl Iterator<Item = &Finding> {
    report
        .findings
        .iter()
        .filter(move |finding| finding.severity >= min && category.is_none_or(|category| finding.category == category))
}

/// The caller identifies whether the SQL can be projected using the report grammar.
#[derive(Clone, Copy)]
pub enum FixSql {
    ReportGrammar,
    Unproven,
}

pub fn project(finding: &mut Finding, policy: SqlDisclosure, fix_sql: FixSql) -> culprit_model::error::Result<()> {
    project_with(finding, policy, fix_sql, &IdentityMasker::unstamped())
}

pub fn project_with(
    finding: &mut Finding,
    policy: SqlDisclosure,
    fix_sql: FixSql,
    masker: &IdentityMasker<'_>,
) -> culprit_model::error::Result<()> {
    let projected_id = mask_finding_id(finding, policy, masker);
    let Finding { base } = finding;
    let culprit_model::finding::Finding {
        id,
        check,
        category,
        severity,
        actionability,
        confidence,
        title,
        summary,
        subject,
        impact,
        metrics,
        queries,
        fix,
        verify,
        verification_basis,
        caveats,
        last_seen,
        inactive,
        facts,
    } = base;
    public((check, category, severity, actionability, confidence, verification_basis, last_seen, inactive));

    *id = projected_id;
    let redact_text = |text: &str| policy.opaque(text).to_owned();
    if !policy.allows_original() {
        if let Some(recorded) = &mut facts.base.messages.title {
            culprit_model::redact::redact_recorded_message(recorded, &redact_text);
            *title = recorded.render();
        } else {
            *title = policy.opaque(title).into();
        }
        if let Some(recorded) = &mut facts.base.messages.summary {
            culprit_model::redact::redact_recorded_message(recorded, &redact_text);
            *summary = recorded.render();
        } else {
            *summary = policy.opaque(summary).into();
        }
    } else {
        *title = policy.opaque(title).into();
        *summary = policy.opaque(summary).into();
    }

    let Subject { kind, name } = subject;
    if !policy.allows_original() {
        match kind {
            SubjectKind::Table | SubjectKind::Index => {
                *name = masker.mask(SensitiveKind::NativeIdentity, name);
            }
            SubjectKind::Database => {
                *name = masker.mask(SensitiveKind::DatabaseName, name);
            }
            SubjectKind::Query | SubjectKind::Setting => {
                if name.contains(['/', '\\']) {
                    *name = masker.mask(SensitiveKind::FilePath, name);
                }
            }
        }
    }

    let Impact { score, db_time_share, time_ms_per_day, label, label_key } = impact;
    public((score, db_time_share, time_ms_per_day, label_key));
    *label = policy.opaque(label).into();

    if !policy.allows_original() {
        facts
            .base
            .messages
            .metric_texts
            .retain(|&idx, _| usize::try_from(idx).ok().and_then(|i| metrics.get(i)).is_some_and(|m| m.text.is_some()));
    }
    for (idx, Metric { label, value, unit, text, key }) in metrics.iter_mut().enumerate() {
        public((value, unit, key));
        *label = policy.opaque(label).into();
        if !policy.allows_original()
            && text.is_some()
            && let Some(recorded) = u32::try_from(idx).ok().and_then(|i| facts.base.messages.metric_texts.get_mut(&i))
        {
            culprit_model::redact::redact_recorded_value(recorded, &redact_text);
            *text = Some(recorded.render_text());
        } else {
            *text = text.as_deref().map(|value| policy.opaque(value).into());
        }
    }
    for QueryRef { id, plan_node, note } in queries {
        public((id, plan_node));
        *note = note.as_deref().map(|text| policy.opaque(text).into());
    }
    if let Some(Fix { summary, sql, cost }) = fix {
        if !policy.allows_original()
            && let Some(recorded) = &mut facts.base.messages.fix_summary
        {
            culprit_model::redact::redact_recorded_message(recorded, &redact_text);
            *summary = recorded.render();
        } else {
            *summary = policy.opaque(summary).into();
        }
        *sql = match fix_sql {
            FixSql::ReportGrammar => sql.as_ref().map(|value| policy.redact_suggested(value)).transpose()?,
            FixSql::Unproven => sql.take().filter(|_| policy.allows_original()),
        };
        *cost = cost.as_deref().map(|text| policy.opaque(text).into());
    } else if !policy.allows_original() {
        facts.base.messages.fix_summary = None;
    }
    if !policy.allows_original() {
        facts.base.messages.verify.truncate(verify.len());
    }
    for (idx, text) in verify.iter_mut().enumerate() {
        if !policy.allows_original()
            && let Some(recorded) = facts.base.messages.verify.get_mut(idx)
        {
            culprit_model::redact::redact_recorded_message(recorded, &redact_text);
            *text = recorded.render();
        } else {
            *text = policy.opaque(text).into();
        }
    }
    for text in caveats.iter_mut() {
        *text = policy.opaque(text).into();
    }

    project_facts(facts, policy, masker);
    Ok(())
}

fn project_facts(facts: &mut FindingFacts, policy: SqlDisclosure, masker: &IdentityMasker<'_>) {
    let FindingFacts { base, statement_grant } = facts;
    let culprit_model::finding::FindingFacts {
        advice,
        cause,
        workload_dependency,
        table,
        catalog_refs,
        histogram_columns,
        index_keys,
        lock_wait,
        deadlock_group,
        plan_change,
        plan_baseline,
        plan_timeline,
        recommended_plan,
        runtime_variation,
        bloat,
        log_write,
        large_rows,
        storage_point,
        storage_files,
        cleanup_holder,
        cleanup_horizon,
        cleanup_retention_key,
        cleanup_visibility_complete,
        cleanup_tied_holders,
        nothing_to_check,
        statement,
        uncosted_plan_explained,
        explains_elapsed_time,
        refine_role,
        fix_kind,
        index_advice,
        signal_slot,
        focuses_plan_view,
        rule_id,
        messages,
    } = base;
    public((
        advice,
        cause,
        workload_dependency,
        lock_wait,
        plan_change,
        plan_baseline,
        recommended_plan,
        runtime_variation,
        bloat,
        log_write,
        large_rows,
        cleanup_horizon,
        cleanup_visibility_complete,
        cleanup_tied_holders,
        nothing_to_check,
        uncosted_plan_explained,
        explains_elapsed_time,
        refine_role,
        fix_kind,
        index_advice,
        signal_slot,
        focuses_plan_view,
        messages,
    ));

    *statement = None;
    *statement_grant = None;
    *storage_point = None;
    if policy.allows_original() {
        return;
    }
    if rule_id.as_deref().is_some_and(|id| {
        id.is_empty() || !id.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
    }) {
        *rule_id = None;
    }
    *plan_timeline = None;
    *deadlock_group = None;
    if let Some(name) = table {
        *name = masker.mask(SensitiveKind::NativeIdentity, name);
    }
    for reference in catalog_refs {
        mask_catalog_ref(reference, masker);
    }
    for col in histogram_columns {
        *col = masker.mask(SensitiveKind::NativeIdentity, col);
    }
    for key in index_keys {
        *key = masker.mask(SensitiveKind::NativeIdentity, key);
    }
    for file in storage_files {
        masker.mask_file_reference(file);
    }
    if let Some(holder) = cleanup_holder {
        *holder = masker.mask(SensitiveKind::NativeIdentity, holder);
    }
    if let Some(retention) = cleanup_retention_key {
        *retention = masker.mask(SensitiveKind::NativeIdentity, retention);
    }
}

fn mask_catalog_ref(reference: &mut CatalogObjectRef, masker: &IdentityMasker<'_>) {
    match reference {
        CatalogObjectRef::Table { schema, table } => {
            *schema = masker.mask(SensitiveKind::NativeIdentity, schema);
            *table = masker.mask(SensitiveKind::NativeIdentity, table);
        }
        CatalogObjectRef::Index { schema, table, index } => {
            *schema = masker.mask(SensitiveKind::NativeIdentity, schema);
            *table = masker.mask(SensitiveKind::NativeIdentity, table);
            *index = masker.mask(SensitiveKind::NativeIdentity, index);
        }
        CatalogObjectRef::Column { schema, table, column } => {
            *schema = masker.mask(SensitiveKind::NativeIdentity, schema);
            *table = masker.mask(SensitiveKind::NativeIdentity, table);
            *column = masker.mask(SensitiveKind::NativeIdentity, column);
        }
        CatalogObjectRef::ForeignKey { schema, table, name }
        | CatalogObjectRef::Constraint { schema, table, name }
        | CatalogObjectRef::Statistics { schema, table, name } => {
            *schema = masker.mask(SensitiveKind::NativeIdentity, schema);
            *table = masker.mask(SensitiveKind::NativeIdentity, table);
            *name = masker.mask(SensitiveKind::NativeIdentity, name);
        }
        CatalogObjectRef::Sequence { name } => {
            *name = masker.mask(SensitiveKind::NativeIdentity, name);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{FixSql, project_with};
    use crate::presentation::mask::IdentityMasker;
    use culprit_core::{Finding, FindingFacts};
    use culprit_model::disclosure::SqlDisclosure;
    use culprit_model::i18n::{Message, MessageValue};
    use culprit_model::{CheckId, FindingId};
    use culprit_model::{
        Fix, Metric, Severity, Unit,
        finding::{Actionability, Category, Confidence, Impact, Subject, SubjectKind, VerificationBasis},
    };

    #[test]
    fn tampered_orphaned_recorded_messages_are_cleared_on_projection_r44b_h9() {
        let roster = culprit_portable_roster::builtin_roster();
        let engine = roster.require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap();
        let policy = SqlDisclosure::redacted(engine);
        let masker = IdentityMasker::unstamped();

        let mut tampered = Finding::from(culprit_model::finding::Finding {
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
            facts: culprit_model::finding::FindingFacts::default(),
        });
        tampered.facts.base.messages.fix_summary = Some(Message::from("CANARY_FIX_999"));
        tampered.facts.base.messages.verify = vec![Message::from("CANARY_VERIFY_999")];
        tampered.facts.base.messages.metric_texts.insert(0, MessageValue::Text("CANARY_TEXTLESS_METRIC_999".into()));
        tampered.facts.base.messages.metric_texts.insert(5, MessageValue::Text("CANARY_OOB_METRIC_999".into()));

        project_with(&mut tampered, policy, FixSql::ReportGrammar, &masker).unwrap();
        let serialized = serde_json::to_string(&tampered).unwrap();
        assert!(!serialized.contains("CANARY_FIX_999"), "orphaned fix_summary leaked: {serialized}");
        assert!(!serialized.contains("CANARY_VERIFY_999"), "out-of-bounds verify message leaked: {serialized}");
        assert!(!serialized.contains("CANARY_TEXTLESS_METRIC_999"), "orphaned metric_text leaked: {serialized}");
        assert!(!serialized.contains("CANARY_OOB_METRIC_999"), "out-of-bounds metric_text leaked: {serialized}");
        assert!(tampered.facts.base.messages.fix_summary.is_none());
        assert!(tampered.facts.base.messages.verify.is_empty());
        assert!(tampered.facts.base.messages.metric_texts.is_empty());

        let last_run_verify = culprit_model::message!(
            "check.last_actual_plans.last_query_plan_stats.verify",
            queries = culprit_model::message!("ui.common.view.queries"),
            last_run = culprit_model::message!("ui.common.last_run")
        );
        let deadlock_verify = culprit_model::message!("check.deadlocks.counter.verify");
        let deadlock_fix = culprit_model::message!("check.deadlocks.counter.fix");
        let mut a2 = Finding {
            base: culprit_model::finding::Finding {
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
            },
        };
        a2.facts.base.messages.fix_summary = Some(deadlock_fix);
        a2.facts.base.messages.verify =
            vec![last_run_verify, deadlock_verify, Message::from("CANARY_TRAILING_VERIFY_999")];

        project_with(&mut a2, policy, FixSql::ReportGrammar, &masker).unwrap();
        let serialized_a2 = serde_json::to_string(&a2).unwrap();
        assert!(!serialized_a2.contains("CANARY_TRAILING_VERIFY_999"), "trailing verify leaked: {serialized_a2}");
        assert_eq!(a2.facts.base.messages.verify.len(), 2);
        assert!(a2.verify[0].contains("pick \"Last run\""), "A2 Last run lost: {}", a2.verify[0]);
        assert!(
            a2.fix.as_ref().unwrap().summary.contains("Find \"deadlock detected\""),
            "A2 deadlock detected lost: {}",
            a2.fix.as_ref().unwrap().summary
        );
        assert_eq!(a2.verify[1], "Re-scan later: the counter stops growing.");
    }

    #[test]
    fn mask_localized_text_uses_bounded_model_validators_for_timestamp_span_and_digits_r46a_m6() {
        use crate::presentation::mask::mask_localized_text;
        use culprit_model::LocalizedText;

        let roster = culprit_portable_roster::builtin_roster();
        let engine = roster.require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap();
        let policy = SqlDisclosure::redacted(engine);
        let masker = IdentityMasker::unstamped();

        let msg = Message::catalog(
            culprit_model::catalog_key!("engine.query_log.statements"),
            &[
                ("ts_bad_date", MessageValue::Timestamp("2026-02-31T00:00:00Z".into())),
                ("ts_bad_frac", MessageValue::Timestamp("2026-01-01T00:00:00.1234567891Z".into())),
                ("ts_ok", MessageValue::Timestamp("2020-01-01T10:00:00Z".into())),
                (
                    "span_bad",
                    MessageValue::DateSpan { from: "2020-01-01T10:00:00Z".into(), to: "2026-02-31T00:00:00Z".into() },
                ),
                ("digits_long", MessageValue::Digits("1".repeat(40))),
                ("digits_ok", MessageValue::Digits("12.345".into())),
            ],
        );
        let mut localized = LocalizedText::new(msg);
        mask_localized_text(&mut localized, policy, &masker);
        let wire = serde_json::to_string(&localized).unwrap();
        for leak in ["2026-02-31T00:00:00Z", "2026-01-01T00:00:00.1234567891Z", &"1".repeat(40)] {
            assert!(!wire.contains(leak), "mask_localized_text leaked invalid value {leak:?} in {wire}");
        }
        assert!(wire.contains("2020-01-01T10:00:00Z"), "valid timestamp must survive: {wire}");
        assert!(wire.contains("12.345"), "valid digits must survive: {wire}");
    }
}
