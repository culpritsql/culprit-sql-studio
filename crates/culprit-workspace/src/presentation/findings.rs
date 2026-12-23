//! Keep the admitted finding order and mask fields before a client formats them.

use culprit_core::{Finding, FindingFacts, Report, ResolvedReport};
use culprit_model::redact::public;
use culprit_model::{SensitiveKind, disclosure::SqlDisclosure};
use culprit_model::{
    Severity,
    finding::{CatalogObjectRef, Category, SubjectKind},
};

use crate::presentation::mask::{IdentityMasker, mask_finding_id};

pub fn select(report: &Report, category: Option<Category>, min: Severity) -> impl Iterator<Item = &Finding> {
    report
        .findings
        .iter()
        .filter(move |finding| finding.severity >= min && category.is_none_or(|category| finding.category == category))
}

/// `finding` as this reader may see it. Without a grant to the original, Core keeps the fixed sentences, the
/// measurements and the names in the scan's catalog. The IDs and links that hold another identity are masked here.
pub fn shown(
    report: &ResolvedReport<'_>,
    finding: &Finding,
    policy: SqlDisclosure,
    masker: &IdentityMasker<'_>,
) -> culprit_model::error::Result<Finding> {
    let mut shown = if policy.allows_original() {
        finding.clone()
    } else {
        culprit_core::redact::redact_finding_in(finding, report.snapshot())?
    };
    shown.id = mask_finding_id(finding, policy, masker);
    if let Some(fix) = &mut shown.fix {
        fix.sql = fix.sql.as_ref().map(|sql| policy.redact_suggested(sql)).transpose()?;
    }
    if !policy.allows_original() {
        let name = &finding.subject.name;
        match finding.subject.kind {
            SubjectKind::Database if !names_a_sequence(&finding.facts, name) => {
                shown.subject.name = masker.mask(SensitiveKind::DatabaseName, name);
            }
            SubjectKind::Query | SubjectKind::Setting if name.contains(['/', '\\']) => {
                shown.subject.name = masker.mask(SensitiveKind::FilePath, name);
            }
            _ => {}
        }
    }
    project_facts(&mut shown.facts, policy, masker);
    Ok(shown)
}

/// A finding about a sequence has the database as its subject and the sequence as its name.
fn names_a_sequence(facts: &FindingFacts, name: &str) -> bool {
    facts
        .catalog_refs
        .iter()
        .any(|reference| matches!(reference, CatalogObjectRef::Sequence { name: sequence } if sequence == name))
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
        table,
        catalog_refs,
        histogram_columns,
        index_keys,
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
        storage_files, // Core names each file as the shared snapshot does, or leaves it out.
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
    if let Some(holder) = cleanup_holder {
        *holder = masker.mask(SensitiveKind::NativeIdentity, holder);
    }
    if let Some(retention) = cleanup_retention_key {
        *retention = masker.mask(SensitiveKind::NativeIdentity, retention);
    }
}

#[cfg(test)]
mod tests {
    use crate::presentation::mask::IdentityMasker;
    use culprit_model::disclosure::SqlDisclosure;
    use culprit_model::i18n::{Message, MessageValue};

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
