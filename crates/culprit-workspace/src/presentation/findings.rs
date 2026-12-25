//! Keep the admitted finding order and mask fields before a client formats them.

use std::collections::BTreeMap;

use culprit_core::{Finding, FindingFacts, Report, ResolvedReport};
use culprit_model::FindingId;
use culprit_model::disclosure::SqlDisclosure;
use culprit_model::hide_secrets;
use culprit_model::redact::public;
use culprit_model::{Severity, finding::Category};

/// Numbers the findings of one lint run. The producer names the rule and each rule counts on its own, so a finding keeps
/// its ID when another rule finds something. No name from the caller's SQL is in it.
#[derive(Default)]
pub struct LintIds(BTreeMap<String, usize>);

impl LintIds {
    pub fn next(&mut self, finding: &Finding) -> culprit_model::error::Result<FindingId> {
        let rule = finding.rule_id();
        let ordinal = self.0.entry(rule.to_owned()).or_default();
        *ordinal += 1;
        FindingId::parse(&format!("lint:{rule}:{ordinal}"))
    }
}

pub fn select(report: &Report, category: Option<Category>, min: Severity) -> impl Iterator<Item = &Finding> {
    report
        .findings
        .iter()
        .filter(move |finding| finding.severity >= min && category.is_none_or(|category| finding.category == category))
}

/// `finding` as this reader may see it. Without a grant to the original, Core keeps the fixed sentences, the names and
/// the measurements, and takes out each value of a query.
pub fn shown(
    report: &ResolvedReport<'_>,
    finding: &Finding,
    policy: SqlDisclosure,
) -> culprit_model::error::Result<Finding> {
    let mut shown = if policy.allows_original() {
        finding.clone()
    } else {
        culprit_core::redact::redact_finding_in(finding, report.snapshot())?
    };
    shown.id = finding.id.clone();
    if let Some(fix) = &mut shown.fix {
        fix.sql = fix.sql.as_ref().map(|sql| policy.redact_suggested(sql)).transpose()?;
    }
    project_facts(&mut shown.facts, policy);
    Ok(shown)
}

fn project_facts(facts: &mut FindingFacts, policy: SqlDisclosure) {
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
        recorded_statement,
        uncosted_plan_explained,
        explains_elapsed_time,
        refine_role,
        fix_kind,
        index_advice,
        signal_slot,
        focuses_plan_view,
        last_seen_by_first_scan,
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
        recorded_statement, // Its text is only here as a digest without values.
        uncosted_plan_explained,
        explains_elapsed_time,
        refine_role,
        fix_kind,
        index_advice,
        signal_slot,
        focuses_plan_view,
        last_seen_by_first_scan,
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
        hide_secrets([holder]);
    }
    if let Some(retention) = cleanup_retention_key {
        hide_secrets([retention]);
    }
}

#[cfg(test)]
mod tests {
    use culprit_model::disclosure::SqlDisclosure;
    use culprit_model::i18n::{Message, MessageValue};

    #[test]
    fn mask_localized_text_uses_bounded_model_validators_for_timestamp_span_and_digits_r46a_m6() {
        use crate::presentation::mask::mask_localized_text;
        use culprit_model::LocalizedText;

        let roster = culprit_portable_roster::builtin_roster();
        let engine = roster.require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap();
        let policy = SqlDisclosure::redacted(engine);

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
        mask_localized_text(&mut localized, policy);
        let wire = serde_json::to_string(&localized).unwrap();
        for leak in ["2026-02-31T00:00:00Z", "2026-01-01T00:00:00.1234567891Z", &"1".repeat(40)] {
            assert!(!wire.contains(leak), "mask_localized_text leaked invalid value {leak:?} in {wire}");
        }
        assert!(wire.contains("2020-01-01T10:00:00Z"), "valid timestamp must survive: {wire}");
        assert!(wire.contains("12.345"), "valid digits must survive: {wire}");
    }
}
