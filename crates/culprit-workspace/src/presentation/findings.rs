//! Keep the admitted finding order and mask fields before a client formats them.

use std::collections::BTreeMap;

use culprit_core::{Finding, Report, ResolvedReport};
use culprit_model::FindingId;
use culprit_model::disclosure::SqlDisclosure;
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
    // The place of a migration's statement allows an edit only in the original document.
    shown.facts.base.statement = None;
    Ok(shown)
}

#[cfg(test)]
mod tests {
    use culprit_model::disclosure::SqlDisclosure;
    use culprit_model::i18n::{Message, MessageValue};

    #[test]
    fn mask_localized_text_uses_bounded_model_validators_for_timestamp_span_and_digits_r46a_m6() {
        use culprit_check_kit::presentation::mask::mask_localized_text;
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
