//! An analysis says what it found and couldn't save. Otherwise nobody would know that a finding is missing.
use super::MAX_DERIVED_ROWS;
use culprit_model::{derived_diagnosis::valid_derived_label, format::digits};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use ts_rs::TS;

/// Rows that are too large or have a number that can't be saved, and the least important ones of too many.
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct DerivedLeftOut {
    pub incidents: u32,
    /// Published events that did not fit alongside the other results.
    #[serde(default)]
    pub changes: u32,
    /// How many findings of each check.
    pub findings: BTreeMap<String, u32>,
}

impl DerivedLeftOut {
    /// None if everything was saved. `checks` names the check of each finding.
    pub fn new<'a>(incidents: usize, changes: usize, checks: impl IntoIterator<Item = &'a str>) -> Option<Self> {
        let incidents = u32::try_from(incidents).unwrap_or(u32::MAX);
        let changes = u32::try_from(changes).unwrap_or(u32::MAX);
        let mut left_out = Self { incidents, changes, ..Self::default() };
        for check in checks {
            let findings = left_out.findings.entry(check.to_owned()).or_default();
            *findings = findings.saturating_add(1);
        }
        (left_out != Self::default()).then_some(left_out)
    }

    pub(super) fn is_valid(&self) -> bool {
        *self != Self::default()
            && self.findings.len() <= MAX_DERIVED_ROWS
            && self.findings.iter().all(|(check, count)| valid_derived_label(check) && *count > 0)
    }

    pub(super) fn limitations(&self) -> Vec<String> {
        let mut said = Vec::new();
        let findings = self.findings.values().fold(0_u32, |all, count| all.saturating_add(*count));
        if findings > 0 {
            let check = |(check, count): (&String, &u32)| match count {
                1 => check.clone(),
                count => format!("{check} ({})", digits(count.to_string())),
            };
            let checks = self.findings.iter().map(check).collect::<Vec<_>>().join(", ");
            said.push(culprit_model::t!("view.synthesis.context.left_out_findings", count = findings, checks = checks));
        }
        if self.changes > 0 {
            said.push(culprit_model::t!("view.synthesis.context.left_out_changes", count = self.changes));
        }
        if self.incidents > 0 {
            said.push(culprit_model::t!("view.synthesis.context.left_out_incidents", count = self.incidents));
        }
        said
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn omitted_events_are_reported_independently_of_findings() {
        let changes = DerivedLeftOut::new(0, 2, []).unwrap();
        assert!(changes.is_valid());
        assert_eq!(changes.limitations(), ["2 changes couldn't be saved with this analysis."]);
    }

    #[test]
    fn an_analysis_names_the_checks_whose_findings_it_left_out() {
        assert_eq!(DerivedLeftOut::new(0, 0, []), None);
        let one = DerivedLeftOut::new(0, 0, ["missing-index"]).unwrap();
        assert!(one.is_valid());
        let said = "1 finding couldn't be saved with this analysis. Its check: missing-index.";
        assert_eq!(one.limitations(), [said]);
        let more = DerivedLeftOut::new(1, 0, ["missing-index", "lock-time", "missing-index"]).unwrap();
        assert!(more.is_valid());
        let said = [
            "3 findings couldn't be saved with this analysis. Their checks: lock-time, missing-index (2).",
            "1 incident couldn't be saved with this analysis.",
        ];
        assert_eq!(more.limitations(), said);
        let incidents = DerivedLeftOut::new(2, 0, []).unwrap();
        assert!(incidents.is_valid());
        assert_eq!(incidents.limitations(), ["2 incidents couldn't be saved with this analysis."]);
    }

    #[test]
    fn a_saved_count_names_its_check_and_is_never_zero() {
        let saved = |findings: &[(&str, u32)]| {
            let findings = findings.iter().map(|(check, count)| ((*check).to_owned(), *count)).collect();
            DerivedLeftOut { findings, ..Default::default() }
        };
        assert!(saved(&[("lock-time", 1)]).is_valid());
        assert!(!saved(&[]).is_valid());
        assert!(!saved(&[("lock-time", 0)]).is_valid());
        assert!(!saved(&[("", 1)]).is_valid());
        let ids = (0..=MAX_DERIVED_ROWS).map(|index| (format!("check-{index}"), 1)).collect::<BTreeMap<_, _>>();
        let mut many = DerivedLeftOut { findings: ids, ..Default::default() };
        assert!(!many.is_valid());
        many.findings.pop_last();
        assert!(many.is_valid());
    }
}
