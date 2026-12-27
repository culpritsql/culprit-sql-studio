//! Which of the stored analyses of a revision its reader sees. The reader of the warehouse chooses it.
use serde::Serialize;
use ts_rs::TS;

/// The analysis that is shown for one recorded revision of an incident.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct IncidentInterpretation {
    pub analysis_id: String,
    pub revision_id: String,
    pub rules_version: String,
    /// False when the current rules have no analysis of this revision, so that the newest by other rules is shown.
    pub by_current_rules: bool,
    /// The analyses of the same revision that are not shown, in the order in which they would have been chosen.
    pub others: Vec<OtherInterpretation>,
    /// The same for people, in the language of the reader.
    pub explanation: String,
}

/// An analysis of the same revision that is not shown.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct OtherInterpretation {
    pub analysis_id: String,
    pub rules_version: String,
    pub recorded_at: String,
    /// Whether it says the same as the analysis that is shown.
    pub same_result: bool,
}

impl IncidentInterpretation {
    /// Say where the analysis comes from. Nothing needs saying if only the current rules analyzed the revision.
    pub fn explain(&self) -> Option<String> {
        let mut sentences = Vec::new();
        if !self.by_current_rules {
            sentences.push(culprit_model::t!("window.reader.earlier_rules", version = &self.rules_version));
        }
        if !self.others.is_empty() {
            let n = self.others.len();
            let count = culprit_model::format::count(n as f64);
            let mut versions = Vec::new();
            for other in &self.others {
                if !versions.contains(&other.rules_version.as_str()) {
                    versions.push(other.rules_version.as_str());
                }
            }
            let versions = versions.join(", ");
            sentences.push(if self.others.iter().all(|other| other.same_result) {
                culprit_model::t!("window.reader.others_agree", n = n, count = count, versions = versions)
            } else {
                culprit_model::t!("window.reader.others_differ", n = n, count = count, versions = versions)
            });
        }
        (!sentences.is_empty()).then(|| sentences.join(" "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn interpretation(by_current_rules: bool, others: &[(&str, bool)]) -> IncidentInterpretation {
        IncidentInterpretation {
            analysis_id: "shown".into(),
            revision_id: "revision".into(),
            rules_version: "rules-3".into(),
            by_current_rules,
            others: others
                .iter()
                .map(|(rules, same_result)| OtherInterpretation {
                    analysis_id: format!("analysis-{rules}"),
                    rules_version: (*rules).into(),
                    recorded_at: "2020-01-01T00:00:00Z".into(),
                    same_result: *same_result,
                })
                .collect(),
            explanation: String::new(),
        }
    }

    #[test]
    fn the_reader_learns_which_rules_were_used_and_whether_others_disagree() {
        culprit_model::i18n::scope("en", || {
            let said = |current, others: &[(&str, bool)]| interpretation(current, others).explain();
            assert_eq!(said(true, &[]), None);
            assert_eq!(
                said(false, &[]).unwrap(),
                "Version rules-3 of the rules made this analysis. The current rules have not analyzed this state of the incident yet."
            );
            assert_eq!(
                said(true, &[("rules-2", true)]).unwrap(),
                "1 other analysis of this state (rules rules-2) has the same result."
            );
            assert_eq!(
                said(true, &[("rules-2", true), ("rules-1", true), ("rules-2", true)]).unwrap(),
                "3 other analyses of this state (rules rules-2, rules-1) have the same result."
            );
            assert_eq!(
                said(true, &[("rules-2", false)]).unwrap(),
                "1 other analysis of this state (rules rules-2) has a different result."
            );
            assert_eq!(
                said(false, &[("rules-2", true), ("rules-1", false)]).unwrap(),
                "Version rules-3 of the rules made this analysis. The current rules have not analyzed this state of the incident yet. Not all of the 2 other analyses of this state (rules rules-2, rules-1) have the same result."
            );
        });
    }
}
