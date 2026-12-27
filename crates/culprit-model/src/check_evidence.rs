//! Evidence verdicts and check assessment records shared by portable and native pipelines.

use crate::LocalizedText;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Minimum plan-variant execution count required before treating a variant as measured evidence.
pub const PLAN_VARIANT_MIN_RUNS: f64 = 5.0;

/// Whether the inputs let a check assess its subject. Missing evidence is never a clean bill of health.
#[derive(Clone, Debug)]
pub enum CheckEvidence {
    Available,
    /// As `Available`, from numbers of a whole server. The text says so, and how long they were counted.
    OfWholeServer(LocalizedText),
    Unavailable(LocalizedText),
    Insufficient(LocalizedText),
    /// These statements were assessed, while other statements lack the required measurements.
    Queries {
        assessed: Vec<String>,
        reason: Option<LocalizedText>,
    },
    /// Only these findings lack evidence. Every other one was judged in full.
    AllBut {
        findings: Vec<crate::FindingId>,
        reason: LocalizedText,
    },
    NotApplicable(LocalizedText),
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, crate::EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = crate)]
pub enum CheckStatus {
    Findings,
    Assessed,
    Unavailable,
    InsufficientEvidence,
    NotApplicable,
}

impl CheckStatus {
    pub const ALL: [Self; 5] =
        [Self::Findings, Self::Assessed, Self::Unavailable, Self::InsufficientEvidence, Self::NotApplicable];

    /// Whether a finding that a check in this state doesn't list isn't there. A `limited` check gave a reason why it
    /// saw only part of its evidence: what it lists counts, what it doesn't list may still be there.
    pub fn shows_absence(self, limited: bool) -> bool {
        match self {
            Self::Unavailable | Self::InsufficientEvidence => false,
            Self::Findings => !limited,
            Self::Assessed | Self::NotApplicable => true,
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct CheckAssessment {
    pub check: crate::CheckId,
    pub title: String,
    pub status: CheckStatus,
    /// Our sentence, with an engine's message inside it when a read failed. A check that was assessed has one if it
    /// didn't only look at this database: what its answer is about, and for how long.
    pub reason: Option<LocalizedText>,
    /// The findings that the reason is about. Empty: all of this check's.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[ts(as = "Option<Vec<crate::FindingId>>", optional)]
    pub reason_about: Vec<crate::FindingId>,
    // Statements with complete evidence when the check's overall coverage is incomplete.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[ts(as = "Option<Vec<String>>", optional)]
    pub assessed_queries: Vec<String>,
    /// Findings of this check that the report doesn't list, because it has room for the worst only. They are not gone.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[ts(as = "Option<Vec<crate::FindingId>>", optional)]
    pub unlisted: Vec<crate::FindingId>,
    /// What the check measured of things that can become full. Whoever keeps the hours of a database saves it for later
    /// analyses. It isn't part of a report.
    #[serde(skip)]
    #[ts(skip)]
    pub limits: Vec<crate::outlook::LimitReading>,
}

impl CheckAssessment {
    /// A check runs once per scan. Conflicting assessments cannot prove absence.
    pub fn unique<'a>(assessments: &'a [Self], id: &str) -> Option<&'a Self> {
        let mut matches = assessments.iter().filter(|assessment| assessment.check == id);
        let assessment = matches.next()?;
        matches.next().is_none().then_some(assessment)
    }

    /// Whether the reason leaves open if this finding is there.
    pub fn doubts(&self, finding: &str) -> bool {
        self.reason_about.is_empty() || self.reason_about.iter().any(|id| id.as_str() == finding)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AssessmentCounts {
    pub assessed: usize,
    pub limited: usize,
}

/// Count checks assessed clean (`Assessed`) vs checks limited by unavailable or insufficient evidence.
pub fn assessment_counts(assessments: &[CheckAssessment]) -> AssessmentCounts {
    let mut counts = AssessmentCounts::default();
    for assessment in assessments {
        match assessment.status {
            CheckStatus::Assessed => counts.assessed += 1,
            CheckStatus::Unavailable | CheckStatus::InsufficientEvidence => counts.limited += 1,
            CheckStatus::Findings if assessment.reason.is_some() => counts.limited += 1,
            CheckStatus::Findings | CheckStatus::NotApplicable => {}
        }
    }
    counts
}

/// How many findings the checks left off their lists of the worst cases, at most: related findings on a list are joined
/// afterwards, and these can't be any more.
pub fn unlisted_findings(assessments: &[CheckAssessment]) -> Option<String> {
    let more: usize = assessments.iter().map(|assessment| assessment.unlisted.len()).sum();
    (more > 0).then(|| crate::t!("model.findings.unlisted", n = more, count = more.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CheckId;

    #[test]
    fn assessment_counts_separates_clean_assessed_from_evidence_limited_checks() {
        let item = |id: &str, status, reason: Option<&str>| CheckAssessment {
            check: CheckId::parse(id).unwrap(),
            title: id.into(),
            status,
            reason: reason.map(LocalizedText::engine),
            reason_about: Vec::new(),
            assessed_queries: Vec::new(),
            unlisted: Vec::new(),
            limits: Vec::new(),
        };
        let list = [
            item("a", CheckStatus::Assessed, None),
            item("b", CheckStatus::Findings, None),
            item("c", CheckStatus::Unavailable, Some("missing")),
            item("d", CheckStatus::InsufficientEvidence, Some("short")),
            item("e", CheckStatus::NotApplicable, None),
            item("f", CheckStatus::Findings, Some("partial")),
        ];
        assert_eq!(assessment_counts(&list), AssessmentCounts { assessed: 1, limited: 3 });
    }

    /// A reason that names findings leaves only those open. One that names none is about them all.
    #[test]
    fn a_reason_leaves_open_only_the_findings_it_is_about() {
        let about = |ids: &[&str]| CheckAssessment {
            check: CheckId::parse("a").unwrap(),
            title: "a".into(),
            status: CheckStatus::Findings,
            reason: Some(LocalizedText::engine("missing")),
            reason_about: ids.iter().map(|id| crate::FindingId::parse(id).unwrap()).collect(),
            assessed_queries: Vec::new(),
            unlisted: Vec::new(),
            limits: Vec::new(),
        };
        assert!(about(&[]).doubts("a:1"));
        assert!(about(&["a:1", "a:2"]).doubts("a:2"));
        assert!(!about(&["a:1", "a:2"]).doubts("a:3"));
    }

    #[test]
    fn findings_left_off_a_list_are_counted_over_all_checks() {
        let unlisted = |ids: &[&str]| CheckAssessment {
            check: CheckId::parse("a").unwrap(),
            title: "a".into(),
            status: CheckStatus::Findings,
            reason: None,
            reason_about: Vec::new(),
            assessed_queries: Vec::new(),
            unlisted: ids.iter().map(|id| crate::FindingId::parse(id).unwrap()).collect(),
            limits: Vec::new(),
        };
        assert_eq!(unlisted_findings(&[unlisted(&[]), unlisted(&[])]), None);
        let said = |more: usize| Some(crate::t!("model.findings.unlisted", n = more, count = more.to_string()));
        assert_eq!(unlisted_findings(&[unlisted(&["a:1"]), unlisted(&[])]), said(1));
        assert_eq!(unlisted_findings(&[unlisted(&["a:1"]), unlisted(&["b:1", "b:2"])]), said(3));
    }
}
