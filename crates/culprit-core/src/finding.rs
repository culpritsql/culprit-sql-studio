use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::SnapshotDraft;

mod telemetry_finding {
    use super::{Deserialize, Serialize, SnapshotDraft, TS};
    use culprit_model::finding::{LockedCheck, Summary};
    use culprit_model::reports::digest::PlanBaseline;

    /// The concrete finding sent by Core, with the portable fields and Core's original evidence in one wire object.
    #[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
    #[ts(export, as = "FindingDeclaration")]
    pub struct Finding {
        #[serde(flatten)]
        pub base: culprit_model::finding::Finding<crate::FindingFacts>,
    }

    #[derive(TS)]
    #[ts(rename = "Finding")]
    #[allow(dead_code, reason = "The newtype only declares the concrete TypeScript alias")]
    struct FindingDeclaration(culprit_model::finding::Finding<crate::FindingFacts>);

    impl From<culprit_model::finding::Finding> for Finding {
        fn from(finding: culprit_model::finding::Finding) -> Self {
            Self { base: finding.map_facts(|base| crate::FindingFacts { base, ..Default::default() }) }
        }
    }

    impl std::ops::Deref for Finding {
        type Target = culprit_model::finding::Finding<crate::FindingFacts>;

        fn deref(&self) -> &Self::Target {
            &self.base
        }
    }

    impl std::ops::DerefMut for Finding {
        fn deref_mut(&mut self) -> &mut Self::Target {
            &mut self.base
        }
    }

    /// A snapshot together with everything derived from it. This is what a scan produces and what gets stored.
    #[derive(Serialize, TS, Clone, Debug)]
    #[ts(export)]
    #[derive(culprit_model::EngineOwners)]
    #[engine_owners(validate = Self::validate_admission_identities)]
    pub struct Report {
        pub sections: crate::SectionSet,
        pub snapshot: SnapshotDraft,
        pub findings: Vec<Finding>,
        pub locked: Vec<LockedCheck>,
        pub summary: Summary,
        pub assessments: Vec<culprit_model::check_evidence::CheckAssessment>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pub refinement: Vec<culprit_model::refinement::RefinementDecision>,
        pub provenance: culprit_model::analysis_provenance::AnalysisProvenance,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(skip)]
        pub evidence: Option<crate::ReportEvidence>,
    }

    #[derive(Deserialize)]
    struct ReportWire {
        sections: crate::SectionSet,
        snapshot: SnapshotDraft,
        findings: Vec<Finding>,
        locked: Vec<LockedCheck>,
        summary: Summary,
        assessments: Vec<culprit_model::check_evidence::CheckAssessment>,
        #[serde(default)]
        refinement: Vec<culprit_model::refinement::RefinementDecision>,
        provenance: culprit_model::analysis_provenance::AnalysisProvenance,
        #[serde(default)]
        evidence: Option<crate::ReportEvidence>,
    }

    impl<'de> Deserialize<'de> for Report {
        fn deserialize<D: serde::Deserializer<'de>>(input: D) -> std::result::Result<Self, D::Error> {
            let value = serde_json::Value::deserialize(input)?;
            let engine_tag =
                value.pointer("/snapshot/server/engine").and_then(serde_json::Value::as_str).map(str::to_owned);
            let fragments = engine_tag.as_deref().and_then(culprit_portable_roster::advice_fragments_for_read);
            let wire = culprit_model::with_optional_engine_advice_fragments(engine_tag.as_deref(), fragments, || {
                serde_json::from_value::<ReportWire>(value).map_err(serde::de::Error::custom)
            })?;
            let queries = wire.snapshot.workload.as_ref().map(|workload| workload.queries.len());
            let assessed = wire.summary.workload_assessment.as_ref().map(|assessment| assessment.statements.len());
            if assessed != queries {
                return Err(serde::de::Error::custom("expected one assessment per workload query"));
            }
            Ok(Self {
                sections: wire.sections,
                snapshot: wire.snapshot,
                findings: wire.findings,
                locked: wire.locked,
                summary: wire.summary,
                assessments: wire.assessments,
                refinement: wire.refinement,
                provenance: wire.provenance,
                evidence: wire.evidence,
            })
        }
    }

    impl Report {
        pub fn section(&self, id: &str) -> Option<&culprit_model::GenericSection> {
            self.sections.section(id)
        }
    }

    impl Report {
        fn snapshot_identities_match(&self) -> bool {
            self.snapshot.identity_names_this_database()
                && self.evidence.as_ref().is_none_or(|evidence| {
                    evidence.input.identity_names_this_database()
                        && evidence.collected.as_deref().is_none_or(SnapshotDraft::identity_names_this_database)
                })
        }

        fn validate_admission_identities(
            &self,
            visitor: &mut culprit_model::OwnerVisitor<'_, culprit_model::EngineId>,
        ) -> culprit_model::OwnerWalkResult {
            visitor.check_integrity(self.snapshot_identities_match() && self.sections.is_bound_to(&self.snapshot))
        }

        /// The input the analysis read: the retained original, or, for a report without retained evidence (`--json`
        /// output), its prepared snapshot, without claiming it is original.
        pub fn analysis_input(&self) -> &SnapshotDraft {
            self.evidence.as_ref().map_or(&self.snapshot, |e| e.input.as_ref())
        }

        fn coverage(&self) -> culprit_checks::views::verification::Coverage<'_> {
            culprit_checks::views::verification::Coverage {
                locked: &self.locked,
                assessments: &self.assessments,
                refinement: &self.refinement,
                capability_label: crate::engines::recorded_capability_label,
            }
        }

        pub fn check_absence_problem(&self, check: &str) -> Option<String> {
            self.coverage().check_absence_problem(check)
        }

        /// A finding reclassified under another cause did not disappear because a fix was verified.
        pub fn finding_absence_problem(&self, finding: &str, check: &str, queries: &[&str]) -> Option<String> {
            self.finding_absence_problem_with_baseline(finding, check, queries, None)
        }

        /// A retained baseline can establish recovery even after the earlier plan leaves the current window.
        pub fn finding_absence_problem_with_baseline(
            &self,
            finding: &str,
            check: &str,
            queries: &[&str],
            baseline: Option<&PlanBaseline>,
        ) -> Option<String> {
            self.coverage().finding_absence_problem(finding, check, queries, baseline, |baseline| {
                crate::engines::native_spec_for_id(&self.snapshot.server.engine)
                    .history()
                    .plan_recovery(baseline, &self.snapshot)
            })
        }
    }
}

pub use telemetry_finding::{Finding, Report};

#[cfg(test)]
mod tests {
    use super::Finding;
    use culprit_model::{
        Severity,
        finding::{Actionability, Category, Confidence, Impact, Subject, SubjectKind, VerificationBasis},
    };

    #[test]
    fn finding_keeps_native_and_portable_facts_in_the_same_wire_object() {
        let mut finding = Finding {
            base: culprit_model::finding::Finding {
                id: culprit_model::FindingId::new(
                    &culprit_model::CheckId::parse("table-advice").unwrap(),
                    "sales.orders",
                )
                .unwrap(),
                check: culprit_model::CheckId::parse("table-advice").unwrap(),
                category: Category::Indexes,
                severity: Severity::Low,
                actionability: Actionability::Information,
                confidence: Confidence::High,
                title: String::new(),
                summary: String::new(),
                subject: Subject { kind: SubjectKind::Table, name: "sales.orders".into() },
                impact: Impact::default(),
                metrics: Vec::new(),
                queries: Vec::new(),
                fix: None,
                verify: Vec::new(),
                verification_basis: VerificationBasis::default(),
                caveats: Vec::new(),
                last_seen: None,
                inactive: false,
                facts: crate::FindingFacts::default(),
            },
        };
        assert!(serde_json::to_value(&finding).unwrap().get("facts").is_none());
        finding.facts.table = Some("sales.orders".into());
        finding.facts.cleanup_holder = Some("session-4".into());
        let json = serde_json::to_value(&finding).unwrap();
        assert_eq!(json["id"].as_str(), Some("table-advice:sales.orders"));
        assert_eq!(json["check"].as_str(), Some("table-advice"));
        assert_eq!(json["facts"]["table"].as_str(), Some("sales.orders"));
        assert_eq!(json["facts"]["cleanup_holder"].as_str(), Some("session-4"));
        assert!(json.get("base").is_none());
        assert!(json["facts"].get("base").is_none());
        assert_eq!(serde_json::from_value::<Finding>(json).unwrap(), finding);
    }

    // What a finding's category and actionability are called, word for word: they come from locales/en.json.
    #[test]
    fn categories_and_actionability_are_named_in_english() {
        assert_eq!(
            [Category::Indexes, Category::Queries, Category::Maintenance, Category::Configuration, Category::Posture,]
                .map(|c| c.label()),
            ["Indexes", "Queries", "Maintenance", "Configuration", "Health"]
        );
        assert_eq!(
            [
                Actionability::NeedsAttention,
                Actionability::OptionalImprovement,
                Actionability::Information,
                Actionability::History
            ]
            .map(|a| a.label()),
            ["Needs attention", "Optional improvement", "Information", "History"]
        );
    }
}
