use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::SnapshotDraft;
use culprit_model::t;

mod telemetry_finding {
    use super::{Deserialize, Serialize, SnapshotDraft, TS, t};
    use culprit_model::finding::{LockedCheck, PlanIndexUse, Summary};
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

    fn clean_index_ident(raw: &str) -> String {
        raw.chars().filter(|c| !matches!(c, '[' | ']' | '"' | '`')).collect::<String>().to_lowercase()
    }

    /// Canonical `schema.table.index` key shared by UI and MCP schema projections.
    pub fn canonical_index_key(schema: &str, table: &str, index: &str) -> String {
        format!("{}.{}.{}", clean_index_ident(schema), clean_index_ident(table), clean_index_ident(index))
    }

    /// Which captured query plans touch each index, heaviest queries first, resolving unqualified `n.object` plan names
    /// against `snapshot.indexes` / `snapshot.tables` when unambiguous.
    pub fn snapshot_index_usage(snapshot: &crate::SnapshotDraft) -> Vec<PlanIndexUse> {
        let Some(w) = snapshot.workload.as_ref() else { return Vec::new() };
        let mut queries: Vec<&crate::QueryStat> = w.queries.iter().filter(|q| q.plan.is_some()).collect();
        queries.sort_by(|a, b| b.total_time_ms.total_cmp(&a.total_time_ms));
        let mut out = Vec::new();
        for query in queries {
            let Some(plan) = &query.plan else { continue };
            let mut seen: Vec<(String, Vec<String>)> = Vec::new();
            for node in plan.nodes() {
                let (Some(object), Some(index)) = (node.object.as_deref(), node.index.as_deref()) else { continue };
                let cleaned_obj = clean_index_ident(object);
                let parts: Vec<&str> = cleaned_obj.split('.').collect();
                let table = parts.last().copied().unwrap_or_default();
                if table.is_empty() {
                    continue;
                }
                let index_clean = clean_index_ident(index);
                let schema: Option<String> = if parts.len() >= 2 && !parts[parts.len() - 2].is_empty() {
                    Some(parts[parts.len() - 2].to_string())
                } else {
                    // Unqualified plan object (e.g. PostgreSQL or MySQL `orders`): resolve schema unambiguously from
                    // `snapshot.indexes`, falling back to `snapshot.tables`.
                    let mut idx_schemas = snapshot
                        .indexes
                        .iter()
                        .filter(|i| clean_index_ident(&i.table) == table && clean_index_ident(&i.name) == index_clean)
                        .map(|i| clean_index_ident(&i.schema))
                        .collect::<Vec<_>>();
                    idx_schemas.sort_unstable();
                    idx_schemas.dedup();
                    if idx_schemas.len() == 1 {
                        idx_schemas.pop()
                    } else if idx_schemas.len() > 1 {
                        None
                    } else {
                        let mut tbl_schemas = snapshot
                            .tables
                            .iter()
                            .filter(|t| clean_index_ident(&t.name) == table)
                            .map(|t| clean_index_ident(&t.schema))
                            .collect::<Vec<_>>();
                        tbl_schemas.sort_unstable();
                        tbl_schemas.dedup();
                        if tbl_schemas.len() == 1 { tbl_schemas.pop() } else { None }
                    }
                };
                let Some(schema) = schema else { continue };
                let key = format!("{schema}.{table}.{index_clean}");
                match seen.iter_mut().find(|(k, _)| k == &key) {
                    Some((_, ops)) => {
                        if !ops.contains(&node.op) {
                            ops.push(node.op.clone());
                        }
                    }
                    None => seen.push((key, vec![node.op.clone()])),
                }
            }
            for (key, ops) in seen {
                out.push(PlanIndexUse { key, query_id: query.id.clone(), ops });
            }
        }
        out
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
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub provenance: Option<culprit_model::analysis_provenance::AnalysisProvenance>,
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
        #[serde(default)]
        provenance: Option<culprit_model::analysis_provenance::AnalysisProvenance>,
        #[serde(default)]
        evidence: Option<crate::ReportEvidence>,
    }

    impl<'de> Deserialize<'de> for Report {
        fn deserialize<D: serde::Deserializer<'de>>(input: D) -> std::result::Result<Self, D::Error> {
            let value = serde_json::Value::deserialize(input)?;
            let engine_tag =
                value.pointer("/snapshot/server/engine").and_then(serde_json::Value::as_str).map(str::to_owned);
            let fragments = engine_tag.as_deref().and_then(crate::engines::advice_fragments_for_read);
            let wire = culprit_model::with_optional_engine_advice_fragments(engine_tag.as_deref(), fragments, || {
                serde_json::from_value::<ReportWire>(value).map_err(serde::de::Error::custom)
            })?;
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

        /// Why a missing finding cannot establish a clean result for this check. A partial source can still yield
        /// positive findings, so a `Findings` assessment with a reason retains that incomplete-evidence account.
        pub fn check_absence_problem(&self, check: &str) -> Option<String> {
            if let Some(lock) = self.locked.iter().find(|l| l.check.id.as_str() == check) {
                let names: Vec<_> =
                    lock.missing.iter().copied().map(crate::engines::recorded_capability_label).collect();
                return Some(if names.is_empty() {
                    t!("model.absence.capability_missing")
                } else {
                    t!("model.absence.needs", capabilities = culprit_model::format::list(&names))
                });
            }
            let Some(assessment) = self.assessments.iter().find(|a| a.check == check) else {
                return Some(t!("model.absence.check_not_run"));
            };
            use culprit_model::check_evidence::CheckStatus;
            match assessment.status {
                CheckStatus::Unavailable | CheckStatus::InsufficientEvidence => {
                    Some(assessment.reason.clone().unwrap_or_else(|| t!("model.absence.evidence_incomplete")))
                }
                CheckStatus::Findings => assessment.reason.clone(),
                CheckStatus::Assessed | CheckStatus::NotApplicable => None,
            }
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
            if let Some(baseline) = baseline {
                // This bypasses only the missing historical comparison, never a locked, unrun or failed check.
                if queries != [baseline.query.as_str()]
                    || self.locked.iter().any(|l| l.check.id.as_str() == check)
                    || !self.assessments.iter().any(|a| {
                        a.check == check && a.status != culprit_model::check_evidence::CheckStatus::Unavailable
                    })
                {
                    return Some(t!("model.absence.plan_regression_unassessed"));
                }
                return culprit_mssql::plan_replacement::recovery_problem(
                    baseline,
                    self.snapshot.workload.as_ref(),
                    &self.snapshot.sources,
                )
                .or_else(|| self.refinement_absence_problem(finding));
            }
            if self.assessments.iter().any(|a| {
                a.check == check
                    && !a.assessed_queries.is_empty()
                    && queries.iter().any(|q| !a.assessed_queries.iter().any(|id| id == q))
            }) {
                return Some(t!("model.absence.statement_unmeasured"));
            }
            let measured = !queries.is_empty()
                && !self.locked.iter().any(|l| l.check.id.as_str() == check)
                && self.assessments.iter().any(|a| {
                    a.check == check
                        && matches!(
                            a.status,
                            culprit_model::check_evidence::CheckStatus::InsufficientEvidence
                                | culprit_model::check_evidence::CheckStatus::Findings
                        )
                        && queries.iter().all(|q| a.assessed_queries.iter().any(|id| id == q))
                });
            self.check_absence_problem(check).filter(|_| !measured).or_else(|| self.refinement_absence_problem(finding))
        }

        fn refinement_absence_problem(&self, finding: &str) -> Option<String> {
            self.refinement
                .iter()
                .any(|decision| {
                    decision.finding.as_deref() == Some(finding)
                        && matches!(
                            decision.outcome,
                            culprit_model::refinement::RefinementOutcome::Absorbed { .. }
                                | culprit_model::refinement::RefinementOutcome::Covered { .. }
                        )
                })
                .then(|| t!("model.absence.combined"))
        }
    }
}

pub use telemetry_finding::{Finding, Report, canonical_index_key, snapshot_index_usage};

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
            ["Indexes", "Queries", "Maintenance", "Configuration", "Posture"]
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
