use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{SnapshotDraft, t};

pub use culprit_model::finding::{
    Actionability, Category, Confidence, Impact, QueryRef, Subject, SubjectKind, VerificationBasis,
};
pub use culprit_model::finding::{
    CategoryCount, CheckInfo, ForeignKeyIndex, IndexNote, LockedCheck, PlanIndexUse, RunsSaid, SeverityCount, Summary,
};
pub use culprit_model::{Fix, Metric, Severity, Unit};

mod telemetry_finding {
    use super::{Deserialize, LockedCheck, PlanIndexUse, Serialize, SnapshotDraft, Summary, TS, t};

    /// The concrete finding sent by Core, with the portable fields and Core's original evidence in one wire object.
    #[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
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

    /// One line under an index in the schema view ([`Summary::index_notes`]).
    /// Typed operational explanations derived during preparation before checks read the snapshot.
    /// Kept in one shared structure so adding a diagnostic family never requires duplicating field lists across
    /// core model, check pipeline, and display projection.
    #[derive(Serialize, Deserialize, TS, Clone, Debug, Default)]
    #[ts(export)]
    #[derive(crate::EngineOwners)]
    pub struct OperationalReports {
        /// Independent current catalog points and authenticated historical originals remain separate.
        #[serde(default)]
        pub index_configuration: Vec<crate::IndexConfigurationReport>,
        #[serde(default)]
        pub indexed_views: Vec<crate::IndexedViewsReport>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub numa_nodes: Option<Vec<crate::InstanceResourceReport>>,
        #[serde(default)]
        pub change_capture: culprit_mssql::operations::change_capture::ChangeCaptureReports,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub runtime_fragments: Option<Box<crate::query_runtime_report::QueryRuntimeFragmentReport>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub query_wait_fragments: Option<Box<crate::query_wait_report::QueryWaitFragmentReport>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub table_full_text: Option<Box<crate::TableFullTextReport>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub table_temporal: Option<Box<crate::TableTemporalReport>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub instance_resources: Option<Box<crate::InstanceResourceReport>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub storage: Option<Box<crate::StorageReport>>,
        #[serde(default)]
        pub source_acquisitions: Vec<crate::HistoricalSourceOverhead>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub provider_acquisition: Option<Box<crate::ProviderAcquisitionReport>>,
        #[serde(default)]
        pub performance_counters: Vec<crate::PerformanceCounterReport>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub memory_clerks: Option<Box<crate::MemoryClerkReport>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub tempdb_metadata_memory: Option<Box<crate::TempdbMetadataMemoryReport>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub table_memory: Option<Vec<culprit_mssql::operations::table_memory::TableMemoryReport>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub group_replication: Option<Vec<crate::GroupReplicationReport>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub galera: Option<Vec<crate::GaleraReport>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub full_text_populations:
            Option<Vec<culprit_mssql::operations::full_text_populations::FullTextPopulationReport>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub database_properties: Option<Box<culprit_mssql::catalog::database_properties::DatabasePropertiesReport>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub pool_settings: Option<Box<crate::PoolSettingsReport>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub managed_instance_resources: Option<Box<crate::ManagedInstanceResourceReport>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub sections: Option<Vec<crate::GenericSection>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub wait_counters: Option<Box<crate::WaitCounterReport>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub counter_ratios: Option<Box<crate::CounterRatioReport>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub completed_spills: Option<Box<crate::CompletedSpillReport>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub jobs: Option<Box<crate::JobsReport>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub job_section: Option<Box<crate::JobsSection<crate::JobEntryRow>>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub statement_work: Option<Box<crate::StatementWorkReport>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub page_server_reads: Option<Box<crate::page_server_read_report::PageServerReadReport>>,
        /// A localized view of retained memory-failure observations; raw native documents remain in the snapshot.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub memory_failures: Option<crate::retained_failure_report::RetainedFailureReport>,
        /// Explanations refer to retained native diagnostic rows in the input snapshot.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub native_failures: Option<crate::retained_failure_report::RetainedFailureReport>,
        /// Native current-request reservations, explained without inferring their allocating statement.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub request_memory: Option<crate::MemoryParticipantsReport>,
        /// Native tracked session allocations remain separate from execution reservations and process RSS.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub session_memory: Option<crate::MemoryParticipantsReport>,
        /// Observed waiting participants and bounded page metadata remain separate from latch-owner evidence.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub page_waits: Option<crate::PageWaitReport>,
        /// Capture-local task counters and independently qualified request context, never allocator ownership.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub task_space: Option<crate::TaskSpaceReport>,
        /// Native compilation lifetimes and working-memory observations, independent of execution and current ownership.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub query_compilation: Option<crate::CompilationReport>,
        /// Current compiler admission participants and independently scoped gateway context.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub compiler_admission: Option<crate::CompilerAdmissionReport>,
        /// Generation-bound native progress is a point observation, not completion or incident causality.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub maintenance_progress: Option<crate::MaintenanceProgressReport>,
        /// Native replication points retain original scope, clocks and availability independently of legacy summaries.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub replication: Option<Box<crate::ReplicationReport>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub connection_outcomes: Option<Box<crate::ConnectionOutcomeReport>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub configured_log_rates: Option<Box<crate::ConfiguredLogRateReport>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub hyperscale_log_components: Option<Box<crate::HyperscaleLogComponentReport>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub cleanup: Option<crate::CleanupReport>,
    }

    /// A snapshot together with everything derived from it. This is what a scan produces and what gets stored.
    #[derive(Serialize, TS, Clone, Debug)]
    #[ts(export)]
    #[derive(crate::EngineOwners)]
    #[engine_owners(validate = Self::validate_admission_identities)]
    pub struct Report {
        #[serde(flatten)]
        pub operational: OperationalReports,
        pub snapshot: SnapshotDraft,
        pub findings: Vec<Finding>,
        pub locked: Vec<LockedCheck>,
        pub summary: Summary,
        pub assessments: Vec<crate::check::CheckAssessment>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pub refinement: Vec<crate::RefinementDecision>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub provenance: Option<crate::AnalysisProvenance>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(skip)]
        pub evidence: Option<crate::ReportEvidence>,
    }

    #[derive(Deserialize)]
    struct ReportWire {
        #[serde(flatten)]
        operational: OperationalReports,
        snapshot: SnapshotDraft,
        findings: Vec<Finding>,
        locked: Vec<LockedCheck>,
        summary: Summary,
        assessments: Vec<crate::check::CheckAssessment>,
        #[serde(default)]
        refinement: Vec<crate::RefinementDecision>,
        #[serde(default)]
        provenance: Option<crate::AnalysisProvenance>,
        #[serde(default)]
        evidence: Option<crate::ReportEvidence>,
    }

    impl<'de> Deserialize<'de> for Report {
        fn deserialize<D: serde::Deserializer<'de>>(input: D) -> std::result::Result<Self, D::Error> {
            let value = serde_json::Value::deserialize(input)?;
            let engine_tag = value
                .pointer("/snapshot/server/engine")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned);
            let fragments = engine_tag.as_deref().and_then(crate::engines::advice_fragments_for_read);
            let wire = culprit_model::with_optional_engine_advice_fragments(engine_tag.as_deref(), fragments, || {
                serde_json::from_value::<ReportWire>(value).map_err(serde::de::Error::custom)
            })?;
            Ok(Self {
                operational: wire.operational,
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

    impl std::ops::Deref for Report {
        type Target = OperationalReports;

        fn deref(&self) -> &Self::Target {
            &self.operational
        }
    }

    impl std::ops::DerefMut for Report {
        fn deref_mut(&mut self) -> &mut Self::Target {
            &mut self.operational
        }
    }

    impl OperationalReports {
        pub fn section(&self, id: &str) -> Option<&crate::GenericSection> {
            self.sections.as_deref()?.iter().find(|section| section.header.id == id)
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
            visitor: &mut crate::OwnerVisitor<'_, crate::EngineId>,
        ) -> crate::OwnerWalkResult {
            let matches_scan = |origin: &culprit_model::SectionProvenance| {
                origin.engine == self.snapshot.server.engine
                    && origin.scan_id.as_deref() == Some(self.snapshot.id.as_str())
                    && origin.taken_at.as_str() == self.snapshot.taken_at
                    && origin.database == self.snapshot.identity
            };
            visitor.check_integrity(
                self.snapshot_identities_match()
                    && self.operational.sections.iter().flatten().all(|section| {
                        matches_scan(&section.header.provenance)
                            && (section.header.id != culprit_mssql::suspect_pages::SOURCE
                                || self.snapshot.server.engine == crate::engine_ids::MSSQL)
                    })
                    && self
                        .operational
                        .job_section
                        .as_ref()
                        .is_none_or(|section| matches_scan(&section.header.provenance)),
            )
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
                    t!("model.absence.needs", capabilities = crate::format::list(&names))
                });
            }
            let Some(assessment) = self.assessments.iter().find(|a| a.check == check) else {
                return Some(t!("model.absence.check_not_run"));
            };
            use crate::CheckStatus;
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
            baseline: Option<&crate::PlanBaseline>,
        ) -> Option<String> {
            if let Some(baseline) = baseline {
                // This bypasses only the missing historical comparison, never a locked, unrun or failed check.
                if queries != [baseline.query.as_str()]
                    || self.locked.iter().any(|l| l.check.id.as_str() == check)
                    || !self.assessments.iter().any(|a| a.check == check && a.status != crate::CheckStatus::Unavailable)
                {
                    return Some(t!("model.absence.plan_regression_unassessed"));
                }
                return baseline.recovery_problem(&self.snapshot).or_else(|| self.refinement_absence_problem(finding));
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
                        && matches!(a.status, crate::CheckStatus::InsufficientEvidence | crate::CheckStatus::Findings)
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
                            crate::RefinementOutcome::Absorbed { .. } | crate::RefinementOutcome::Covered { .. }
                        )
                })
                .then(|| t!("model.absence.combined"))
        }
    }
}

pub use telemetry_finding::{Finding, OperationalReports, Report, canonical_index_key, snapshot_index_usage};

#[cfg(test)]
mod tests {
    use super::{
        Actionability, Category, Confidence, Finding, Impact, Severity, Subject, SubjectKind, VerificationBasis,
    };

    #[test]
    fn finding_keeps_native_and_portable_facts_in_the_same_wire_object() {
        let mut finding = Finding {
            base: culprit_model::finding::Finding {
                id: culprit_model::FindingId::new(&crate::CheckId::parse("table-advice").unwrap(), "sales.orders")
                    .unwrap(),
                check: crate::CheckId::parse("table-advice").unwrap(),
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
