//! Source-free archived execution-plan insights and side-by-side plan comparison over verified recovery artifacts.

use super::{
    warehouse::{arguments, check},
    *,
};
use culprit_model::error::Error;
use culprit_model::error_detail::DeliveryProblem;
use culprit_protocol::{DiagnosticEvidenceRef, WarehouseArtifactQuery, WarehouseArtifactTextRead};
use tokio_util::sync::CancellationToken;

pub(crate) const WAREHOUSE_PLAN_INSIGHTS_TOOL: &str = "warehouse_plan_insights";
pub(crate) const WAREHOUSE_PLAN_COMPARE_TOOL: &str = "warehouse_plan_compare";

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct WarehousePlanInsightsArgs {
    #[schemars(schema_with = "super::warehouse::resource_schema")]
    resource: culprit_protocol::PublishedResourceSelector,
    /// Return the opaque plan evidence reference unchanged.
    #[schemars(with = "rmcp::model::JsonObject")]
    reference: DiagnosticEvidenceRef,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct WarehousePlanCompareArgs {
    #[schemars(schema_with = "super::warehouse::resource_schema")]
    resource: culprit_protocol::PublishedResourceSelector,
    /// Return the opaque baseline plan evidence reference unchanged.
    #[schemars(with = "rmcp::model::JsonObject")]
    plan_a: DiagnosticEvidenceRef,
    /// Return the opaque comparison plan evidence reference unchanged.
    #[schemars(with = "rmcp::model::JsonObject")]
    plan_b: DiagnosticEvidenceRef,
    /// Optional short display label for plan A (default `"Plan A"`).
    label_a: Option<String>,
    /// Optional short display label for plan B (default `"Plan B"`).
    label_b: Option<String>,
}

pub(super) fn insights_definition() -> Tool {
    culprit_model::i18n::scope("en", || {
        Tool::new(
            super::ToolId::WarehousePlanInsights.name(),
            format!("{}{DATA_NOTE}", culprit_model::t!("mcp.warehouse_plan_insights.description")),
            super::ToolId::WarehousePlanInsights.input_schema(),
        )
        .with_title(culprit_model::t!("mcp.warehouse_plan_insights.title"))
        .with_annotations(ToolAnnotations::new().read_only(true).destructive(false).open_world(false))
    })
}

pub(super) fn compare_definition() -> Tool {
    culprit_model::i18n::scope("en", || {
        Tool::new(
            super::ToolId::WarehousePlanCompare.name(),
            format!("{}{DATA_NOTE}", culprit_model::t!("mcp.warehouse_plan_compare.description")),
            super::ToolId::WarehousePlanCompare.input_schema(),
        )
        .with_title(culprit_model::t!("mcp.warehouse_plan_compare.title"))
        .with_annotations(ToolAnnotations::new().read_only(true).destructive(false).open_world(false))
    })
}

impl CulpritMcp {
    pub(super) async fn warehouse_plan_insights(
        &self,
        value: Value,
        cancellation: Option<CancellationToken>,
    ) -> ToolResult<Disclosed<Value>> {
        let args: WarehousePlanInsightsArgs = arguments(value)?;
        let reference = args.reference;
        let request = WarehouseArtifactQuery {
            resource: args.resource,
            references: vec![reference.clone()],
            full_payloads: true,
            expected_sql_sha256: None,
            text: WarehouseArtifactTextRead::Complete,
        };
        request.validate().map_err(ToolFailure::InvalidArguments)?;
        let delegation = self.warehouse_delegation(WAREHOUSE_PLAN_INSIGHTS_TOOL)?;
        let cancellation = cancellation.ok_or_else(|| DeliveryProblem::InvalidContract.error())?;
        check(&cancellation)?;
        let report = delegation.reader()?.artifacts(&request, &cancellation).await?;
        check(&cancellation)?;
        delegation.check()?;
        if report.query != request {
            return Err(DeliveryProblem::DestinationChanged.error().into());
        }
        let (plan, collected_until, limitations) =
            report.verified_plan(&reference, || culprit_model::t!("mcp.warehouse_plan.not_found"))?;
        let view = self.ws.plan_view(&plan)?;
        let policy = culprit_model::disclosure::SqlDisclosure::redacted(view.policy());
        let mut insights_view = crate::view::plan_insights_in(view, policy)?;
        insights_view["collected_until"] = Value::String(collected_until);
        insights_view["qualifications"] = json!(report.qualifications);
        insights_view["limitations"] = json!(limitations);
        insights_view["gaps_available"] = json!(report.gaps.len());
        let output = Disclosed::from_archive(delegation, self.roster(), || super::response::bounded(insights_view))?;
        check(&cancellation)?;
        Ok(output)
    }

    pub(super) async fn warehouse_plan_compare(
        &self,
        value: Value,
        cancellation: Option<CancellationToken>,
    ) -> ToolResult<Disclosed<Value>> {
        let args: WarehousePlanCompareArgs = arguments(value)?;
        let ref_a = args.plan_a;
        let ref_b = args.plan_b;
        let label_a = args.label_a.unwrap_or_else(|| "Plan A".into());
        let label_b = args.label_b.unwrap_or_else(|| "Plan B".into());
        for (field, label) in [("label_a", &label_a), ("label_b", &label_b)] {
            if label.len() > 128 || label.contains(char::is_control) {
                return Err(super::arguments::wrong(field, culprit_model::t!("mcp.error.argument.label")));
            }
        }

        let req_a = WarehouseArtifactQuery {
            resource: args.resource.clone(),
            references: vec![ref_a.clone()],
            full_payloads: true,
            expected_sql_sha256: None,
            text: WarehouseArtifactTextRead::Complete,
        };
        let req_b = WarehouseArtifactQuery {
            resource: args.resource,
            references: vec![ref_b.clone()],
            full_payloads: true,
            expected_sql_sha256: None,
            text: WarehouseArtifactTextRead::Complete,
        };
        req_a.validate().map_err(ToolFailure::InvalidArguments)?;
        req_b.validate().map_err(ToolFailure::InvalidArguments)?;

        let delegation = self.warehouse_delegation(WAREHOUSE_PLAN_COMPARE_TOOL)?;
        let cancellation = cancellation.ok_or_else(|| DeliveryProblem::InvalidContract.error())?;
        check(&cancellation)?;
        let reader = delegation.reader()?;
        let rep_a = reader.artifacts(&req_a, &cancellation).await?;
        check(&cancellation)?;
        delegation.check()?;
        if rep_a.query != req_a {
            return Err(DeliveryProblem::DestinationChanged.error().into());
        }
        let rep_b = reader.artifacts(&req_b, &cancellation).await?;
        check(&cancellation)?;
        delegation.check()?;
        if rep_b.query != req_b {
            return Err(DeliveryProblem::DestinationChanged.error().into());
        }

        let (plan_a, collected_a, _) =
            rep_a.verified_plan(&ref_a, || culprit_model::t!("mcp.warehouse_plan.not_found"))?;
        let (plan_b, collected_b, _) =
            rep_b.verified_plan(&ref_b, || culprit_model::t!("mcp.warehouse_plan.not_found"))?;
        if plan_a.engine != plan_b.engine {
            return Err(Error::invalid(culprit_model::t!("mcp.warehouse_plan.engine_mismatch")).into());
        }
        let before = self.ws.plan_view(&plan_a)?;
        let after = self.ws.plan_view(&plan_b)?;
        let diff = culprit_workspace::plan_io::compare(
            (before.wire(), &label_a),
            (after.wire(), &label_b),
            culprit_plans::CompareCatalogs::default(),
            self.ws.roster(),
        )?;
        let changes: Vec<Value> = diff
            .changes
            .iter()
            .take(32)
            .map(|change| {
                json!({
                    "kind": change.kind,
                    "title": change.title,
                    "detail": change.detail,
                    "a": change.a,
                    "b": change.b,
                    "weight": change.weight,
                })
            })
            .collect();
        let output = json!({
            "engine": plan_b.engine,
            "headlines": diff.headlines,
            "same_shape": diff.same_shape,
            "cost_a": diff.cost_a,
            "cost_b": diff.cost_b,
            "cost_ratio": diff.cost_ratio,
            "time_a_ms": diff.time_a_ms,
            "time_b_ms": diff.time_b_ms,
            "scenarios": diff.scenarios,
            "collected_until_a": collected_a,
            "collected_until_b": collected_b,
            "changes_total": diff.changes.len(),
            "changes": changes,
            "plan_b_insights": crate::view::plan_insights_in(
                after, culprit_model::disclosure::SqlDisclosure::redacted(after.policy()),
            )?["insights"],
            "qualifications": rep_b.qualifications,
        });
        let output = Disclosed::from_archive(delegation, self.roster(), || super::response::bounded(output))?;
        check(&cancellation)?;
        Ok(output)
    }
}

#[cfg(test)]
mod tests {
    use culprit_model::error_detail::DeliveryProblem;
    use culprit_portable_roster::BuiltinPlan as Plan;
    use culprit_protocol::{
        DefinitionContentKind, DiagnosticEvidenceRef, WarehouseArtifactQuery, WarehouseArtifactTextRead,
    };

    use super::super::incidents::tests::{Host, body, report};
    use super::*;
    use crate::WarehouseDelegation;
    use culprit_core::{Report, WarehouseArtifactRecord, WarehouseArtifactReport, WarehouseDefinitionArtifact};
    use culprit_model::derived_diagnosis::{DerivedOutputCoverage::Evaluated, DerivedOutputCoverageSet};
    use culprit_model::plan::{DefinitionPayload, NodeKind};
    use culprit_protocol::{
        WarehouseArtifactScope, WarehouseArtifactText, WarehouseFleetFreshness, WarehouseFleetReport,
        WarehouseFleetRowFacts, WindowNativeClock,
    };
    use culprit_workspace::{
        WarehouseArtifactsTask, WarehouseFleetReader, WarehouseFleetTask, WarehouseIncidentReader,
        WarehouseIncidentTask, WarehouseResourcesTask, WarehouseWindowTask,
    };
    use std::sync::{Arc, Mutex};

    struct MockWarehouse {
        artifacts: Mutex<Vec<WarehouseArtifactReport>>,
        fleet_report: WarehouseFleetReport,
    }

    impl WarehouseFleetReader for MockWarehouse {
        fn fleet<'a>(
            &'a self,
            request: &'a culprit_protocol::WarehouseFleetRequest,
            _: &'a CancellationToken,
        ) -> WarehouseFleetTask<'a> {
            let mut out = self.fleet_report.clone();
            out.request = request.clone();
            Box::pin(async move { Ok(out) })
        }
    }

    impl WarehouseIncidentReader<culprit_workspace::BuiltinWarehouseReplies> for MockWarehouse {
        fn resources<'a>(
            &'a self,
            _: &'a culprit_protocol::PublishedResourceRequest,
            _: &'a CancellationToken,
        ) -> WarehouseResourcesTask<'a> {
            Box::pin(async { Err(DeliveryProblem::UnsupportedSchema.error()) })
        }
        fn window<'a>(
            &'a self,
            _: &'a culprit_protocol::WarehouseWindowQuery,
            _: &'a CancellationToken,
        ) -> WarehouseWindowTask<'a> {
            Box::pin(async { Err(DeliveryProblem::UnsupportedSchema.error()) })
        }
        fn incident<'a>(
            &'a self,
            _: &'a culprit_protocol::PublishedResourceSelector,
            _: culprit_workspace::IncidentTime<'a>,
            _: &'a CancellationToken,
        ) -> WarehouseIncidentTask<'a> {
            Box::pin(async { Err(DeliveryProblem::UnsupportedSchema.error()) })
        }
        fn artifacts<'a>(
            &'a self,
            query: &'a WarehouseArtifactQuery,
            _: &'a CancellationToken,
        ) -> WarehouseArtifactsTask<'a> {
            let mut next = self.artifacts.lock().unwrap().remove(0);
            next.query = query.clone();
            Box::pin(async move { Ok(next) })
        }
    }

    fn demo_plans() -> (Plan, Plan) {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/mssql-demo.report.json");
        let demo: Report = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        let mut plan_a = demo.snapshot.workload.unwrap().queries.into_iter().find_map(|q| q.plan).unwrap();
        plan_a
            .edit_portable(|plan_fields| {
                plan_fields.root.kind = NodeKind::Seek;
                plan_fields.root.op = "Index Seek".into();
                plan_fields.root.object = Some("dbo.Orders".into());
                plan_fields.root.subtree_cost = 0.5;
                plan_fields.root.self_cost = 0.5;
                plan_fields.root.est_rows = 10.0;
                plan_fields.total_cost = 0.5;
                Ok(())
            })
            .unwrap();

        let mut plan_b = plan_a.clone();
        plan_b
            .edit_portable(|plan_fields| {
                plan_fields.root.kind = NodeKind::Scan;
                plan_fields.root.op = "Clustered Index Scan".into();
                plan_fields.root.subtree_cost = 48.0;
                plan_fields.root.self_cost = 48.0;
                plan_fields.root.est_rows = 250_000.0;
                plan_fields.root.predicate = Some("CONVERT_IMPLICIT(nvarchar(50), [CustomerCode], 0) = @P1".into());
                plan_fields.total_cost = 48.0;
                Ok(())
            })
            .unwrap();
        (plan_a, plan_b)
    }

    fn artifact_report(host: &Host, reference: DiagnosticEvidenceRef, plan: Plan) -> WarehouseArtifactReport {
        let payload = DefinitionPayload::Available {
            text: "<ShowPlanXML/>".into(),
            sha256: culprit_model::Digest::parse(&"a".repeat(64)).unwrap(),
            redaction_version: culprit_model::plan::REDACTION_VERSION,
            recompile_on_execution: None,
            is_cut: false,
        };
        WarehouseArtifactReport {
            query: WarehouseArtifactQuery {
                resource: host.selector(),
                references: vec![reference.clone()],
                full_payloads: true,
                expected_sql_sha256: None,
                text: WarehouseArtifactTextRead::Complete,
            },
            records: vec![WarehouseArtifactRecord {
                reference,
                engine: culprit_portable_roster::engine_ids::MSSQL,
                scope: WarehouseArtifactScope::Database { database: host.selector().database, label: "ExactDB".into() },
                source: "mssql.query-store".into(),
                native_clock: WindowNativeClock::Unknown,
                collected_from: "2026-11-25T11:00:00Z".into(),
                collected_until: "2026-11-25T12:00:00Z".into(),
                artifacts: vec![WarehouseDefinitionArtifact {
                    location: "/plan".into(),
                    kind: DefinitionContentKind::Plan,
                    label: "Execution plan".into(),
                    payload: WarehouseArtifactText::Complete { payload },
                    matches_requested_sql: false,
                    plan: Some(Box::new(plan)),
                    limitations: vec![],
                }],
                linked_from: vec![],
            }],
            gaps: vec![],
            qualifications: vec!["original scope".into()],
            archive_work: Default::default(),
        }
    }

    #[test]
    fn unreadable_linked_reference_is_an_integrity_error() {
        let host = Host::new();
        let target = report(&host.database()).incidents[0].case.participants.entries[0].evidence[0].clone();
        let mut other = target.clone();
        other.manifest_sha256 = "b".repeat(64).into();
        let mut artifact = artifact_report(&host, other, demo_plans().0);
        let mut corrupt = target.clone();
        corrupt.manifest_sha256 = Default::default();
        artifact.records[0].linked_from = vec![corrupt, target.clone()];
        let error = artifact.verified_plan(&target, || culprit_model::t!("mcp.warehouse_plan.not_found")).unwrap_err();
        assert_eq!(json!(error), json!(DeliveryProblem::Integrity.error()));
    }

    #[tokio::test]
    async fn fleet_attention_and_warehouse_plan_insights_and_compare_operate_source_free_within_64kib() {
        let host = Host::new();
        let ref_a = report(&host.database()).incidents[0].case.participants.entries[0].evidence[0].clone();
        let ref_b = ref_a.clone();
        let (plan_seek, plan_scan) = demo_plans();

        let fleet_report = WarehouseFleetReport {
            request: culprit_protocol::WarehouseFleetRequest {
                as_of: "2026-11-25T12:05:00Z".into(),
                ..Default::default()
            },
            summary: culprit_protocol::WarehouseFleetSummary {
                evaluated_resources: 1,
                attention_resources: 1,
                active_incidents: 1,
                high_finding_resources: 1,
                regression_resources: 1,
                stale_or_partial_resources: 1,
            },
            rows: vec![
                WarehouseFleetRowFacts {
                    resource_id: culprit_model::plan::digest(b"r1"),
                    selector: host.selector(),
                    engine: culprit_portable_roster::engine_ids::MSSQL,
                    database_name: "ExactDB".into(),
                    connection_alias: Some("orders-prod".into()),
                    environment: Some("production".into()),
                    shared_group: None,
                    freshness: WarehouseFleetFreshness::Partial,
                    latest_collected_from: "2026-11-25T12:00:00Z".into(),
                    latest_collected_until: "2026-11-25T12:01:00Z".into(),
                    latest_observed_from: Some("2026-11-25T11:55:00Z".into()),
                    latest_observed_until: Some("2026-11-25T12:00:00Z".into()),
                    active_incidents: 1,
                    uncertain_incidents: 0,
                    high_findings: 2,
                    actionable_findings: 3,
                    recent_regressions: 1,
                    recent_changes: 3,
                    input_read_complete: true,
                    output_coverage: Some(DerivedOutputCoverageSet {
                        incidents: Evaluated,
                        findings: Evaluated,
                        changes: Evaluated,
                    }),
                    left_out: culprit_protocol::derived_diagnosis::DerivedLeftOut::new(
                        1,
                        2,
                        ["private-check", "private-check", "other-check"],
                    ),
                    limitations: vec![],
                    at_the_server: Some("Open on its server pool-1: Memory is full.".into()),
                    telemetry: None,
                }
                .into_row(),
            ],
            next: None,
            discovery_complete: true,
            gaps: vec![],
            candidate_rows: 1,
            archive_work: Default::default(),
            qualifications: vec![],
            collector_targets: None,
        };

        let fleet_record = json!(fleet_report);
        let ws = &host.server.ws;
        let plans = culprit_workspace::plan_io::compare(
            (ws.plan_view(&plan_seek).unwrap().wire(), "Plan 68"),
            (ws.plan_view(&plan_scan).unwrap().wire(), "Plan 69"),
            culprit_plans::CompareCatalogs::default(),
            ws.roster(),
        );
        let plans_record = json!(plans.unwrap());

        let mock = Arc::new(MockWarehouse {
            artifacts: Mutex::new(vec![
                artifact_report(&host, ref_b.clone(), plan_scan.clone()),
                artifact_report(&host, ref_a.clone(), plan_seek),
                artifact_report(&host, ref_b.clone(), plan_scan),
            ]),
            fleet_report,
        });
        let delegation = Arc::new(WarehouseDelegation::read_only(mock.clone()).with_fleet(mock));
        let server = host.server.clone().with_warehouse(delegation.clone());

        // 1. fleet_attention
        let fleet_res = server
            .handle(
                "agent-test",
                super::super::fleet::FLEET_ATTENTION_TOOL,
                json!({ "as_of": "2026-11-25T12:05:00Z" }).as_object().unwrap().clone(),
            )
            .await;
        assert_ne!(fleet_res.is_error, Some(true));
        let fleet_json = body(&fleet_res);
        assert_eq!(fleet_json["rows"][0]["connection_alias"], "orders-prod");
        assert_eq!(fleet_json["rows"][0]["active_incidents"], 1);
        assert_eq!(fleet_json["rows"][0]["at_the_server"], "Open on its server pool-1: Memory is full.");
        assert_eq!(fleet_json["rows"][0]["input_read_complete"], true);
        assert_eq!(fleet_json["rows"][0]["output_coverage"]["findings"]["state"], "evaluated");
        assert_eq!(fleet_json["rows"][0]["incidents_omitted"], 1);
        assert_eq!(fleet_json["rows"][0]["findings_omitted"], 3);
        assert_eq!(fleet_json["rows"][0]["changes_omitted"], 2);
        assert!(!fleet_json.to_string().contains("private-check"));
        assert_eq!(fleet_json["rows"][0]["recent_changes"], 3);
        assert_eq!(fleet_json["rows"][0]["recent_regressions"], 1);
        assert_eq!(fleet_json["rows"][0]["needs_attention"], true);
        crate::record_names::assert_from_record(&fleet_json, &fleet_record, &[]);

        // 2. warehouse_plan_insights
        let ins_res = server
            .handle(
                "agent-test",
                WAREHOUSE_PLAN_INSIGHTS_TOOL,
                json!({ "resource": host.selector(), "reference": ref_b }).as_object().unwrap().clone(),
            )
            .await;
        assert_ne!(ins_res.is_error, Some(true));
        let ins_json = body(&ins_res);
        assert_eq!(ins_json["engine"], "mssql");
        let tree = ins_json["tree"].as_str().unwrap();
        assert!(tree.contains("Clustered Index Scan"), "{tree}");

        // 3. warehouse_plan_compare
        let cmp_res = server
            .handle(
                "agent-test",
                WAREHOUSE_PLAN_COMPARE_TOOL,
                json!({
                    "resource": host.selector(),
                    "plan_a": ref_a,
                    "plan_b": ref_b,
                    "label_a": "Plan 68",
                    "label_b": "Plan 69"
                })
                .as_object()
                .unwrap()
                .clone(),
            )
            .await;
        assert_ne!(cmp_res.is_error, Some(true));
        let mut cmp_json = body(&cmp_res);
        assert!(cmp_json["cost_b"].as_f64().unwrap() > cmp_json["cost_a"].as_f64().unwrap());
        assert!(!cmp_json["changes"].as_array().unwrap().is_empty());
        // The insights are those of the second plan, and the clocks and the scope those of the saved originals.
        cmp_json.as_object_mut().unwrap().remove("plan_b_insights");
        let own = ["engine", "collected_until_a", "collected_until_b", "changes_total", "qualifications"];
        crate::record_names::assert_from_record(&cmp_json, &plans_record, &own);

        // 4. Monotonic revocation denies all new warehouse tools immediately.
        delegation.revoke();
        let denied = server
            .handle(
                "agent-test",
                super::super::fleet::FLEET_ATTENTION_TOOL,
                json!({ "as_of": "2026-11-25T12:05:00Z" }).as_object().unwrap().clone(),
            )
            .await;
        assert_eq!(denied.is_error, Some(true));
        host.assert_source_free();
    }
}
