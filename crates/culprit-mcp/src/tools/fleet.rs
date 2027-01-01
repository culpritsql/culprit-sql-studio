//! Source-free estate-wide triage across archived databases (`fleet_attention`).

use super::{
    warehouse::{arguments, check, check_paging},
    *,
};
use culprit_model::{derived_diagnosis::DerivedOutputCoverage, error_detail::DeliveryProblem, format};
use culprit_protocol::{
    DEFAULT_WAREHOUSE_FLEET_MAX_AGE_SECONDS, MAX_WAREHOUSE_FLEET_PAGE_ROWS, PublishedResourceWindow,
    WarehouseFleetCursor, WarehouseFleetFilter, WarehouseFleetRequest, WarehouseFleetSort,
};
use tokio_util::sync::CancellationToken;

pub(crate) const FLEET_ATTENTION_TOOL: &str = "fleet_attention";

/// Archive check names stay out of the fleet response. The other cases contain only enum values.
fn coverage(value: &DerivedOutputCoverage) -> Value {
    match value {
        DerivedOutputCoverage::AwaitsCheck { checks } => {
            json!({"state": "awaits-check", "checks_omitted": checks.len()})
        }
        DerivedOutputCoverage::Evaluated
        | DerivedOutputCoverage::ContextUnavailable { .. }
        | DerivedOutputCoverage::EvidenceOnly { .. } => json!(value),
    }
}

fn optional_sort_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({"anyOf":[{"type":"null"},{"type":"string","enum":["attention","resource"]}]})
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(transform = cursor_cutoff)]
pub(super) struct FleetAttentionArgs {
    /// UTC cutoff timestamp (RFC 3339). Omit on the first page; reuse the returned `as_of` when paging with `after`.
    as_of: Option<String>,
    #[serde(default)]
    #[schemars(schema_with = "super::warehouse::optional_window_schema")]
    window: Option<PublishedResourceWindow>,
    /// Maximum staleness age in seconds before a resource is flagged stale (default 1800).
    #[schemars(range(min = 1, max = culprit_protocol::MAX_WAREHOUSE_FLEET_AGE_SECONDS))]
    max_age_seconds: Option<u32>,
    /// Filter to a specific environment label (e.g. `production`, `staging`).
    environment: Option<String>,
    #[serde(default)]
    #[schemars(with = "Option<String>")]
    engine: Option<culprit_model::EngineId>,
    /// Return only databases with active/uncertain incidents, high findings, regressions, or collector staleness (default true).
    attention_only: Option<bool>,
    /// Filter to a shared-capacity group (Elastic Pool, Managed Instance, or RDS cluster label).
    shared_group: Option<String>,
    #[serde(default)]
    #[schemars(schema_with = "optional_sort_schema")]
    sort: Option<WarehouseFleetSort>,
    /// Resources per page (1 to 24, default 24).
    #[schemars(range(min = 1, max = MAX_WAREHOUSE_FLEET_PAGE_ROWS))]
    page_rows: Option<u32>,
    /// Return the opaque next-page token unchanged, with the original as_of cutoff.
    #[schemars(with = "Option<rmcp::model::JsonObject>")]
    after: Option<WarehouseFleetCursor>,
}

pub(super) fn definition(roster: &culprit_model::Roster) -> Tool {
    culprit_model::i18n::scope("en", || {
        let mut schema = super::ToolId::FleetAttention.input_schema().as_ref().clone();
        let properties = schema.get_mut("properties").and_then(Value::as_object_mut).expect("fleet arguments");
        let engines: Vec<_> = roster.engines().map(|engine| engine.id()).collect();
        properties.insert("engine".into(), json!({"anyOf":[{"type":"null"},{"type":"string","enum":engines}]}));
        Tool::new(
            super::ToolId::FleetAttention.name(),
            format!(
                "{}{DATA_NOTE}",
                culprit_model::t!(
                    "mcp.fleet_attention.description",
                    limit = format::count(f64::from(MAX_WAREHOUSE_FLEET_PAGE_ROWS))
                )
            ),
            schema,
        )
        .with_title(culprit_model::t!("mcp.fleet_attention.title"))
        .with_annotations(ToolAnnotations::new().read_only(true).destructive(false).open_world(false))
    })
}

impl CulpritMcp {
    pub(super) async fn fleet_attention(
        &self,
        value: Value,
        cancellation: Option<CancellationToken>,
    ) -> ToolResult<Disclosed<Value>> {
        let args: FleetAttentionArgs = arguments(value)?;
        let page_rows = args.page_rows.unwrap_or(MAX_WAREHOUSE_FLEET_PAGE_ROWS);
        check_paging(args.after.is_some(), args.as_of.as_deref())?;
        let request = WarehouseFleetRequest {
            as_of: args.as_of.unwrap_or_else(|| chrono::Utc::now().to_rfc3339()),
            window: args.window,
            max_age_seconds: args.max_age_seconds.unwrap_or(DEFAULT_WAREHOUSE_FLEET_MAX_AGE_SECONDS),
            filter: WarehouseFleetFilter {
                environment: args.environment,
                engine: args.engine,
                attention_only: args.attention_only.unwrap_or(true),
                shared_group: args.shared_group,
            },
            sort: args.sort.unwrap_or_default(),
            page_rows,
            after: args.after,
        };
        request.validate().map_err(ToolFailure::InvalidArguments)?;
        let delegation = self.warehouse_delegation(FLEET_ATTENTION_TOOL)?;
        let cancellation = cancellation.ok_or_else(|| DeliveryProblem::InvalidContract.error())?;
        check(&cancellation)?;
        if let Some(engine) = &request.filter.engine {
            self.roster().require(engine).map_err(ToolFailure::InvalidArguments)?;
        }
        let report = delegation.fleet()?.fleet(&request, &cancellation).await?;
        check(&cancellation)?;
        delegation.check()?;
        if report.request != request || report.rows.len() > page_rows as usize {
            return Err(DeliveryProblem::Integrity.error().into());
        }
        for row in &report.rows {
            self.roster().require(&row.engine)?;
        }
        let rows: Vec<Value> = report
            .rows
            .iter()
            .map(|row| {
                let omitted = row.left_out.as_ref();
                let findings_omitted =
                    omitted.map_or(0, |left| left.findings.values().copied().map(u64::from).sum::<u64>());
                json!({
                    "selector": row.selector,
                    "engine": row.engine,
                    "database_name": format::text_excerpt(&row.database_name, 256),
                    "connection_alias": row.connection_alias.as_deref().map(|v| format::text_excerpt(v, 256)),
                    "environment": row.environment.as_deref().map(|v| format::text_excerpt(v, 128)),
                    "shared_group": row.shared_group.as_ref().map(|g| json!({
                        "member_kind": g.member_kind,
                        "label": format::text_excerpt(&g.label, 256),
                    })),
                    "freshness": row.freshness,
                    "needs_attention": row.needs_attention(),
                    "input_read_complete": row.input_read_complete,
                    "output_coverage": row.output_coverage.as_ref().map(|outputs| json!({
                        "incidents": coverage(&outputs.incidents),
                        "findings": coverage(&outputs.findings),
                        "changes": coverage(&outputs.changes),
                    })),
                    "incidents_omitted": omitted.map_or(0, |left| left.incidents),
                    "findings_omitted": findings_omitted,
                    "changes_omitted": omitted.map_or(0, |left| left.changes),
                    "active_incidents": row.active_incidents,
                    "uncertain_incidents": row.uncertain_incidents,
                    "at_the_server": row.at_the_server.as_deref().map(|says| format::text_excerpt(says, 1024)),
                    "high_findings": row.high_findings,
                    "actionable_findings": row.actionable_findings,
                    "recent_changes": row.recent_changes,
                    "recent_regressions": row.recent_regressions,
                    "latest_collected_until": row.latest_collected_until,
                    "latest_observed_until": row.latest_observed_until,
                })
            })
            .collect();
        let output = json!({
            "as_of": report.request.as_of,
            "window": report.request.window,
            "summary": report.summary,
            "rows": rows,
            "next": report.next,
            "discovery_complete": report.discovery_complete,
            "gaps_available": report.gaps.len(),
            "qualifications": report.qualifications,
        });
        let output = Disclosed::from_archive(delegation, self.roster(), || super::response::bounded(output))?;
        check(&cancellation)?;
        Ok(output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fleet_discloses_coverage_without_the_names_of_unimplemented_checks() {
        let checks = vec![culprit_model::CheckId::parse("private.check").unwrap()];
        assert_eq!(
            coverage(&DerivedOutputCoverage::AwaitsCheck { checks }),
            json!({"state": "awaits-check", "checks_omitted": 1})
        );
    }
}
