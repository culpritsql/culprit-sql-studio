//! Each registered operation has one name, input schema, admission class and settlement rule.
use super::*;

pub(super) const OUTPUT_LIMIT: usize = 64 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Policy {
    Saved,
    Bound,
    Warehouse,
    Capture,
    Document,
}

impl Policy {
    pub(crate) fn saved_connection(self) -> bool {
        matches!(self, Self::Saved | Self::Bound)
    }
}

macro_rules! tools {
    ($($handler:ident => $name:tt, $policy:ident, $settles:literal, $args:ty;)+) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub(crate) enum ToolId { $($handler),+ }

        impl ToolId {
            pub(crate) const ALL: &'static [Self] = &[$(Self::$handler),+];

            pub(crate) fn find(name: &str) -> Option<Self> {
                match name { $($name => Some(Self::$handler),)+ _ => None }
            }

            pub(crate) const fn name(self) -> &'static str {
                match self { $(Self::$handler => $name),+ }
            }

            pub(super) fn input_schema(self) -> std::sync::Arc<rmcp::model::JsonObject> {
                match self { $(Self::$handler => schema_for_type::<$args>()),+ }
            }

            pub(crate) const fn policy(self) -> Policy {
                match self { $(Self::$handler => Policy::$policy),+ }
            }

            pub(crate) const fn settles_after_cancellation(self) -> bool {
                match self { $(Self::$handler => $settles),+ }
            }
        }
    };
}

tools! {
    ListConnections => "list_connections", Saved, false, EmptyArgs;
    Scan => "scan", Bound, true, ScanArgs;
    Dashboard => "dashboard", Bound, false, DashboardArgs;
    Findings => "findings", Saved, false, FindingsArgs;
    Finding => "finding", Saved, false, FindingArgs;
    TopQueries => "top_queries", Saved, false, TopArgs;
    Query => "query", Saved, false, QueryArgs;
    QueryPlan => "query_plan", Bound, false, QueryPlanArgs;
    PlanInsights => "plan_insights", Bound, false, PlanInsightsArgs;
    LastActualPlan => "last_actual_plan", Bound, false, QueryPlanArgs;
    WhatChanged => "what_changed", Bound, true, WhatChangedArgs;
    Events => "events", Bound, true, EventsArgs;
    CloudMetrics => "cloud_metrics", Bound, true, EventsArgs;
    Mark => "mark", Saved, true, MarkArgs;
    Explain => "explain", Bound, false, ExplainArgs;
    Live => "live", Bound, false, ConnectionArgs;
    Blocking => "blocking", Bound, false, ConnectionArgs;
    Deadlocks => "deadlocks", Bound, false, DeadlocksArgs;
    Waits => "waits", Bound, false, WaitsArgs;
    QueryProgress => "query_progress", Bound, false, ProgressArgs;
    Schema => "schema", Saved, false, SchemaArgs;
    IndexAdvice => "index_advice", Saved, false, ConnectionArgs;
    Verify => "verify", Bound, true, VerifyArgs;
    ExportFinding => "export_finding", Saved, false, ExportFindingArgs;
    LintSql => "lint_sql", Saved, false, SqlArgs;
    Drift => "drift", Saved, false, DriftArgs;
    RunQuery => "run_query", Bound, true, SqlArgs;
    Window => WINDOW_TOOL, Warehouse, false, windows::WindowArgs;
    Artifacts => ARTIFACTS_TOOL, Warehouse, false, artifacts::ArtifactArgs;
    Incident => INCIDENT_TOOL, Warehouse, false, incidents::IncidentArgs;
    Resources => RESOURCES_TOOL, Warehouse, false, resources::ResourcesArgs;
    FleetAttention => FLEET_ATTENTION_TOOL, Warehouse, false, fleet::FleetAttentionArgs;
    WarehousePlanInsights => WAREHOUSE_PLAN_INSIGHTS_TOOL, Warehouse, false, warehouse_plans::WarehousePlanInsightsArgs;
    WarehousePlanCompare => WAREHOUSE_PLAN_COMPARE_TOOL, Warehouse, false, warehouse_plans::WarehousePlanCompareArgs;
    LocalCapture => LOCAL_CAPTURE_TOOL, Capture, false, local_captures::LocalCaptureArgs;
    NativeEvents => NATIVE_EVENTS_TOOL, Document, false, native_events::EventXmlArgs;
    NativeEventsXel => NATIVE_EVENTS_XEL_TOOL, Document, false, native_events::EventXelArgs;
}

#[cfg(test)]
#[test]
fn advertised_tools_are_all_registered_with_the_same_single_handler_name() {
    let roster = culprit_portable_roster::builtin_roster();
    let tools = super::definitions(crate::ToolMode::Standard, true, true, &roster);
    let mut names = std::collections::BTreeSet::new();
    for tool in &tools {
        let id = ToolId::find(&tool.name).unwrap();
        let name: &str = &tool.name;
        assert_eq!(id.name(), name);
        if !matches!(id, ToolId::FleetAttention | ToolId::LocalCapture) {
            assert_eq!(id.input_schema(), tool.input_schema);
        }
        assert!(names.insert(id.name()));
    }
    let expected: std::collections::BTreeSet<&str> = ToolId::ALL.iter().map(|id| id.name()).collect();
    assert_eq!(names, expected);
    assert!(ToolId::find("not_registered").is_none());
}
