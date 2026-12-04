//! Saved plans use the roster's built-in native companion and Model's portable tree.

pub use culprit_clickhouse_portable::plan::ClickHousePlanFacts;
pub use culprit_model::plan::{
    GUESSED_SELECTIVITY, Guess, INDEX_KEEPS_AT_MOST, INDEX_KIND, InsightArea, MATERIAL_MS, MAX_PLAN_DEPTH,
    MEASURED_KEPT, MISESTIMATE_FACTOR, MISESTIMATE_MIN_ROWS, NOT_READ_IN_FULL, NodeKind, PARALLEL_THREADS,
    PLAN_WIRE_VERSION, PlanIndexHint, PlanInsight, PlanInsights, PlanKind, PlanNode, PlanWarning, PortablePlan,
    SCAN_ROWS, UDF_IN_SEEK_ONLY, condition_count, does_real_work_for, fixed_filtered_guess as mysql_guessed_filtered,
    too_deep,
};
pub use culprit_model::{
    PlanBitmapOperation, PlanJoinKind, PlanNodeNames, PlanRelationKind, PlanRelationName, PlanRuleId, PortablePlanRule,
    SqlIdent,
};
pub use culprit_mssql_portable::plan::MssqlPlanFacts;
pub use culprit_portable_roster::{AnyNativePlan, BuiltinPlan as Plan, BuiltinPlanExt};
pub use culprit_yugabyte_portable::plan::YugabytePlanFacts;

pub type PlanSample = culprit_model::plan::PlanSample<AnyNativePlan>;

#[cfg(test)]
use crate::Properties;

#[cfg(test)]
pub(crate) fn plan_fixture(engine: crate::EngineId) -> PortablePlan {
    PortablePlan {
        engine,
        kind: PlanKind::Estimated,
        statement: None,
        total_cost: 0.0,
        root: PlanNode {
            id: 1,
            names: Default::default(),
            op: "Scan".into(),
            kind: NodeKind::Scan,
            detail: None,
            object: None,
            index: None,
            seek_predicate: None,
            predicate: None,
            est_rows: 0.0,
            est_executions: 1.0,
            act_rows: None,
            act_executions: None,
            rows_read: None,
            table_rows: None,
            subtree_cost: 0.0,
            self_cost: 0.0,
            act_time_ms: None,
            runtime: None,
            warnings: Vec::new(),
            props: Properties::new(),
            facts: Default::default(),
            children: Vec::new(),
        },
        warnings: Vec::new(),
        index_hints: Vec::new(),
        props: Properties::new(),
        facts: Default::default(),
        raw: None,
        insights: None,
        view: None,
    }
}

#[cfg(test)]
mod tests;
