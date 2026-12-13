//! Saved plans use the roster's built-in native companion and Model's portable tree.

#[cfg(test)]
use culprit_model::plan::{NodeKind, PlanKind, PlanNode, PortablePlan};
use culprit_portable_roster::AnyNativePlan;

pub type PlanSample = culprit_model::plan::PlanSample<AnyNativePlan>;

#[cfg(test)]
use culprit_model::Properties;

#[cfg(test)]
pub(crate) fn plan_fixture(engine: culprit_model::EngineId) -> PortablePlan {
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
