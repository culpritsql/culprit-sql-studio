use culprit_model::plan::{NodeKind, PlanKind, PlanNode, PortablePlan};
use culprit_model::{
    AdviceDisclosure, AdviceSql, EngineId, Profile, Properties, ResolvedEngine, Roster, present_advice,
};

pub(super) fn fixture_engine(roster: &Roster, id: &EngineId) -> ResolvedEngine {
    roster.require(id).unwrap()
}

pub(super) fn granted_advice(spec: &Profile, sql: Option<&AdviceSql>) -> Option<String> {
    sql.map(|sql| present_advice(sql, AdviceDisclosure::Granted, spec.dialect(), spec.grammar()).unwrap())
}

pub(super) fn plan_fixture(engine: EngineId) -> PortablePlan {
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

mod actual_tests;
mod changes_tests;
mod events_tests;
mod identifiers;
mod labels_and_waits;
mod plan_tests;
mod product_tests;
mod profile_tests;
mod roster_tests;
