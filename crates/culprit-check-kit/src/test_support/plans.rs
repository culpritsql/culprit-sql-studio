//! Captured plans for a fixture's statements.

use culprit_model::{
    EngineId, PlanRelationName, SqlIdent,
    plan::{NativePlanFacts, NodeKind, PlanKind, PlanNode, PlanWire, PortablePlan},
    workload::{QueryEvidence, QueryStat},
};

use super::{FixtureScan, ScanFixture, fixture::SCHEMA};

/// One estimated plan step that runs once.
pub fn step(kind: NodeKind, est_rows: f64) -> PlanNode {
    PlanNode {
        id: 1,
        names: Default::default(),
        op: "Read".into(),
        kind,
        detail: None,
        object: None,
        index: None,
        seek_predicate: None,
        predicate: None,
        est_rows,
        est_executions: 1.0,
        act_rows: None,
        act_executions: None,
        rows_read: None,
        table_rows: None,
        subtree_cost: 1.0,
        self_cost: 1.0,
        act_time_ms: None,
        runtime: None,
        warnings: Vec::new(),
        props: Default::default(),
        facts: Default::default(),
        children: Vec::new(),
    }
}

/// An estimated plan whose first step is this one, on `schema.table`.
pub fn plan_of(engine: EngineId, mut root: PlanNode, schema: &str, table: &str) -> PortablePlan {
    root.object = Some(format!("{schema}.{table}"));
    root.names.relation = Some(PlanRelationName {
        catalog: None,
        schema: Some(SqlIdent::new(schema).unwrap()),
        relation: SqlIdent::new(table).unwrap(),
    });
    PortablePlan {
        engine,
        kind: PlanKind::Estimated,
        statement: None,
        total_cost: 1.0,
        root,
        warnings: Vec::new(),
        index_hints: Vec::new(),
        props: Default::default(),
        facts: Default::default(),
        raw: None,
        insights: None,
        view: None,
    }
}

impl ScanFixture {
    /// A statement like [`query`](Self::query)'s, whose captured plan reads all of `table` and keeps the rows that pass
    /// `filter`.
    pub fn full_scan(self, id: &str, table: &str, filter: &str, change: impl FnOnce(&mut QueryStat)) -> Self {
        let mut root = step(NodeKind::Scan, 1.0);
        root.predicate = Some(filter.into());
        let plan = plan_of(self.engine.id(), root, SCHEMA, table);
        self.query(id, &format!("SELECT * FROM {SCHEMA}.{table} WHERE {filter}"), |query| {
            query.plan = Some(plan);
            change(query);
        })
    }
}

impl FixtureScan {
    /// The statements as an owner's native reading holds them, with no native facts beside their plans.
    pub fn native_queries<F: NativePlanFacts>(&self) -> Vec<QueryStat<PlanWire<F>>> {
        let native = |query: &QueryStat| {
            query.clone().try_map_evidence(|_, _, evidence| {
                let QueryEvidence { plan, plan_history: _, plans, costs, waits } = evidence;
                let plan = plan.map(PlanWire::new).transpose()?;
                Ok(QueryEvidence { plan, plan_history: None, plans, costs, waits })
            })
        };
        self.base().queries().iter().map(|query| native(query).unwrap()).collect()
    }
}
