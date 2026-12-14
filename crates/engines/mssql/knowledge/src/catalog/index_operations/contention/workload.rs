//! Table contention and lock escalation must name the same admitted application statements.
use culprit_check_kit::statement_handle::{TableTarget, application_plan_rows};
use culprit_model::{
    CheckPlans, Result, SnapshotBase,
    dialect::GrammarProfile,
    plan::{NativePlanFacts, PlanWire, PortablePlan},
    workload::QueryStat,
};
use culprit_mssql_portable::plan::MssqlPlanFacts;

pub struct IndexWorkload<'a> {
    pub(crate) base: &'a SnapshotBase,
    pub(crate) statements: Vec<Statement<'a>>,
}

pub(crate) struct Statement<'a> {
    pub position: usize,
    pub query: &'a QueryStat,
    pub grammar: &'static GrammarProfile,
    pub plan: Option<&'a PortablePlan>,
    pub facts: Option<&'a MssqlPlanFacts>,
}

impl<'a> IndexWorkload<'a> {
    pub fn observe<F: NativePlanFacts, C, V, W>(
        base: &'a SnapshotBase,
        originals: &'a [QueryStat<PlanWire<F>, C, V, W>],
        plans: CheckPlans<'_>,
        native: impl Fn(&'a PlanWire<F>) -> Option<&'a MssqlPlanFacts>,
    ) -> Result<Self> {
        let statements = application_plan_rows(base, originals, plans)?
            .map(|(position, query, plan)| Statement {
                position,
                query,
                grammar: plan.grammar,
                plan: plan.portable(),
                facts: plan.view.and_then(|view| native(view.wire())),
            })
            .collect();
        Ok(Self { base, statements })
    }

    pub fn base(&self) -> &'a SnapshotBase {
        self.base
    }

    pub(crate) fn target(&self, schema: &str, table: &str) -> TableTarget {
        let fields = self.base.fields();
        TableTarget::from_catalog(
            &fields.server.database,
            schema,
            table,
            fields.tables.iter().map(|row| (row.schema.as_str(), row.name.as_str())),
        )
    }
}

impl Statement<'_> {
    pub(crate) fn touches(&self, target: &TableTarget) -> bool {
        target.access(&self.query.text, self.plan, self.grammar).is_some()
    }
}
