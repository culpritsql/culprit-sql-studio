//! Automatic tuning and optimizer requests consume one admitted catalog and the
//! original statement positions. A foreign plan is distinct from an absent plan.
use super::workload::RequestWorkload;
use crate::{catalog::indexes::MssqlIndexedViewCatalog, workload_advice::TuningAdvice};
use culprit_check_kit::{Contributed, Scan, index_remedy::IndexCatalog};
use culprit_model::{
    EngineOwners, EngineRefusal, Result, SectionProvenance, SnapshotBase, catalog::MissingIndex, plan::PortablePlan,
    workload::QueryStat,
};
use std::sync::Arc;

#[derive(Clone, EngineOwners)]
#[engine_owners(api=culprit_model, fixed=crate::ID)]
pub(crate) struct RecordedAdvice<'a> {
    pub(crate) tuning: Option<&'a TuningAdvice>,
    indexed_views: Option<&'a MssqlIndexedViewCatalog>,
}

impl RecordedAdvice<'_> {
    pub(crate) fn permits(&self, base: &SnapshotBase, schema: &str, table: &str) -> bool {
        let fields = base.fields();
        super::permits_table_advice(
            &fields.sources,
            self.indexed_views,
            fields.tables.iter().map(|row| (row.schema.as_str(), row.name.as_str())),
            schema,
            table,
        )
    }
}

pub struct OptimizerInputs<'a> {
    pub(crate) catalog: Box<dyn IndexCatalog<'a> + 'a>,
    pub(crate) requests: Vec<&'a MissingIndex>,
    pub(crate) candidates: Vec<super::Candidate>,
    plans: Vec<Option<&'a PortablePlan>>,
    native: Contributed<RecordedAdvice<'a>>,
}

impl<'a> OptimizerInputs<'a> {
    /// `plans` lends the admitted plan of each statement, only when a request or a recommendation needs one.
    pub fn bind(
        catalog: Box<dyn IndexCatalog<'a> + 'a>,
        origin: SectionProvenance,
        indexed_views: Option<&'a MssqlIndexedViewCatalog>,
        tuning: Option<&'a TuningAdvice>,
        plans: impl FnOnce() -> Result<Vec<Option<&'a PortablePlan>>>,
    ) -> Result<Arc<Self>> {
        let base = catalog.base();
        let recorded = RecordedAdvice { tuning, indexed_views };
        let requests: Vec<_> = base
            .fields()
            .missing_indexes
            .iter()
            .filter(|request| recorded.permits(base, &request.schema, &request.table))
            .collect();
        let candidates = super::merge_candidates(requests.iter().copied());
        let plans = if candidates.is_empty() && tuning.is_none() {
            Vec::new()
        } else {
            let plans = plans()?;
            if plans.len() != base.queries().len() {
                return Err(EngineRefusal::InvalidSource.into());
            }
            plans
        };
        Ok(Arc::new(Self { catalog, requests, candidates, plans, native: Contributed::new(origin, recorded) }))
    }

    pub(crate) fn recorded(&self, scan: &Scan<'_>) -> Result<&RecordedAdvice<'a>> {
        if scan.engine().id() != crate::ID || !std::ptr::eq(scan.base(), self.catalog.base()) {
            return Err(EngineRefusal::InvalidSource.into());
        }
        scan.contribution(&self.native)
    }

    /// The statements that ask for each candidate, by their own hash or by a hint in their admitted plan.
    pub(crate) fn asking(&self) -> RequestWorkload<'a, QueryStat> {
        let base = self.catalog.base();
        RequestWorkload::observe(&base.fields().server.database, base.queries(), |position, _| {
            Some(self.local_plan(position)?.index_hints.as_slice())
        })
    }

    pub(crate) fn plan(&self, position: usize) -> Option<&'a PortablePlan> {
        self.plans.get(position).copied().flatten()
    }

    pub(crate) fn local_plan(&self, position: usize) -> Option<&'a PortablePlan> {
        self.plan(position).filter(|plan| plan.engine == crate::ID)
    }
}
