//! Automatic tuning and optimizer requests consume one admitted catalog and the
//! original statement positions. A foreign plan is distinct from an absent plan.
use crate::{catalog::indexes::MssqlIndexedViewCatalog, workload_advice::TuningAdvice};
use culprit_check_kit::{Contributed, Scan, index_remedy::IndexCatalog, statement_handle::check_query_plan_view};
use culprit_model::{
    CheckPlans, EngineOwners, EngineRefusal, Result, SectionProvenance, SnapshotBase,
    catalog::MissingIndex,
    plan::{NativePlanFacts, PlanWire, PortablePlan},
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

/// A missing or refused plan supplies no hint. A statement that moved or was
/// replaced is an invalid pairing, even if the acquisition ID is unchanged.
pub fn paired_plan<'a, F: NativePlanFacts, C, V, W>(
    originals: &'a [QueryStat<PlanWire<F>, C, V, W>],
    admission: CheckPlans<'_>,
    position: usize,
    id: &str,
    hash: Option<&str>,
) -> Result<Option<&'a PortablePlan>> {
    let original = originals.get(position).ok_or(EngineRefusal::InvalidSource)?;
    if original.id != id || original.query_hash.as_deref() != hash {
        return Err(EngineRefusal::InvalidSource.into());
    }
    Ok(check_query_plan_view(original, Some(admission)).map(|view| view.wire().portable()))
}

pub struct OptimizerInputs<'a> {
    pub(crate) catalog: Box<dyn IndexCatalog<'a> + 'a>,
    pub(crate) requests: Vec<&'a MissingIndex>,
    pub(crate) candidates: Vec<super::Candidate>,
    plans: Vec<Option<&'a PortablePlan>>,
    native: Contributed<RecordedAdvice<'a>>,
}

impl<'a> OptimizerInputs<'a> {
    pub fn bind<F: NativePlanFacts, C, V, W>(
        catalog: impl IndexCatalog<'a> + 'a,
        origin: SectionProvenance,
        indexed_views: Option<&'a MssqlIndexedViewCatalog>,
        tuning: Option<&'a TuningAdvice>,
        originals: &'a [QueryStat<PlanWire<F>, C, V, W>],
        admission: CheckPlans<'_>,
    ) -> Result<Arc<Self>> {
        let base = catalog.base();
        let queries = base.queries();
        if queries.len() != originals.len() {
            return Err(EngineRefusal::InvalidSource.into());
        }
        let plans = queries
            .iter()
            .enumerate()
            .map(|(position, query)| {
                let original = &originals[position];
                if query.native_identity != original.native_identity || query.text != original.text {
                    return Err(EngineRefusal::InvalidSource.into());
                }
                paired_plan(originals, admission, position, &query.id, query.query_hash.as_deref())
            })
            .collect::<Result<Vec<_>>>()?;
        let recorded = RecordedAdvice { tuning, indexed_views };
        let requests: Vec<_> = base
            .fields()
            .missing_indexes
            .iter()
            .filter(|request| recorded.permits(base, &request.schema, &request.table))
            .collect();
        let candidates = super::merge_candidates(requests.iter().copied());
        Ok(Arc::new(Self {
            catalog: Box::new(catalog),
            requests,
            candidates,
            plans,
            native: Contributed::new(origin, recorded),
        }))
    }

    pub(crate) fn recorded(&self, scan: &Scan<'_>) -> Result<&RecordedAdvice<'a>> {
        if scan.engine().id() != crate::ID || !std::ptr::eq(scan.base(), self.catalog.base()) {
            return Err(EngineRefusal::InvalidSource.into());
        }
        scan.contribution(&self.native)
    }

    pub(crate) fn plan(&self, position: usize) -> Option<&'a PortablePlan> {
        self.plans.get(position).copied().flatten()
    }

    pub(crate) fn local_plan(&self, position: usize) -> Option<&'a PortablePlan> {
        self.plan(position).filter(|plan| plan.engine == crate::ID)
    }
}
