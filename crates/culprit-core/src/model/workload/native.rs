use std::collections::BTreeMap;

use crate::plan::AnyNativePlan;
use crate::runtime_population::RuntimePopulationProperties;
use crate::signals::{CompileHistory, DocdbStatementMetrics};
use crate::telemetry::{ClickHouseQueryResources, PageServerReadSummary};

use culprit_model::workload::Workload;

/// Native evidence for the workload, keyed by its original position in the portable snapshot.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
pub struct WorkloadNative {
    pub population_properties: RuntimePopulationProperties,
    pub queries: BTreeMap<usize, QueryNative>,
}

/// Native evidence for a query. Its position matters even if another query carries the same id.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
pub struct QueryNative {
    pub direct_plan: Option<PlanAttachment>,
    pub history_plan: Option<PlanAttachment>,
    pub costs: Option<QueryCostsNative>,
    pub wait_categories: BTreeMap<usize, String>,
    pub variant_page_server_reads: BTreeMap<usize, Box<PageServerReadSummary>>,
}

/// A native companion cannot be swapped between the captured plan slots of a query.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(owner = Self::owner)]
pub struct PlanAttachment {
    pub plan_id: Option<String>,
    pub facts: AnyNativePlan,
}

impl PlanAttachment {
    fn owner(&self) -> Option<crate::EngineId> {
        use culprit_model::plan::NativePlanFacts;
        Some(self.facts.owner().clone())
    }
}

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
pub struct QueryCostsNative {
    pub compile_history: Option<CompileHistory>,
    pub clickhouse: Option<Box<ClickHouseQueryResources>>,
    pub docdb: Option<DocdbStatementMetrics>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkloadPlanSlot {
    Direct,
    History,
}

impl WorkloadNative {
    /// Pair an owned plan with the attachment for its exact query position and slot.
    pub fn plan_at(
        &self,
        workload: &Workload,
        query: usize,
        slot: WorkloadPlanSlot,
    ) -> crate::Result<Option<crate::Plan>> {
        let row = workload.queries.get(query).ok_or_else(invalid_slot)?;
        let (plan, id) = match slot {
            WorkloadPlanSlot::Direct => (row.plan.as_ref(), row.plan_id.as_deref()),
            WorkloadPlanSlot::History => row
                .plan_history
                .as_ref()
                .map_or((None, None), |history| (history.captured_plan.as_ref(), history.captured_plan_id.as_deref())),
        };
        let attached = self.queries.get(&query).and_then(|row| row.plan(slot));
        let native = match attached {
            Some(attached) if attached.plan_id.as_deref() == id => Some(attached.facts.clone()),
            Some(_) => return Err(invalid_slot()),
            None => None,
        };
        match (plan, native) {
            (Some(portable), native) => crate::Plan::from_parts(portable.clone(), native).map(Some),
            (None, None) => Ok(None),
            (None, Some(_)) => Err(invalid_slot()),
        }
    }

    /// Check all addressed positions before the snapshot is published or read.
    pub fn validate(&self, workload: &Workload) -> crate::Result<()> {
        if let Some(catalog) = &workload.population_catalog {
            crate::runtime_population::NativeRuntimePopulationCatalog::from_catalog(
                catalog,
                &self.population_properties,
            )?;
        } else if !self.population_properties.is_empty() {
            return Err(invalid_slot());
        }
        for (&position, native) in &self.queries {
            let row = workload.queries.get(position).ok_or_else(invalid_slot)?;
            if (native.costs.is_some() && row.costs.is_none())
                || native.variant_page_server_reads.keys().any(|slot| *slot >= row.plans.len())
                || native.wait_categories.keys().any(|slot| *slot >= row.waits.len())
            {
                return Err(invalid_slot());
            }
        }
        for position in 0..workload.queries.len() {
            self.plan_at(workload, position, WorkloadPlanSlot::Direct)?;
            self.plan_at(workload, position, WorkloadPlanSlot::History)?;
        }
        Ok(())
    }
}

fn invalid_slot() -> crate::Error {
    crate::telemetry::CollectionStop::InvalidPage.error()
}

impl QueryNative {
    pub fn plan(&self, slot: WorkloadPlanSlot) -> Option<&PlanAttachment> {
        match slot {
            WorkloadPlanSlot::Direct => self.direct_plan.as_ref(),
            WorkloadPlanSlot::History => self.history_plan.as_ref(),
        }
    }
}
