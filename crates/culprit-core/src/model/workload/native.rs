use std::collections::BTreeMap;

use crate::plan::AnyNativePlan;
use crate::runtime_population::RuntimePopulationProperties;
use crate::signals::{CompileHistory, DocdbMetrics};
use crate::telemetry::{ClickHouseQueryResources, PageServerReadSummary};

use super::Workload;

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
    pub direct_plan: Option<AnyNativePlan>,
    pub history_plan: Option<AnyNativePlan>,
    pub costs: Option<QueryCostsNative>,
    pub variant_page_server_reads: BTreeMap<usize, Box<PageServerReadSummary>>,
}

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
pub struct QueryCostsNative {
    pub compile_history: Option<CompileHistory>,
    pub clickhouse: Option<Box<ClickHouseQueryResources>>,
    pub docdb: Option<DocdbMetrics>,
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
        let plan = match slot {
            WorkloadPlanSlot::Direct => row.plan.as_ref(),
            WorkloadPlanSlot::History => row.plan_history.as_ref().and_then(|history| history.captured_plan.as_ref()),
        };
        let attached = self.queries.get(&query).and_then(|row| row.plan(slot));
        match (plan, attached) {
            (Some(portable), attachment) => crate::Plan::from_parts(portable.clone(), attachment.cloned()).map(Some),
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
            if native.variant_page_server_reads.keys().any(|slot| *slot >= row.plans.len()) {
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
    pub fn plan(&self, slot: WorkloadPlanSlot) -> Option<&AnyNativePlan> {
        match slot {
            WorkloadPlanSlot::Direct => self.direct_plan.as_ref(),
            WorkloadPlanSlot::History => self.history_plan.as_ref(),
        }
    }
}
