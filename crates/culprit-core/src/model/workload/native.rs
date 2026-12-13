use std::collections::BTreeMap;

use culprit_clickhouse_knowledge::evidence::ClickHouseQueryResources;
use culprit_mssql::query_store::compilation::CompileHistory;
use culprit_mssql_portable::reports::page_reads::PageServerReadSummary;
use culprit_portable_roster::AnyNativePlan;
use culprit_protocol::runtime_population::RuntimePopulationProperties;
use culprit_yugabyte_knowledge::statement_metrics::DocdbStatementMetrics;

use culprit_model::{Digest, plan::PortablePlan, workload::Workload};

/// Native evidence for the workload, keyed by its original position in the portable snapshot.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
pub struct WorkloadNative {
    pub population_properties: RuntimePopulationProperties,
    pub queries: BTreeMap<usize, QueryNative>,
}

/// Native evidence for a query. Its position matters even if another query carries the same id.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
pub struct QueryNative {
    pub direct_plan: Option<PlanAttachment>,
    pub history_plan: Option<PlanAttachment>,
    pub costs: Option<QueryCostsNative>,
    pub wait_categories: BTreeMap<usize, String>,
    pub variant_page_server_reads: BTreeMap<usize, Box<PageServerReadSummary>>,
}

/// A native companion cannot be swapped between the captured plan slots of a query.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(owner = Self::owner)]
pub struct PlanAttachment {
    binding: Digest,
    facts: AnyNativePlan,
}

impl PlanAttachment {
    pub(crate) fn bind(
        plan: &PortablePlan,
        facts: AnyNativePlan,
        query: usize,
        query_id: &str,
        slot: WorkloadPlanSlot,
        plan_id: Option<&str>,
    ) -> culprit_model::error::Result<Self> {
        Ok(Self { binding: plan_binding(plan, &facts, query, query_id, slot, plan_id)?, facts })
    }

    pub(crate) fn restore(
        plan: Option<PortablePlan>,
        attachment: Option<Self>,
        query: usize,
        query_id: &str,
        slot: WorkloadPlanSlot,
        plan_id: Option<&str>,
    ) -> culprit_model::error::Result<Option<culprit_portable_roster::BuiltinPlan>> {
        match (plan, attachment) {
            (Some(plan), Some(attached)) => {
                if attached.binding != plan_binding(&plan, &attached.facts, query, query_id, slot, plan_id)? {
                    return Err(invalid_slot());
                }
                culprit_portable_roster::BuiltinPlan::from_parts(plan, Some(attached.facts)).map(Some)
            }
            (Some(plan), None) => culprit_portable_roster::BuiltinPlan::new(plan).map(Some),
            (None, None) => Ok(None),
            (None, Some(_)) => Err(invalid_slot()),
        }
    }

    fn owner(&self) -> Option<culprit_model::EngineId> {
        Some(self.facts.owner().clone())
    }
}

fn plan_binding(
    plan: &PortablePlan,
    facts: &AnyNativePlan,
    query: usize,
    query_id: &str,
    slot: WorkloadPlanSlot,
    plan_id: Option<&str>,
) -> culprit_model::error::Result<Digest> {
    let bytes = serde_json::to_vec(&("workload-plan-attachment-v1", query, query_id, slot, plan_id, plan, facts))
        .map_err(|_| invalid_slot())?;
    Digest::try_from(culprit_model::plan::digest(&bytes))
}

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
pub struct QueryCostsNative {
    pub compile_history: Option<CompileHistory>,
    pub clickhouse: Option<Box<ClickHouseQueryResources>>,
    pub docdb: Option<DocdbStatementMetrics>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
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
    ) -> culprit_model::error::Result<Option<culprit_portable_roster::BuiltinPlan>> {
        let row = workload.queries.get(query).ok_or_else(invalid_slot)?;
        let (plan, id) = match slot {
            WorkloadPlanSlot::Direct => (row.plan.as_ref(), row.plan_id.as_deref()),
            WorkloadPlanSlot::History => row
                .plan_history
                .as_ref()
                .map_or((None, None), |history| (history.captured_plan.as_ref(), history.captured_plan_id.as_deref())),
        };
        let attached = self.queries.get(&query).and_then(|row| row.plan(slot));
        PlanAttachment::restore(plan.cloned(), attached.cloned(), query, &row.id, slot, id)
    }

    /// Check all addressed positions before the snapshot is published or read.
    pub fn validate(&self, workload: &Workload) -> culprit_model::error::Result<()> {
        if let Some(catalog) = &workload.population_catalog {
            culprit_protocol::runtime_population::NativeRuntimePopulationCatalog::from_catalog(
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
                || !culprit_model::waits::WaitStat::labels_match(&row.waits, &native.wait_categories)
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

fn invalid_slot() -> culprit_model::error::Error {
    culprit_model::error_detail::CollectionStop::InvalidPage.error()
}

impl QueryNative {
    pub(crate) fn into_evidence(self) -> Option<Self> {
        let has_evidence = self.direct_plan.is_some()
            || self.history_plan.is_some()
            || !self.variant_page_server_reads.is_empty()
            || !self.wait_categories.is_empty()
            || self.costs.is_some();
        has_evidence.then_some(self)
    }

    pub fn plan(&self, slot: WorkloadPlanSlot) -> Option<&PlanAttachment> {
        match slot {
            WorkloadPlanSlot::Direct => self.direct_plan.as_ref(),
            WorkloadPlanSlot::History => self.history_plan.as_ref(),
        }
    }
}
