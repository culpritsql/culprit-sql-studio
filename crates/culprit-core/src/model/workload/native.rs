use std::collections::BTreeMap;

use culprit_mssql_portable::reports::page_reads::PageServerReadSummary;
use culprit_portable_roster::{AnyNativePlan, BuiltinPlan};
use culprit_protocol::runtime_population::RuntimePopulationProperties;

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
    pub costs: Option<crate::NativeQueryCosts>,
    pub wait_categories: BTreeMap<usize, String>,
    pub variant_page_server_reads: BTreeMap<usize, Box<PageServerReadSummary>>,
}

/// A native companion cannot be swapped between the captured plan slots of a query.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(attachment = Self::owner)]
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
    ) -> culprit_model::error::Result<Option<BuiltinPlan>> {
        Self::verify_binding(plan.as_ref(), attachment.as_ref(), query, query_id, slot, plan_id)?;
        plan.map(|plan| BuiltinPlan::from_parts(plan, attachment.map(|attached| attached.facts))).transpose()
    }

    fn verify_binding(
        plan: Option<&PortablePlan>,
        attachment: Option<&Self>,
        query: usize,
        query_id: &str,
        slot: WorkloadPlanSlot,
        plan_id: Option<&str>,
    ) -> culprit_model::error::Result<()> {
        let Some(attached) = attachment else { return Ok(()) };
        let plan = plan.ok_or_else(invalid_slot)?;
        if attached.binding != plan_binding(plan, &attached.facts, query, query_id, slot, plan_id)? {
            return Err(invalid_slot());
        }
        Ok(())
    }

    fn owner(&self) -> culprit_model::EngineId {
        self.facts.owner().clone()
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
    Digest::json(&("workload-plan-attachment-v1", query, query_id, slot, plan_id, plan, facts))
        .map_err(|_| invalid_slot())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
pub enum WorkloadPlanSlot {
    Direct,
    History,
}

impl WorkloadNative {
    /// What one engine measures about the statements of this workload, by their positions in it.
    pub fn of_costs<Costs: Into<crate::NativeQueryCosts>>(
        workload: &Workload,
        costs: Vec<(usize, Costs)>,
    ) -> culprit_model::error::Result<Self> {
        let of_one = |costs: Costs| QueryNative { costs: Some(costs.into()), ..Default::default() };
        let queries = costs.into_iter().map(|(position, costs)| (position, of_one(costs))).collect();
        let native = Self { queries, ..Default::default() };
        native.validate(workload)?;
        Ok(native)
    }

    /// Pair an owned plan with the attachment for its exact query position and slot.
    pub fn plan_at(
        &self,
        workload: &Workload,
        query: usize,
        slot: WorkloadPlanSlot,
    ) -> culprit_model::error::Result<Option<BuiltinPlan>> {
        self.with_plan(workload, query, slot, |plan, native| BuiltinPlan::from_parts(plan.clone(), native.cloned()))
    }

    /// Verify the slot's ordinal, statement and captured ID before exposing its companion.
    fn with_plan<T>(
        &self,
        workload: &Workload,
        query: usize,
        slot: WorkloadPlanSlot,
        read: impl FnOnce(&PortablePlan, Option<&AnyNativePlan>) -> culprit_model::error::Result<T>,
    ) -> culprit_model::error::Result<Option<T>> {
        let row = workload.queries.get(query).ok_or_else(invalid_slot)?;
        let (plan, id) = match slot {
            WorkloadPlanSlot::Direct => (row.plan.as_ref(), row.plan_id.as_deref()),
            WorkloadPlanSlot::History => row
                .plan_history
                .as_ref()
                .map_or((None, None), |history| (history.captured_plan.as_ref(), history.captured_plan_id.as_deref())),
        };
        let attached = self.queries.get(&query).and_then(|row| row.plan(slot));
        PlanAttachment::verify_binding(plan, attached, query, &row.id, slot, id)?;
        plan.map(|plan| read(plan, attached.map(|attachment| &attachment.facts))).transpose()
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
            for slot in [WorkloadPlanSlot::Direct, WorkloadPlanSlot::History] {
                self.with_plan(workload, position, slot, BuiltinPlan::validate_parts)?;
            }
        }
        Ok(())
    }
}

fn invalid_slot() -> culprit_model::error::Error {
    culprit_model::error_detail::CollectionStop::InvalidPage.error()
}

impl QueryNative {
    /// Keep what a storage server read for each plan variant, at the position of that variant.
    pub fn keep_remote_reads(&mut self, plans: Vec<crate::PlanVariant>) -> Vec<culprit_model::workload::PlanVariant> {
        let keep = |(position, plan): (usize, crate::PlanVariant)| {
            plan.map_remote_reads(|reads| {
                self.variant_page_server_reads.extend(reads.map(|reads| (position, reads)));
                None
            })
        };
        plans.into_iter().enumerate().map(keep).collect()
    }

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
