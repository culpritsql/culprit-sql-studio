//! A recorded shape preserves operator topology, independent of names and runtime measurements.
use std::collections::BTreeMap;

use culprit_model::plan::{NativePlanFacts, PlanWire, PortablePlan};
use culprit_model::{Digest, EngineId, EngineOwners, Error, PlanPolicy, Result, t};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

static OWNER: EngineId = crate::ID;

pub const CLICKHOUSE_MAX_PLAN_NODES: u32 = 4096;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[engine_owners(api = culprit_model)]
pub struct ClickHouseOperatorShape {
    #[ts(type = "string")]
    pub fingerprint: Digest,
    pub steps: u32,
    pub joins: u32,
    pub sorts: u32,
    pub aggregates: u32,
}

impl ClickHouseOperatorShape {
    pub fn is_valid(&self) -> bool {
        (1..=CLICKHOUSE_MAX_PLAN_NODES).contains(&self.steps)
            && u64::from(self.joins) + u64::from(self.sorts) + u64::from(self.aggregates) <= u64::from(self.steps)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Default, Serialize, Deserialize, TS, EngineOwners)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct ClickHousePlanFacts {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub operator_shape: Option<ClickHouseOperatorShape>,
}

impl NativePlanFacts for ClickHousePlanFacts {
    fn owner(&self) -> &'static EngineId {
        &OWNER
    }

    fn is_empty(&self) -> bool {
        self.operator_shape.is_none()
    }

    fn validate(&self, plan: &PortablePlan) -> Result<()> {
        if plan.engine != OWNER || self.operator_shape.as_ref().is_none_or(|shape| !shape.is_valid()) {
            return Err(Error::invalid(t!("collection.invalid_source")));
        }
        Ok(())
    }

    fn rekey_nodes(&mut self, old_to_new: &BTreeMap<u32, u32>) -> Result<()> {
        // Renumbering retains the shape. Pruning operators removes its topology witness.
        if self.operator_shape.as_ref().is_some_and(|shape| old_to_new.len() != shape.steps as usize) {
            self.operator_shape = None;
        }
        Ok(())
    }

    fn redact(&mut self, _: &PortablePlan, _: &PlanPolicy) -> Result<()> {
        // The fingerprint covers only native operator types and ordered child counts.
        Ok(())
    }
}

pub fn recorded_operator_shape(plan: &PlanWire<ClickHousePlanFacts>) -> Option<ClickHouseOperatorShape> {
    plan.native()?.operator_shape.clone()
}
