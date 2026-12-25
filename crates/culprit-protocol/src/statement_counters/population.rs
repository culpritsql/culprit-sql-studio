//! All statements that a server counted, next to a read that lists only some of them.
use super::{StatementCounter, valid_totals};
use crate::SourcePartition;
use culprit_model::{MeasurementScope, UtcInstant};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Without this record a read lists every statement. With it, a statement that isn't listed is unknown, not absent.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct StatementPopulation {
    pub scope: MeasurementScope,
    pub observed_at: UtcInstant,
    pub statements: u32,
    /// Their work together, with the listed ones. Only the counters that decide what a read lists.
    pub totals: Vec<StatementCounter>,
}

impl StatementPopulation {
    /// A read has one of these records at most.
    pub const KEY: &str = "population";

    pub fn is_valid(&self) -> bool {
        self.statements > 0
            && matches!(self.scope, MeasurementScope::Database | MeasurementScope::Node)
            && !self.totals.is_empty()
            && valid_totals(&self.totals)
    }

    pub fn matches_partition(&self, partition: &SourcePartition, owner_qualified: bool) -> bool {
        match self.scope {
            MeasurementScope::Database => true,
            MeasurementScope::Node => {
                owner_qualified
                    && matches!(partition, SourcePartition::InstanceLocal { member: Some(_), epoch: Some(_) })
            }
            _ => false,
        }
    }
}
