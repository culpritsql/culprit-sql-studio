//! The SQL of the statements that lead a read of the counters.
use super::StatementCounterSample;
use crate::query_definitions::QueryDefinition;
use culprit_model::MeasurementScope;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Next to the counters of a read, which name each statement only by its ID. Sessions have shown the SQL before the read, or
/// the server has said it after the counters. Only the ID connects the two. A listed statement that isn't here has no SQL
/// that anybody knows, or it didn't lead the read.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model)]
pub struct ShownStatements {
    /// What the counters of the read count for.
    pub scope: MeasurementScope,
    /// Each one has the identity of its counters.
    pub definitions: Vec<QueryDefinition>,
}

impl ShownStatements {
    /// A read has one of these records at most.
    pub const KEY: &str = "shown-statements";
    /// More than any engine asks for.
    const MAX_DEFINITIONS: usize = 200;

    pub fn is_valid(&self) -> bool {
        (1..=Self::MAX_DEFINITIONS).contains(&self.definitions.len())
            && self.definitions.iter().all(|definition| definition.is_valid() && definition.variant_family.is_none())
    }

    pub fn redact(&mut self, grammar: &culprit_model::GrammarProfile) {
        self.definitions.iter_mut().for_each(|definition| definition.sql.redact_for_grammar(grammar));
    }

    /// Whether each of them is one of these counters, and none is here twice.
    pub(super) fn belong_to<'a>(&self, listed: impl Iterator<Item = &'a StatementCounterSample>) -> bool {
        let mut left: Vec<_> = self.definitions.iter().map(|definition| &definition.identity).collect();
        for sample in listed {
            if let Some(at) = left.iter().position(|identity| **identity == sample.identity) {
                left.swap_remove(at);
            }
        }
        left.is_empty()
    }
}
