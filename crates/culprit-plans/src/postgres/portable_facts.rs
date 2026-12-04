//! Saved-wire presence of PostgreSQL and YSQL facts before numeric and trigger normalization.

#[cfg(test)]
use culprit_core::engines::ids;

use serde_json::Value;

use crate::portable_shape::{FactScope, RawFact};

pub(crate) const POSTGRES_ONLY: &[RawFact] = &[
    RawFact::present(FactScope::Operator, "heap_fetches"),
    RawFact::present(FactScope::Operator, "lossy_heap_blocks"),
    RawFact::present(FactScope::Operator, "exact_heap_blocks"),
];

pub(crate) const SHARED: &[RawFact] = &[
    RawFact::present(FactScope::Plan, "jit_time_ms"),
    RawFact::when(FactScope::Plan, "trigger_timings", has_trigger_measurements),
    RawFact::present(FactScope::Operator, "estimated_rows_per_process"),
    RawFact::present(FactScope::Operator, "disk_usage_kb"),
    RawFact::present(FactScope::Operator, "sort_space_kb"),
    RawFact::present(FactScope::Operator, "rows_removed_by_recheck"),
    RawFact::present(FactScope::Operator, "hash_batches"),
    RawFact::present(FactScope::Operator, "hash_aggregate_batches"),
    RawFact::present(FactScope::Operator, "workers_planned"),
    RawFact::present(FactScope::Operator, "workers_launched"),
];

fn has_trigger_measurements(value: &Value) -> bool {
    value.as_array().is_some_and(|rows| !rows.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::portable_shape::raw_claim_tests::{NormalizationCase as Case, assert_normalization_claims};
    use serde_json::json;

    #[test]
    fn raw_postgres_only_reducers_cover_each_typed_claim() {
        let cases = ["heap_fetches", "lossy_heap_blocks", "exact_heap_blocks"]
            .map(|field| Case::number(FactScope::Operator, field));
        assert_normalization_claims(POSTGRES_ONLY, cases.into(), &[ids::POSTGRES]);
    }

    #[test]
    fn raw_postgres_family_reducers_use_either_admitted_source() {
        let mut cases = vec![
            Case::number(FactScope::Plan, "jit_time_ms"),
            Case::new(
                FactScope::Plan,
                "trigger_timings",
                json!([{"name":"audit","time_ms":0,"calls":0}]),
                json!([{"name":"audit","time_ms":-1,"calls":0}]),
            ),
        ];
        cases.extend(
            [
                "estimated_rows_per_process",
                "disk_usage_kb",
                "sort_space_kb",
                "rows_removed_by_recheck",
                "hash_batches",
                "hash_aggregate_batches",
                "workers_planned",
                "workers_launched",
            ]
            .map(|field| Case::number(FactScope::Operator, field)),
        );
        assert_normalization_claims(SHARED, cases, &[ids::POSTGRES, ids::YUGABYTE]);
    }
}
