//! Preserve useful lightweight-profile output without manufacturing an execution/traversal denominator.
use super::input_rows::{matches_output_counts, nonnegative};
use super::*;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct OutputRowsSoFar {
    pub returned: Counter,
    pub estimated: Counter,
    /// The existing strict serial-scan refusal remains authoritative and separately visible.
    pub normalization_unavailable: ExecutionInputRowsUnavailable,
}
impl OutputRowsSoFar {
    pub fn is_valid(&self) -> bool {
        self.returned.as_i64().is_some()
            && self.estimated.as_i64().is_some()
            && matches!(
                self.normalization_unavailable,
                ExecutionInputRowsUnavailable::RepeatedOrUnknownScans
                    | ExecutionInputRowsUnavailable::NativeTicksUnavailable
            )
    }
    pub(super) fn from_rows(
        comparison: Option<&ExecutionInputRows>,
        rows: &[&MssqlOperatorThreadProfile],
    ) -> Option<Self> {
        // These two refusals occur only after the existing owner checked a nonlimited, single-thread,
        // explicitly serial path and the exact native scan/operator. Reuse that decision once.
        let Some(ExecutionInputRows::Unavailable { reason }) = comparison else { return None };
        let [row] = rows else { return None };
        let value = Self {
            returned: nonnegative(row.counters.rows_returned.as_deref()?)?,
            estimated: nonnegative(row.counters.estimated_rows.as_deref()?)?,
            normalization_unavailable: *reason,
        };
        value.is_valid().then_some(value)
    }
    pub(super) fn fits_node(&self, node: &ExecutionProfileNodeEvidence) -> bool {
        self.is_valid()
            && matches!(&node.input_rows, Some(ExecutionInputRows::Unavailable { reason }) if *reason == self.normalization_unavailable)
            && matches_output_counts(self.returned, self.estimated, &node.rows_returned, &node.estimated_rows)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn range(value: u64) -> ExecutionThreadRange {
        let value = Some(Counter::new(value));
        ExecutionThreadRange { observed: 1, interpreted: 1, negative: 0, minimum: value, maximum: value }
    }

    /// An operator that has returned 40 rows so far where the plan expected 10.
    fn node() -> ExecutionProfileNodeEvidence {
        ExecutionProfileNodeEvidence {
            node_id: 3,
            rows_returned: range(40),
            estimated_rows: range(10),
            rows_read: range(40),
            elapsed_ms: range(1),
            physical_reads: range(0),
            spill_write_pages: range(0),
            threads: vec![],
            input_rows: Some(ExecutionInputRows::Unavailable {
                reason: ExecutionInputRowsUnavailable::RepeatedOrUnknownScans,
            }),
            output_so_far: None,
            operator: None,
        }
    }

    #[test]
    fn rows_so_far_repeat_the_counters_of_their_operator() {
        let shown = OutputRowsSoFar {
            returned: Counter::new(40),
            estimated: Counter::new(10),
            normalization_unavailable: ExecutionInputRowsUnavailable::RepeatedOrUnknownScans,
        };
        let fits = |change: fn(&mut ExecutionProfileNodeEvidence)| {
            let mut node = node();
            change(&mut node);
            shown.fits_node(&node)
        };
        assert!(fits(|_| ()));
        assert!(!fits(|node| node.rows_returned.minimum = Some(Counter::new(39))));
        assert!(!fits(|node| node.rows_returned.maximum = Some(Counter::new(41))));
        assert!(!fits(|node| node.estimated_rows.minimum = Some(Counter::new(9))));
        assert!(!fits(|node| node.estimated_rows.maximum = Some(Counter::new(11))));
        assert!(!fits(|node| node.rows_returned.observed = 2), "one of two threads");
        assert!(!fits(|node| node.rows_returned.interpreted = 0));
        assert!(!fits(|node| node.estimated_rows.observed = 2) && !fits(|node| node.estimated_rows.interpreted = 0));
        assert!(!fits(|node| node.input_rows = None));
        assert!(!fits(|node| {
            let reason = ExecutionInputRowsUnavailable::NativeTicksUnavailable;
            node.input_rows = Some(ExecutionInputRows::Unavailable { reason });
        }));
    }
}
