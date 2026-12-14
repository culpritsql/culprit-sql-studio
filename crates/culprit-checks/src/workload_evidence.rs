//! A workload and the source coverage that can authorize conclusions about its statements.
use std::cell::OnceCell;
use std::collections::HashMap;

use culprit_check_kit::evidence::{complete_workload, query_is_history};
use culprit_check_kit::workload_finding::{index_work_is_material, query_impact};
use culprit_model::SourceOutcome;
use culprit_model::workload::{QueryStat, Workload};

type LinkedQueries<'a, Query> = Option<Vec<&'a Query>>;

/// Display text may be masked and native lookup rights removed. The original
/// position, statement key, and plan selection must still identify the row.
pub(crate) fn same_display_key<P, C, V, W>(query: &QueryStat<P, C, V, W>, display: &QueryStat<P, C, V, W>) -> bool {
    display.id == query.id && display.query_hash == query.query_hash && display.plan_id == query.plan_id
}

pub(crate) struct RecordedStatements<'a, P, C, V, W> {
    pub(crate) workload: Option<&'a Workload<P, C, V, W>>,
    pub(crate) complete: bool,
    positions: OnceCell<HashMap<&'a str, usize>>,
}

impl<'a, P, C, V, W> RecordedStatements<'a, P, C, V, W> {
    pub(crate) fn new(workload: Option<&'a Workload<P, C, V, W>>, sources: &[SourceOutcome]) -> Self {
        Self { workload, complete: workload.is_some_and(|w| complete_workload(w, sources)), positions: OnceCell::new() }
    }

    #[cfg(test)]
    pub(crate) fn is_indexed(&self) -> bool {
        self.positions.get().is_some()
    }

    pub(crate) fn queries(&self) -> &'a [QueryStat<P, C, V, W>] {
        self.workload.map_or(&[], |workload| workload.queries.as_slice())
    }

    /// Keep the first observation for a repeated ID, as Workload::query does.
    /// Deferred until a rule actually follows a finding's statement reference.
    pub(crate) fn position(&self, id: &str) -> Option<usize> {
        let queries = self.queries();
        let positions = self.positions.get_or_init(|| {
            let mut first = HashMap::with_capacity(queries.len());
            for (position, query) in queries.iter().enumerate() {
                first.entry(query.id.as_str()).or_insert(position);
            }
            first
        });
        positions.get(id).copied()
    }

    pub(crate) fn query(&self, id: &str) -> Option<&'a QueryStat<P, C, V, W>> {
        self.queries().get(self.position(id)?)
    }

    pub(crate) fn is_history(&self, query: &QueryStat<P, C, V, W>) -> bool {
        query_is_history(self.workload, query, self.complete)
    }

    /// Missing references cannot silently turn a partial selection into a measured total.
    pub(crate) fn linked<'id>(&self, ids: impl Iterator<Item = &'id str>) -> LinkedQueries<'a, QueryStat<P, C, V, W>> {
        self.workload?;
        ids.map(|id| self.query(id)).collect()
    }

    pub(crate) fn share<'id>(&self, ids: impl Iterator<Item = &'id str>) -> Option<f64> {
        query_impact(self.workload?, &self.linked(ids)?).map(|impact| impact.share)
    }

    pub(crate) fn has_index_work<'id>(&self, ids: impl Iterator<Item = &'id str>) -> bool {
        self.linked(ids).is_some_and(|selected| index_work_is_material(self.workload, self.complete, &selected))
    }
}
