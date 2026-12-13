//! Read the admitted plan and measured waits only for statements whose spread warrants a finding.

use crate::indexes::insert::{Conflict, Insert, InsertKey};
use crate::refine::WriteTarget;
use culprit_model::{
    SnapshotBase, WaitClass,
    dialect::GrammarProfile,
    plan::{NodeKind, PortablePlan},
    workload::QueryStat,
};

use super::{SMALL_RECORDED_IO, WriteWaits};

/// A visible modification without a read narrows the possible explanations. Triggers and
/// constraints can perform additional work outside the visible plan.
pub(super) fn writes_without_reading(plan: &PortablePlan) -> bool {
    let nodes = plan.nodes();
    nodes.iter().any(|n| n.kind == NodeKind::Modify)
        && !nodes.iter().any(|n| matches!(n.kind, NodeKind::Scan | NodeKind::Seek | NodeKind::Lookup))
}

impl<'a> WriteWaits<'a> {
    pub(super) fn read(
        base: &'a SnapshotBase,
        grammar: &GrammarProfile,
        target: Option<WriteTarget>,
        query: &'a QueryStat,
        stopped: bool,
        excess: f64,
        successor: Option<&'a QueryStat>,
    ) -> Self {
        let insert = Insert::observe(&query.text, grammar);
        let table =
            target.filter(|target| target.verb == "insert").and_then(|target| base.fields().tables.get(target.table));
        let keys = table
            .into_iter()
            .flat_map(|table| {
                base.fields().foreign_keys.iter().filter(move |key| {
                    key.schema.eq_ignore_ascii_case(&table.schema) && key.table.eq_ignore_ascii_case(&table.name)
                })
            })
            .collect();
        let key = table
            .zip(insert.as_ref())
            .map(|(table, input)| input.key(base.indexes_on(&table.schema, &table.name)))
            .unwrap_or_default();
        let one_ignored = insert.is_some_and(|input| input.values_rows == Some(1) && input.conflict == Conflict::Skip);
        Self {
            keys,
            key_index: match key {
                InsertKey::Assigned(name) => Some(name),
                _ => None,
            },
            same_key: key.can_repeat(),
            inserted_nothing: query
                .rows_handled_per_execution()
                .filter(|rows| one_ignored && *rows < 0.5)
                .map(|rows| 1.0 - rows),
            io_ms: query.observed_wait_ms(WaitClass::Io).filter(|io| *io < excess * SMALL_RECORDED_IO),
            excess,
            fewest_slow: query.max_time_ms.map(|max| excess / (max - query.mean_time_ms).max(1.0)),
            mean_ms: query.mean_time_ms,
            stopped,
            successor,
        }
    }
}
