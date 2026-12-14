//! Bind the owner's section preparation to the concrete retained report.

use crate::NativeDetail;
use crate::analysis::pipeline::operational_reports::Step;

use culprit_mysql_knowledge::operational_sections as slot;

pub(in crate::analysis::pipeline) const STEPS: &[Step] = &[
    slot::SESSION_MEMORY.bind(|report| {
        report.project(|snapshot, _| super::explained_session_memory(snapshot), NativeDetail::SessionMemory)
    }),
    slot::GROUP_REPLICATION.bind(|report| {
        report.project(|snapshot, _| super::group_replication::explain(snapshot), NativeDetail::GroupReplication)
    }),
    slot::GALERA.bind(|report| report.project(|snapshot, _| super::galera::explain(snapshot), NativeDetail::Galera)),
];
