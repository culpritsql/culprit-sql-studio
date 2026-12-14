//! Bind the owner's section preparation to the concrete retained report.

use crate::NativeDetail;
use crate::analysis::pipeline::operational_reports::Step;

use culprit_mysql_knowledge::operational_sections as slot;

pub(in crate::analysis::pipeline) const STEPS: &[Step] = &[
    slot::SESSION_MEMORY.bind(|report| {
        report.project(|snapshot, _| super::explained_session_memory(snapshot), NativeDetail::SessionMemory)
    }),
    slot::GROUP_REPLICATION.bind(|report| {
        if let Some(reports) = super::group_replication::explain(report.snapshot) {
            report.retained(NativeDetail::GroupReplication(reports));
        }
    }),
    slot::GALERA.bind(|report| {
        if let Some(reports) = super::galera::explain(report.snapshot) {
            report.retained(NativeDetail::Galera(reports));
        }
    }),
];
