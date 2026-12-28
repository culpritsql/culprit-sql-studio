//! What a statement read from the machines that keep its data, in the one form that a saved row has room for.
#[cfg(engine_owns = "remote_reads")]
pub(crate) use culprit_knowledge_roster::RemoteReads;
use culprit_model::EngineId;
#[cfg(not(engine_owns = "remote_reads"))]
pub(crate) use culprit_model::workload::NoRemoteReads as RemoteReads;
use culprit_protocol::{
    QueryHistoryDescription,
    own_remote_reads::{self, OwnRemoteReads},
    redact::SharingGap,
};

pub type RemoteReadStatistics = <RemoteReads as OwnRemoteReads>::Statistics;
pub(crate) type RemoteReadSummary = <RemoteReads as OwnRemoteReads>::Summary;
pub(crate) type RequestPageReport = <RemoteReads as OwnRemoteReads>::RequestExplanation;

pub(crate) fn explain_request(engine: &EngineId, pages: &str) -> culprit_model::Result<RequestPageReport> {
    own_remote_reads::explain_request::<RemoteReads>(engine, pages)
}

pub(crate) fn admits_history(engine: &EngineId, history: &QueryHistoryDescription) -> bool {
    own_remote_reads::admits_history::<RemoteReads>(engine, history)
}

pub(crate) fn admits_row(
    engine: &EngineId,
    row: &crate::telemetry::RuntimeMeasurement,
    history: Option<&QueryHistoryDescription>,
) -> bool {
    own_remote_reads::admits_row::<RemoteReads>(engine, row, history)
}

pub(crate) fn share(engine: &EngineId, summary: &mut RemoteReadSummary) -> Result<(), SharingGap> {
    own_remote_reads::share::<RemoteReads>(engine, summary)
}
