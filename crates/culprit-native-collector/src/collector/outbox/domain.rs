//! Only this adapter knows the concrete request, diagnostic and dataset unions.

use super::{
    artifacts::ValidatedCapture,
    repository::{self, CaptureDomain, VerifiedArtifact},
};
use culprit_collector_host::outbox::records::file_feeds;
use culprit_core::telemetry::*;
use culprit_model::Result;
use culprit_protocol::CapturedRange;

#[derive(Clone, Copy)]
pub(crate) struct NativeCaptures;

impl CaptureDomain for NativeCaptures {
    type Request = CollectionRequest;
    type Dataset = SnapshotDataset;

    fn collection(request: &CollectionRequest) -> TelemetryCollection {
        request.collection()
    }

    fn byte_budget(request: &CollectionRequest) -> u32 {
        request.budget.total_bytes
    }
}

impl VerifiedArtifact for ValidatedCapture {
    fn range(&self) -> Result<CapturedRange> {
        self.range()
    }
    fn files(&self) -> &[culprit_protocol::CollectedFile] {
        &self.manifest.files
    }
    fn manifest_sha(&self) -> &str {
        &self.manifest_sha
    }
    fn bytes(&self) -> u64 {
        self.bytes
    }
    fn is_partition_qualified(&self) -> bool {
        self.manifest.description.as_ref().is_some_and(CollectionDescription::is_partition_qualified)
    }
}

pub(super) fn accept_file_feed(tx: &repository::CaptureTx<'_>, manifest: &CollectionManifest) -> Result<()> {
    let range = manifest.description.as_ref().and_then(|source| source.observation.file_feed_range());
    file_feeds::accept(tx, &manifest.capture.observation_id, range)
}

pub(super) fn status(inventory: repository::Inventory<NativeCaptures>) -> OutboxStatus {
    OutboxStatus {
        outbox_id: inventory.outbox_id,
        limits: inventory.limits,
        captures: inventory.captures,
        ready: inventory.ready,
        quarantine_rules: inventory.quarantine_rules,
        source_debts: inventory.source_debts,
        unconfirmed_sources: inventory.unconfirmed_sources,
        unfinished: inventory.unfinished,
        connection_controls_pending: inventory.connection_controls_pending,
        charged_bytes: inventory.charged_bytes,
        entries: inventory
            .entries
            .into_iter()
            .map(|capture| OutboxEntry {
                capture: capture.identity,
                connection: capture.connection,
                request: capture.request,
                state: capture.state,
                source_work: capture.source_work,
                charged_bytes: capture.charged_bytes,
                problem: capture.problem,
                quarantine_rule: capture.quarantine_rule,
            })
            .collect(),
        next_cursor: inventory.next_cursor,
    }
}
