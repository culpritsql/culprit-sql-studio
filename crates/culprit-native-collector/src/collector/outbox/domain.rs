//! Only this adapter knows the concrete request, diagnostic and dataset unions.

use super::{
    artifacts::ValidatedCapture,
    repository::{self, CaptureDomain, VerifiedArtifact},
};
use culprit_collector_host::outbox::records::file_feeds;
use culprit_core::telemetry::*;
use culprit_model::{Result, error_detail::OutboxProblem, locate_error};
use culprit_protocol::{CapturedRange, FailedStage};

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
    fn collected_until_ms(&self) -> Result<i64> {
        let end = self.manifest.finished_at.as_deref().and_then(|end| culprit_model::parse_utc_instant(end).ok());
        end.map(|end| end.timestamp_millis()).ok_or_else(|| {
            locate_error!(super::problem(OutboxProblem::Integrity), "outbox.manifest.finished_at_readable")
        })
    }
    fn is_partition_qualified(&self) -> bool {
        self.manifest.description.as_ref().is_some_and(CollectionDescription::is_partition_qualified)
    }
}

pub(super) fn accept_file_feed(tx: &repository::CaptureTx<'_>, manifest: &CollectionManifest) -> Result<()> {
    let range = manifest.description.as_ref().and_then(|source| source.observation.file_feed_range());
    file_feeds::accept(tx, &manifest.capture.observation_id, range)
}

pub(super) fn status(
    inventory: repository::Inventory<NativeCaptures>,
    failed_work: Vec<FailedStage>,
    seen: super::service_records::SeenReads,
) -> OutboxStatus {
    OutboxStatus {
        outbox_id: inventory.outbox_id,
        limits: inventory.limits,
        captures: inventory.captures,
        ready: inventory.ready,
        unarchived: inventory.unarchived,
        oldest_unarchived_ms: inventory.oldest_unarchived_ms,
        quarantine_rules: inventory.quarantine_rules,
        source_debts: inventory.source_debts,
        unconfirmed_sources: inventory.unconfirmed_sources,
        unfinished: inventory.unfinished,
        connection_controls_pending: inventory.connection_controls_pending,
        charged_bytes: inventory.charged_bytes,
        dropped_context: inventory.dropped_context,
        failed_work,
        unread: seen.unread,
        resting_pools: seen.resting_pools,
        entries: inventory.entries.into_iter().map(entry).collect(),
        next_cursor: inventory.next_cursor,
    }
}

pub(super) fn entry(capture: repository::Capture) -> OutboxEntry {
    OutboxEntry {
        capture: capture.identity,
        connection: capture.connection,
        request: capture.request,
        state: capture.state,
        source_work: capture.source_work,
        charged_bytes: capture.charged_bytes,
        problem: capture.problem,
        quarantine_rule: capture.quarantine_rule,
        quarantined_at: capture.quarantined_at,
    }
}
