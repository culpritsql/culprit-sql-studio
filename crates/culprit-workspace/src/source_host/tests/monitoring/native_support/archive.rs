//! The native acceptance uses the ordinary local raw archive and its EOF verifier, never a test decoder.

use super::*;
use culprit_core::{WarehouseWindowReport, evidence::RecoveryRecords};
use culprit_evidence::analytical::catalog::LogicalCatalog;
use culprit_evidence::delivery::contract::Contract;
use culprit_evidence::delivery::mutations::Fence;
use culprit_model::limits::{OperationGuard, OperationHandle};
use culprit_model::locate_error;
use culprit_model::{error::Result, error_detail::DeliveryProblem};
use culprit_native_collector::collector::delivery::{
    object_store::{NativeRecovery, ObjectRecoveryStore, files::FileObjects},
    recovery::stage_and_commit,
};
use culprit_protocol::settings::SettingObservation;
use culprit_protocol::{DiagnosticCaptureRef, DiagnosticEvidenceRef, OutboxCaptureState, SourceWorkState};

/// So many entries of the outbox come in one answer. How many it holds is up to its own limits: each read of a case, what
/// the controller made of it, and an analysis of both.
const ENTRIES_AT_ONCE: u32 = 32;
const MAX_ARCHIVE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_ARCHIVE_ROWS: usize = 10_000;
const ARCHIVE_TIMEOUT: Duration = Duration::from_secs(30);

pub(in crate::source_host::tests::monitoring) struct NativeArchive {
    store: ObjectRecoveryStore,
    objects: Arc<FileObjects>,
    owner: Fence,
    contract: Contract,
    head: Option<String>,
    _guard: OperationGuard,
    operation: OperationHandle,
    /// Refusals that the fixture observed on this connection before reading the archive.
    refused: Vec<(String, TelemetryCollection)>,
    bytes: u64,
    rows: usize,
}
#[derive(Clone)]
pub(in crate::source_host::tests::monitoring) struct RetainedRevision {
    pub reference: DiagnosticEvidenceRef,
    pub revision: Box<DiagnosticRevision>,
}
pub(in crate::source_host::tests::monitoring) struct ArchivedCapture {
    pub original: DiagnosticCaptureRef,
    pub source: Box<CollectionDescription>,
    pub revisions: Vec<RetainedRevision>,
    pub incidents: Vec<DerivedIncident>,
    pub findings: Vec<DerivedFinding>,
    pub changes: Vec<DerivedChange>,
    pub settings: Vec<SettingObservation>,
}
impl NativeArchive {
    pub async fn create(directory: &Path, cancellation: &CancellationToken) -> Result<Box<Self>> {
        case::require_active(cancellation)?;
        let guard = OperationGuard::new(ARCHIVE_TIMEOUT)?;
        let operation = guard.handle();
        let schema = LogicalCatalog::new()?;
        let contract = Contract::new(
            "owned-native-automatic".into(),
            "owned-native".into(),
            "file:owned-native-proof".into(),
            schema.digest().into(),
        )?;
        let objects = FileObjects::at(&directory.join("raw-evidence"));
        let store = ObjectRecoveryStore::create(NativeRecovery::fixture(), objects.clone(), contract.clone()).await?;
        operation.check()?;
        case::require_active(cancellation)?;
        let owner = case::admitted(cancellation, store.acquire()).await?;
        Ok(Box::new(Self {
            store,
            objects,
            owner,
            contract,
            head: None,
            _guard: guard,
            operation,
            refused: Vec::new(),
            bytes: 0,
            rows: 0,
        }))
    }
    pub fn expect_refusal(&mut self, connection: &str, collection: TelemetryCollection) {
        self.refused.push((connection.into(), collection));
    }

    pub async fn ready(&self, outbox: &Outbox, cancellation: &CancellationToken) -> Result<Vec<OutboxEntry>> {
        ready_after_refusals(outbox, cancellation, self.refused.clone(), ENTRIES_AT_ONCE).await
    }

    /// Every page about the last hour of this connection, in order, as the product reads them.
    pub async fn told_about(&self, connection: &str) -> Vec<WarehouseWindowReport> {
        product_read::told_about(&product_read::reader(&self.store, self.objects.clone()).await, connection, 1).await
    }
    pub fn operation(&self) -> OperationHandle {
        self.operation.clone()
    }
    fn check(&self, cancellation: &CancellationToken) -> Result<()> {
        case::require_active(cancellation)?;
        self.operation.check()
    }
    pub async fn capture(
        &mut self,
        outbox: &Outbox,
        entry: &OutboxEntry,
        cancellation: &CancellationToken,
    ) -> Result<ArchivedCapture> {
        self.check(cancellation)?;
        let capture = &entry.capture;
        if entry.state != OutboxCaptureState::Ready || entry.source_work != SourceWorkState::Quiescent {
            return Err(DeliveryProblem::Integrity.error());
        }
        // Ready charge bounds the ordinary prepare/copy/archive-read passes; this is not a native cost receipt.
        self.bytes = self
            .bytes
            .checked_add(entry.charged_bytes)
            .filter(|bytes| *bytes <= MAX_ARCHIVE_BYTES)
            .ok_or_else(|| locate_error!(DeliveryProblem::Capacity.error(), "fixture.archive.bytes"))?;
        let prepared = case::admitted(
            cancellation,
            outbox.delivery().prepare(&capture.observation_id, self.contract.clone(), vec![]),
        )
        .await?;
        self.check(cancellation)?;
        let selected_rows = prepared.manifest().batches.iter().try_fold(0_usize, |sum, batch| {
            sum.checked_add(batch.rows.len()).ok_or_else(|| DeliveryProblem::Capacity.error())
        })?;
        self.rows = self
            .rows
            .checked_add(selected_rows)
            .filter(|rows| *rows <= MAX_ARCHIVE_ROWS)
            .ok_or_else(|| locate_error!(DeliveryProblem::Capacity.error(), "fixture.archive.rows"))?;
        let committed =
            case::admitted(cancellation, stage_and_commit(&self.store, &self.owner, self.head.as_deref(), &prepared))
                .await?;
        self.head = Some(committed.manifest().range_id.clone());
        let manifest = committed.manifest();
        let original = DiagnosticCaptureRef {
            capture: manifest.capture.clone(),
            manifest_sha256: manifest.capture_manifest_sha256.clone().into(),
            source_scope_id: manifest.source.captured_range()?.scope_id,
        };
        let mut output = ArchivedCapture {
            original: original.clone(),
            source: Box::new(manifest.source.clone()),
            revisions: vec![],
            incidents: vec![],
            findings: vec![],
            changes: vec![],
            settings: vec![],
        };
        for batch in &manifest.batches {
            self.check(cancellation)?;
            let mut input = case::admitted(cancellation, RecoveryRecords::open(&self.store, batch)).await?;
            let mut ordinal = 0_usize;
            while let Some(row) = case::admitted(cancellation, input.next()).await? {
                self.check(cancellation)?;
                ordinal += 1;
                batch.validate_row(&manifest.source, &manifest.capture, ordinal, &row)?;
                match &row.record {
                    TelemetryRecord::Operational(culprit_core::Observation {
                        body: culprit_core::ObservationBody::DiagnosticRevision(revision),
                        ..
                    }) => {
                        output.revisions.push(RetainedRevision {
                            reference: DiagnosticEvidenceRef::from_export(
                                &manifest.source,
                                &manifest.capture_manifest_sha256,
                                &row,
                                u32::try_from(ordinal - 1).map_err(|_| DeliveryProblem::Capacity.error())?,
                            )?,
                            revision: revision.clone(),
                        });
                    }
                    TelemetryRecord::DerivedIncident(incident) => output.incidents.push(incident.as_ref().clone()),
                    TelemetryRecord::DerivedFinding(finding) => output.findings.push(finding.as_ref().clone()),
                    TelemetryRecord::DerivedChange(change) => output.changes.push(change.as_ref().clone()),
                    TelemetryRecord::Setting(setting) => output.settings.push(setting.clone()),
                    _ => (),
                }
            }
            // No provisional prefix escapes; final None authenticates the object bytes and SHA to EOF.
            if ordinal != batch.rows.len() {
                return Err(DeliveryProblem::Integrity.error());
            }
        }
        self.check(cancellation)?;
        Ok(output)
    }
}

pub(in crate::source_host::tests::monitoring) async fn retained(
    outbox: &Outbox,
    cancellation: &CancellationToken,
) -> Result<Vec<OutboxEntry>> {
    ready_after_refusals(outbox, cancellation, Vec::new(), ENTRIES_AT_ONCE).await
}

/// A denied read leaves an unpublished entry. It must have settled, and there must be exactly one for each
/// refusal the collector reported. Only complete captures go into the archive, including during synthesis.
async fn ready_after_refusals(
    outbox: &Outbox,
    cancellation: &CancellationToken,
    mut refused: Vec<(String, TelemetryCollection)>,
    at_once: u32,
) -> Result<Vec<OutboxEntry>> {
    let (mut listed, mut after) = (Vec::new(), None::<String>);
    loop {
        case::require_active(cancellation)?;
        let status = case::admitted(cancellation, outbox.status(at_once, after.as_deref())).await?;
        listed.extend(status.entries);
        after = status.next_cursor;
        if after.is_none() {
            break;
        }
    }
    let mut entries = Vec::new();
    for entry in listed {
        if entry.source_work != SourceWorkState::Quiescent {
            return Err(DeliveryProblem::Integrity.error());
        }
        match entry.state {
            OutboxCaptureState::Ready => entries.push(entry),
            OutboxCaptureState::Incomplete if entry.problem.is_none() => {
                let matches = |(connection, collection): &(String, TelemetryCollection)| {
                    *connection == entry.connection && *collection == entry.request.collection()
                };
                let expected = refused.iter().position(matches).ok_or_else(|| DeliveryProblem::Integrity.error())?;
                refused.swap_remove(expected);
            }
            _ => return Err(DeliveryProblem::Integrity.error()),
        }
    }
    if !refused.is_empty() {
        return Err(DeliveryProblem::Integrity.error());
    }
    let mut positioned = entries
        .into_iter()
        .map(|entry| {
            let revision = entry.capture.revision.as_ref().ok_or_else(|| DeliveryProblem::Integrity.error())?;
            let position = (
                revision.owner_epoch.parse::<u64>().map_err(|_| DeliveryProblem::Integrity.error())?,
                revision.sequence.parse::<u64>().map_err(|_| DeliveryProblem::Integrity.error())?,
            );
            Ok((position, entry))
        })
        .collect::<Result<Vec<_>>>()?;
    positioned.sort_by_key(|(position, _)| *position);
    Ok(positioned.into_iter().map(|(_, entry)| entry).collect())
}

#[cfg(test)]
mod tests {
    use culprit_protocol::DiagnosticLifecycle;

    use super::*;
    use culprit_native_collector::collector::analytical::test_support::LocalCaptureFixture;

    #[tokio::test]
    async fn local_archive_uses_canonical_eof_and_keeps_the_resolved_revision_outside_active_state() {
        let fixture = LocalCaptureFixture::diagnostic_history(true).await;
        let directory = tempfile::tempdir().unwrap();
        let cancellation = CancellationToken::new();
        let outbox = fixture.outbox.as_ref().unwrap();
        let mut archive = NativeArchive::create(directory.path(), &cancellation).await.unwrap();
        let entries = retained(outbox, &cancellation).await.unwrap();
        // An outbox with more entries than one answer has room for loses none of them.
        let one_by_one = ready_after_refusals(outbox, &cancellation, Vec::new(), 1).await.unwrap();
        assert!(entries.len() > 1);
        assert_eq!(
            one_by_one.iter().map(|entry| &entry.capture).collect::<Vec<_>>(),
            entries.iter().map(|entry| &entry.capture).collect::<Vec<_>>()
        );
        let mut captured = Vec::with_capacity(entries.len());
        for entry in &entries {
            captured.push(archive.capture(outbox, entry, &cancellation).await.unwrap());
        }
        let recorded = captured.iter().find(|recorded| recorded.original.capture == fixture.manifest.capture).unwrap();
        assert_eq!(recorded.original.capture, fixture.manifest.capture);
        assert_eq!(recorded.revisions.len(), 1);
        let episode = &recorded.revisions[0].revision.episode;
        assert_eq!(episode.lifecycle, DiagnosticLifecycle::Resolved);
        assert!(!episode.retained_in_checkpoint());
        assert!(captured.iter().all(|capture| capture.incidents.is_empty()));
        let revisions = captured.iter().flat_map(|capture| capture.revisions.iter().cloned()).collect::<Vec<_>>();
        let history = super::super::history::for_episode(&revisions, &episode.id, &episode.first).unwrap();
        assert_eq!(history.first.revision.get(), 1);
        assert_eq!(history.latest.revision.get(), 2);
        assert_eq!(history.references.len(), 2);
        assert_eq!(*history.latest, *episode);
        assert_eq!(history.first.first, history.latest.first);
        let original = captured.iter().find(|capture| capture.original == episode.first.capture_ref()).unwrap();
        assert!(matches!(&original.source.observation, SourceObservation::Activity { header: None, scope: None, .. }));
        let proof = episode.recovery.as_ref().unwrap();
        let recovery = captured.iter().find(|capture| &capture.original == proof.capture()).unwrap();
        assert!(episode.matches_recovery_header(proof, &recovery.source, &recovery.original, None));
        let SourceObservation::Activity { snapshot: frame, header: None, scope: None } = &recovery.source.observation
        else {
            panic!()
        };
        assert_eq!(frame.observations, 0);
        assert!(frame.coverage.complete_scope);
        assert!(directory.path().join("raw-evidence").is_dir());
    }
    #[tokio::test]
    async fn cancelled_local_archive_admission_creates_no_storage_or_source_work() {
        let directory = tempfile::tempdir().unwrap();
        let cancellation = CancellationToken::new();
        cancellation.cancel();
        assert!(NativeArchive::create(directory.path(), &cancellation).await.is_err());
        assert!(!directory.path().join("raw-evidence").exists());
    }
}
