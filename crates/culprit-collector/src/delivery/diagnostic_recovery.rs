//! Diagnostic recovery retains the entire working set and exact original receipt references, not one latest episode.
use super::recovery::RecoveryStore;
use culprit_core::evidence::CommittedRange;
use culprit_core::evidence::RangeManifest;
use culprit_core::evidence::RecoveryRecords;
use culprit_core::telemetry::*;
use culprit_evidence::delivery::evidence::range_id_for;
use culprit_evidence::delivery::recovery::RecoveryRead;
use culprit_model::Result;
use culprit_model::locate_error;
use std::collections::{BTreeMap, BTreeSet};
mod originals;
mod replication_pressure;
mod source_reads;
mod staged;
use culprit_evidence::delivery::{
    heads::{DiagnosticHead, capture_reference},
    originals::{OriginalHistoryPointer, validate_original_group_keys},
};
pub(crate) use originals::authenticate_original_capture;
pub use originals::authenticate_original_history;
pub(super) use staged::validate_staged;
mod task_holders;

const MAX_DIAGNOSTIC_RECOVERY_BYTES: u64 = 16 * 1024 * 1024;
pub struct RecoveredDiagnosticInput {
    range: CommittedRange,
    rows: Vec<(u32, ExportedRecord)>,
}
/// One exact immutable row authenticated by the recovery manifest and bounded payload reader.
/// Loading it never installs or acknowledges a diagnostic input obligation.
pub struct RecoveredDiagnosticEvidence {
    range: CommittedRange,
    record: ExportedRecord,
    cached_rows: Option<Vec<(u32, ExportedRecord)>>,
}
impl RecoveredDiagnosticEvidence {
    pub fn source(&self) -> &CollectionDescription {
        &self.range.manifest().source
    }
    pub fn record(&self) -> &ExportedRecord {
        &self.record
    }
    pub(crate) fn manifest_digest(&self) -> &str {
        self.range.manifest_digest()
    }
    pub fn into_parts(self) -> (CollectionDescription, ExportedRecord) {
        (self.range.manifest().source.clone(), self.record)
    }
    pub(crate) fn can_cache(&self) -> bool {
        self.cached_rows.is_some()
    }
    pub(crate) fn into_cached_input(self) -> Result<RecoveredDiagnosticInput> {
        Ok(RecoveredDiagnosticInput {
            range: self.range,
            rows: self.cached_rows.ok_or_else(|| locate_error!(invalid()))?,
        })
    }
}

/// Resolve an artifact by exact receipt, including operational qualification evidence outside the work queue.
pub async fn load_diagnostic_evidence(
    store: &dyn RecoveryRead<NativeRange>,
    reference: &DiagnosticEvidenceRef,
) -> Result<RecoveredDiagnosticEvidence> {
    if !reference.is_valid() {
        return Err(locate_error!(invalid(), "delivery.diagnostic_recovery.evidence.reference_valid"));
    }
    let advertised = store.capture_manifest(&reference.capture).await?;
    verify_reference(&advertised, reference)?;
    let advertised_digest = advertised.digest()?;
    let range = culprit_evidence::delivery::recovery::reopen(store, &advertised.range_id).await?;
    if range.manifest_digest() != advertised_digest || capture_reference(range.manifest())? != reference.capture_ref() {
        return Err(locate_error!(invalid(), "delivery.diagnostic_recovery.evidence.reopened_capture_matches"));
    }
    let cacheable =
        crate::outbox::evidence_cache_source(&range.manifest().source, range.manifest().investigation.as_ref())?;
    let focus =
        crate::outbox::source_read_result_focus(&range.manifest().source, range.manifest().investigation.as_ref())?;
    let (rows, _) = read_positions(store, range.manifest(), (!cacheable).then_some(reference.stream), focus).await?;
    // A validated range has one batch per stream. EOF authenticates the entire selected batch before its
    // exact receipt position is returned, including when the requested row occurs near the start.
    let record = rows
        .iter()
        .find(|(ordinal, row)| row.batch_id == reference.batch_id && *ordinal == reference.row_ordinal)
        .map(|(_, row)| row.clone())
        .ok_or_else(|| locate_error!(invalid(), "delivery.diagnostic_recovery.evidence.receipt_position_present"))?;
    let candidate = DiagnosticEvidenceRef::from_export(
        &range.manifest().source,
        &reference.manifest_sha256,
        &record,
        reference.row_ordinal,
    )?;
    if candidate != *reference {
        return Err(locate_error!(invalid(), "delivery.diagnostic_recovery.evidence.exported_row_matches_reference"));
    }
    Ok(RecoveredDiagnosticEvidence { range, record, cached_rows: cacheable.then_some(rows) })
}
impl RecoveredDiagnosticInput {
    pub fn range(&self) -> &CommittedRange {
        &self.range
    }
    pub(crate) fn into_parts(self) -> (CommittedRange, Vec<(u32, ExportedRecord)>) {
        (self.range, self.rows)
    }
    pub(crate) fn record(&self, reference: &DiagnosticEvidenceRef) -> Result<&ExportedRecord> {
        let manifest = self.range.manifest();
        if capture_reference(manifest)? != reference.capture_ref() {
            return Err(locate_error!(invalid(), "delivery.diagnostic_recovery.input_row.capture_matches_reference"));
        }
        verify_reference(manifest, reference)?;
        let row = self
            .rows
            .iter()
            .find(|(ordinal, row)| *ordinal == reference.row_ordinal && row.batch_id == reference.batch_id)
            .map(|(_, row)| row)
            .ok_or_else(|| {
                locate_error!(invalid(), "delivery.diagnostic_recovery.input_row.receipt_position_present")
            })?;
        let observed = DiagnosticEvidenceRef::from_export(
            &manifest.source,
            &manifest.capture_manifest_sha256,
            row,
            reference.row_ordinal,
        )?;
        if observed != *reference {
            return Err(locate_error!(
                invalid(),
                "delivery.diagnostic_recovery.input_row.exported_row_matches_reference"
            ));
        }
        Ok(row)
    }
}
pub struct RecoveredDiagnosticCheckpoint {
    range: CommittedRange,
    checkpoint: DiagnosticCheckpoint,
}
impl RecoveredDiagnosticCheckpoint {
    pub fn range(&self) -> &CommittedRange {
        &self.range
    }
    pub fn checkpoint(&self) -> &DiagnosticCheckpoint {
        &self.checkpoint
    }
    pub(crate) fn into_parts(self) -> (CommittedRange, DiagnosticCheckpoint) {
        (self.range, self.checkpoint)
    }
}
pub(super) fn validate_pending_input(
    manifest: &RangeManifest,
    input: &DiagnosticCaptureRef,
    controller_version: u32,
) -> Result<()> {
    if controller_version != DIAGNOSTIC_CONTROLLER_VERSION {
        return Err(locate_error!(DeliveryProblem::UnsupportedSchema.error()));
    }
    if capture_reference(manifest)? != *input
        || !crate::outbox::diagnostic_manifest_eligible(
            &manifest.source,
            manifest.investigation.as_ref(),
            &manifest.reference_coverage,
        )?
    {
        return Err(locate_error!(invalid()));
    }
    Ok(())
}
pub async fn load_diagnostic_input(
    store: &dyn RecoveryRead<NativeRange>,
    range_id: &str,
) -> Result<RecoveredDiagnosticInput> {
    let range = culprit_evidence::delivery::recovery::reopen(store, range_id).await?;
    if !crate::outbox::diagnostic_manifest_eligible(
        &range.manifest().source,
        range.manifest().investigation.as_ref(),
        &range.manifest().reference_coverage,
    )? {
        return Err(locate_error!(invalid(), "delivery.diagnostic_recovery.input.manifest_eligible"));
    }
    if matches!(
        range.manifest().source.observation,
        SourceObservation::Snapshot { header: Some(SnapshotCaptureHeader::SourceRead(_)), scope: Some(_), .. }
    ) {
        let intent = range
            .manifest()
            .investigation
            .as_ref()
            .ok_or_else(|| locate_error!(invalid(), "delivery.diagnostic_recovery.input.source_read_lineage_present"))?
            .intent_for_source(&range.manifest().source)?;
        source_reads::authenticate(store, &intent).await?;
        // A control input attests the committed capture pointer. It neither loads nor interprets history rows.
        if !crate::outbox::source_read_retains_rows(&range.manifest().source, range.manifest().investigation.as_ref())?
        {
            return Ok(RecoveredDiagnosticInput { range, rows: vec![] });
        }
    }
    let rows = input_body(store, range.manifest()).await?;
    Ok(RecoveredDiagnosticInput { range, rows })
}

async fn input_body(
    store: &dyn RecoveryRead<NativeRange>,
    manifest: &RangeManifest,
) -> Result<Vec<(u32, ExportedRecord)>> {
    let focus = crate::outbox::source_read_result_focus(&manifest.source, manifest.investigation.as_ref())?;
    let (rows, references) = read_positions(store, manifest, None, focus).await?;
    if !references.coverage(true, Some(&manifest.source)).complete {
        return Err(locate_error!(invalid(), "delivery.diagnostic_recovery.input.reference_coverage_complete"));
    }
    Ok(rows)
}
pub async fn load_diagnostic_checkpoint(
    store: &dyn RecoveryRead<NativeRange>,
    head: &DiagnosticHead,
) -> Result<RecoveredDiagnosticCheckpoint> {
    head.validate()?;
    let range = culprit_evidence::delivery::recovery::reopen(store, &head.range_id).await?;
    if range.manifest_digest() != head.manifest_digest || capture_reference(range.manifest())? != head.capture {
        return Err(locate_error!(invalid()));
    }
    let checkpoint = read_checkpoint(store, range.manifest()).await?;
    if checkpoint.key()? != head.controller_key
        || checkpoint.input != head.parent
        || culprit_protocol::CollectionTarget::from(checkpoint.target.clone()) != head.target
        || checkpoint.controller_version != head.controller_version
    {
        return Err(locate_error!(invalid()));
    }
    Ok(RecoveredDiagnosticCheckpoint { range, checkpoint })
}

fn native_intent(manifest: &RangeManifest) -> Result<Option<DiagnosticInvestigationIntent>> {
    let Some(owner) = &manifest.investigation else { return Ok(None) };
    owner
        .intent_for_source(&manifest.source)
        .map(Some)
        .map_err(|_| locate_error!(invalid(), "delivery.diagnostic_recovery.intent.lineage_matches_source"))
}

fn input_rows(input: &RecoveredDiagnosticInput) -> Result<Vec<(DiagnosticEvidenceRef, &ExportedRecord)>> {
    let manifest = input.range().manifest();
    input
        .rows
        .iter()
        .map(|(ordinal, row)| {
            let reference =
                DiagnosticEvidenceRef::from_export(&manifest.source, &manifest.capture_manifest_sha256, row, *ordinal)?;
            Ok((reference, row))
        })
        .collect()
}

async fn original_source_evidence<'a>(
    store: &dyn RecoveryRead<NativeRange>,
    manifest: &RangeManifest,
    originals: &'a mut BTreeMap<String, DiagnosticOriginalEvidence>,
) -> Result<&'a DiagnosticOriginalEvidence> {
    if !originals.contains_key(&manifest.range_id) {
        if originals.len() >= MAX_DIAGNOSTIC_EPISODES {
            return Err(locate_error!(DeliveryProblem::Capacity.error()));
        }
        let input = load_diagnostic_input(store, &manifest.range_id).await?;
        if input.range().manifest_digest() != manifest.digest()? {
            return Err(locate_error!(
                invalid(),
                "delivery.diagnostic_recovery.original_source.manifest_digest_matches"
            ));
        }
        let rows = input_rows(&input)?;
        let originals_rows = rows
            .iter()
            .map(|(reference, row)| DiagnosticOriginalRow { reference, record: &row.record })
            .collect::<Vec<_>>();
        let evidence =
            DiagnosticOriginalEvidence::new(&manifest.source, &capture_reference(manifest)?, &originals_rows)?;
        originals.insert(manifest.range_id.clone(), evidence);
    }
    originals
        .get(&manifest.range_id)
        .ok_or_else(|| locate_error!(invalid(), "delivery.diagnostic_recovery.original_source.cached_evidence_present"))
}

async fn original_participant_id(
    store: &dyn RecoveryRead<NativeRange>,
    manifest: &RangeManifest,
    reference: &DiagnosticEvidenceRef,
    originals: &mut BTreeMap<String, DiagnosticOriginalEvidence>,
) -> Result<String> {
    let parent = reference.capture_ref();
    let id = range_id_for(&manifest.contract, &parent.capture)?;
    if !originals.contains_key(&id) {
        let captured = store.load(&id).await?;
        if capture_reference(&captured)? != parent {
            return Err(locate_error!(
                invalid(),
                "delivery.diagnostic_recovery.original_participant.capture_matches_reference"
            ));
        }
        original_source_evidence(store, &captured, originals).await?;
    }
    Ok(id)
}

async fn authenticate_report_participants(
    store: &dyn RecoveryRead<NativeRange>,
    manifest: &RangeManifest,
    episode: &DiagnosticEpisode,
    originals: &mut BTreeMap<String, DiagnosticOriginalEvidence>,
) -> Result<()> {
    let report = episode
        .report
        .as_ref()
        .ok_or_else(|| locate_error!(invalid(), "delivery.diagnostic_recovery.participant.report_present"))?;
    if matches!(report, DiagnosticReport::OriginalObservation { .. }) {
        if let Some(trigger) = episode.signal.replication_pressure() {
            replication_pressure::authenticate_opening(store, manifest, trigger, originals).await?;
        }
        if let Some(interval) = episode.signal.counter_interval() {
            let baseline = match interval.baseline() {
                Some(reference) => Some(original_participant_id(store, manifest, reference, originals).await?),
                None => None,
            };
            let earlier = original_participant_id(store, manifest, interval.before(), originals).await?;
            let later = original_participant_id(store, manifest, interval.after(), originals).await?;
            let later = originals.get(&later).ok_or_else(|| {
                locate_error!(invalid(), "delivery.diagnostic_recovery.counter_interval.later_original_present")
            })?;
            let earlier = originals.get(&earlier).ok_or_else(|| {
                locate_error!(invalid(), "delivery.diagnostic_recovery.counter_interval.earlier_original_present")
            })?;
            let baseline = baseline
                .as_ref()
                .map(|id| {
                    originals.get(id).ok_or_else(|| {
                        locate_error!(
                            invalid(),
                            "delivery.diagnostic_recovery.counter_interval.baseline_original_present"
                        )
                    })
                })
                .transpose()?;
            if !interval.authenticates_with_baseline(baseline, earlier, later)? {
                return Err(locate_error!(
                    invalid(),
                    "delivery.diagnostic_recovery.counter_interval.originals_authenticate"
                ));
            }
        }
        let original = original_source_evidence(store, manifest, originals).await?;
        return original.matches_episode(episode).then_some(()).ok_or_else(|| {
            locate_error!(invalid(), "delivery.diagnostic_recovery.participant.original_matches_episode")
        });
    }
    let input = load_diagnostic_input(store, &manifest.range_id).await?;
    if input.range().manifest_digest() != manifest.digest()? {
        return Err(locate_error!(invalid(), "delivery.diagnostic_recovery.participant.manifest_digest_matches"));
    }
    let rows = input_rows(&input)?;
    let primary = rows
        .iter()
        .find(|(reference, _)| reference == report.evidence())
        .ok_or_else(|| locate_error!(invalid(), "delivery.diagnostic_recovery.participant.report_row_present"))?;
    if !report.matches_observation(episode, &manifest.source, primary.1) {
        return Err(locate_error!(invalid(), "delivery.diagnostic_recovery.participant.report_matches_observation"));
    }
    let originals = rows
        .iter()
        .map(|(reference, row)| DiagnosticOriginalRow { reference, record: &row.record })
        .collect::<Vec<_>>();
    report.verify_focused_rows(episode, &manifest.source, &originals)?;
    if let Some(required) = report.required_activity_evidence(&manifest.source, &primary.1.record)? {
        let parent =
            load_diagnostic_input(store, &range_id_for(&manifest.contract, &required.activity.capture)?).await?;
        verify_reference(parent.range().manifest(), required.activity)?;
        let rows = input_rows(&parent)?;
        let activity = activity_rows(&rows)?;
        let frame = ActivityFrameEvidence::new(&parent.range().manifest().source, &activity, true)?;
        let related = match required.related {
            Some(reference) => Some(load_diagnostic_evidence(store, reference).await?),
            None => None,
        };
        required.verify(&frame, related.as_ref().map(|evidence| (evidence.source(), &evidence.record().record)))?;
    }
    Ok(())
}

async fn authenticate_owned_report(
    store: &dyn RecoveryRead<NativeRange>,
    manifest: &RangeManifest,
    episode: &DiagnosticEpisode,
    authenticated: &mut BTreeSet<String>,
) -> Result<DiagnosticInvestigationIntent> {
    let report = episode
        .report
        .as_ref()
        .ok_or_else(|| locate_error!(invalid(), "delivery.diagnostic_recovery.owned_report.report_present"))?;
    let recovered = load_diagnostic_evidence(store, report.evidence()).await?;
    if recovered.manifest_digest() != manifest.digest()? {
        return Err(locate_error!(invalid(), "delivery.diagnostic_recovery.owned_report.manifest_digest_matches"));
    }
    let intent = native_intent(manifest)?
        .ok_or_else(|| locate_error!(invalid(), "delivery.diagnostic_recovery.owned_report.intent_present"))?;
    if !intent.matches_episode(episode) || !report.matches_observation(episode, recovered.source(), recovered.record())
    {
        return Err(locate_error!(invalid(), "delivery.diagnostic_recovery.owned_report.intent_and_observation_match"));
    }
    authenticate_investigation_intent(store, &manifest.contract, &intent, authenticated).await?;
    Ok(intent)
}

fn authorize_shared_owner(
    authorized: &mut BTreeMap<String, BTreeSet<String>>,
    intent: &DiagnosticInvestigationIntent,
) -> Result<()> {
    if let DiagnosticExecutionBinding::Shared { owner } = &intent.execution {
        authorized.entry(intent.episode_id.clone()).or_default().insert(owner.key()?);
    }
    Ok(())
}

async fn authenticate_investigation_intent(
    store: &dyn RecoveryRead<NativeRange>,
    contract: &culprit_evidence::delivery::contract::Contract,
    intent: &DiagnosticInvestigationIntent,
    authenticated: &mut BTreeSet<String>,
) -> Result<()> {
    let native = mssql::RecoveryFocus::from_intent(intent);
    let shared = match &intent.execution {
        DiagnosticExecutionBinding::Shared { owner } => Some(owner.as_ref()),
        _ => None,
    };
    let recorded = matches!(intent.focus, DiagnosticFocus::RecordedExecution { .. });
    let source_read = matches!(intent.focus, DiagnosticFocus::SourceRead { .. });
    if native.is_none() && shared.is_none() && !source_read && !recorded {
        return Ok(());
    }
    let key = intent.key()?;
    if authenticated.contains(&key) {
        return Ok(());
    }
    if authenticated.len() >= MAX_DIAGNOSTIC_EPISODES {
        return Err(locate_error!(DeliveryProblem::Capacity.error()));
    }
    if recorded {
        let original = load_diagnostic_evidence(store, intent.focus.parent()).await?;
        if !intent.matches_parent_record(original.source(), original.record()) {
            return Err(locate_error!(invalid(), "delivery.diagnostic_recovery.intent.recorded_parent_matches"));
        }
    }
    if source_read {
        source_reads::authenticate(store, intent).await?;
    }
    if let Some(native) = native {
        native.authenticate(store, contract, intent).await?;
    }
    if let Some(owner) = shared {
        let parent = load_diagnostic_evidence(store, intent.focus.parent()).await?;
        if !intent.matches_parent_record(parent.source(), parent.record()) {
            return Err(locate_error!(invalid(), "delivery.diagnostic_recovery.intent.shared_parent_matches"));
        }
        let recovered_owner = load_diagnostic_evidence(store, owner).await?;
        if !intent.matches_shared_owner(recovered_owner.source(), recovered_owner.record()) {
            return Err(locate_error!(invalid(), "delivery.diagnostic_recovery.intent.shared_owner_matches"));
        }
    }
    authenticated.insert(key);
    Ok(())
}

async fn authenticate_page_writer_focus(
    store: &dyn RecoveryRead<NativeRange>,
    contract: &culprit_evidence::delivery::contract::Contract,
    focus: &PageWaitWriterFocus,
) -> Result<Vec<DiagnosticEvidenceRef>> {
    let original = focus.waiter.participant();
    let parent = load_diagnostic_input(store, &range_id_for(contract, &original.parent.capture)?).await?;
    verify_reference(parent.range().manifest(), &original.parent)?;
    let rows = input_rows(&parent)?;
    let activity = activity_rows(&rows)?;
    let frame = ActivityFrameEvidence::new(&parent.range().manifest().source, &activity, true)?;
    let page = load_diagnostic_evidence(store, &focus.page).await?;
    focus.blocking_contexts_from_originals(page.source(), &page.record().record, &frame)
}

fn activity_rows<'a>(rows: &'a [(DiagnosticEvidenceRef, &'a ExportedRecord)]) -> Result<Vec<ActivityFrameRow<'a>>> {
    rows.iter()
        .map(|(reference, row)| match &row.record {
            TelemetryRecord::Activity(observation) => Ok(ActivityFrameRow { observation, reference: Some(reference) }),
            _ => Err(locate_error!(invalid(), "delivery.diagnostic_recovery.activity_rows.record_type")),
        })
        .collect()
}
/// Checks the original committed manifest attestation and exact row position without opening raw payloads.
pub fn verify_reference(manifest: &RangeManifest, reference: &DiagnosticEvidenceRef) -> Result<()> {
    manifest.validate()?;
    if !reference.is_valid() || capture_reference(manifest)? != reference.capture_ref() {
        return Err(locate_error!(invalid(), "delivery.diagnostic_recovery.reference.valid_for_capture"));
    }
    let batch = manifest
        .batches
        .iter()
        .find(|batch| batch.stream == reference.stream && batch.batch_id == reference.batch_id)
        .ok_or_else(|| locate_error!(invalid(), "delivery.diagnostic_recovery.reference.batch_present"))?;
    let receipt = batch
        .rows
        .get(reference.row_ordinal as usize)
        .ok_or_else(|| locate_error!(invalid(), "delivery.diagnostic_recovery.reference.row_ordinal_present"))?;
    if receipt.record_id.as_ref() != Some(&reference.record_id)
        || receipt.key.row_ordinal.checked_sub(1) != Some(reference.row_ordinal)
        || receipt.payload_digest != reference.payload_sha256
        || receipt.key.representation_version != reference.representation_version
        || receipt.native_key != reference.native_key
    {
        return Err(locate_error!(invalid(), "delivery.diagnostic_recovery.reference.receipt_matches"));
    }
    Ok(())
}
async fn read_checkpoint(
    store: &dyn RecoveryRead<NativeRange>,
    manifest: &RangeManifest,
) -> Result<DiagnosticCheckpoint> {
    let SourceObservation::Diagnostics(description) = &manifest.source.observation else {
        return Err(locate_error!(invalid()));
    };
    let rows = read_rows(store, manifest, Some(TelemetryStream::DiagnosticCheckpoints)).await?;
    if rows.len() != description.checkpoint_records as usize {
        return Err(locate_error!(invalid()));
    }
    let parts = rows
        .into_iter()
        .map(|row| match row.record {
            TelemetryRecord::DiagnosticCheckpoint(part) => Ok(part),
            _ => Err(locate_error!(invalid())),
        })
        .collect::<Result<Vec<_>>>()?;
    let checkpoint = DiagnosticCheckpointPart::assemble(parts)?;
    if checkpoint.target != manifest.source.target
        || checkpoint.input != description.parent
        || checkpoint.controller_version != description.controller_version
    {
        return Err(locate_error!(invalid()));
    }
    Ok(checkpoint)
}
async fn read_rows(
    store: &dyn RecoveryRead<NativeRange>,
    manifest: &RangeManifest,
    only: Option<TelemetryStream>,
) -> Result<Vec<ExportedRecord>> {
    let (rows, _) = read_positions(store, manifest, only, None).await?;
    Ok(rows.into_iter().map(|(_, row)| row).collect())
}

/// Selection changes retained memory only. The same paid stream still verifies all original bytes, rows,
/// source references and EOF before any selected native position becomes usable.
async fn read_positions(
    store: &dyn RecoveryRead<NativeRange>,
    manifest: &RangeManifest,
    only: Option<TelemetryStream>,
    focus: Option<&SourceReadFocus>,
) -> Result<(Vec<(u32, ExportedRecord)>, culprit_core::telemetry::ObservationReferences)> {
    let batches =
        manifest.batches.iter().filter(|batch| only.is_none_or(|stream| stream == batch.stream)).collect::<Vec<_>>();
    if batches.iter().map(|batch| batch.bytes).sum::<u64>() > MAX_DIAGNOSTIC_RECOVERY_BYTES
        || batches.iter().map(|batch| batch.rows.len()).sum::<usize>() > MAX_DIAGNOSTIC_EPISODES * 2
    {
        return Err(locate_error!(DeliveryProblem::Capacity.error()));
    }
    let mut output = vec![];
    let mut references = culprit_core::telemetry::ObservationReferences::default();
    for batch in batches {
        let mut records = RecoveryRecords::open(store, batch).await?;
        let mut ordinal = 0;
        while let Some(row) = records.next().await? {
            batch.validate_row(&manifest.source, &manifest.capture, ordinal + 1, &row)?;
            references.record(&row.record);
            if focus.is_none_or(|focus| focus.retains_result_record(&row.record)) {
                output.push((
                    u32::try_from(ordinal)
                        .map_err(|_| locate_error!(invalid(), "delivery.diagnostic_recovery.positions.ordinal_fits"))?,
                    row,
                ));
            }
            ordinal += 1;
        }
        if ordinal != batch.rows.len() {
            return Err(locate_error!(invalid(), "delivery.diagnostic_recovery.positions.row_count_matches"));
        }
    }
    Ok((output, references))
}

fn invalid() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}

#[cfg(test)]
mod tests;

mod mssql;
