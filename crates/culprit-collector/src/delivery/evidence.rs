//! Local sealed-file preparation; the shared crate owns immutable manifest and receipt semantics.
use crate::failure::{io_failure, io_failure_at};
use culprit_evidence::delivery::range::{PartialCapture, RangeDomain, RangeManifest as TypedRangeManifest};
use culprit_evidence::delivery::recovery::PayloadObject;
use culprit_evidence::delivery::{contract::*, evidence::*};
use culprit_model::Result;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use culprit_model::plan::digest;
use culprit_protocol::{
    CaptureFileDomain, CaptureFileManifest, CollectionStatus, EXPORT_FORMAT_VERSION, ExportedRecord,
    ManifestInvestigation, RetainedRecord, SavedInvestigation,
};
use serde::de::DeserializeOwned;
use std::{
    io::{BufRead, BufReader, Read},
    path::{Path, PathBuf},
    sync::Arc,
};
/// Created only from a ready outbox capture which has passed the journal's artifact audit.
pub struct PreparedRange<D: RangeDomain> {
    pub(crate) manifest: Arc<TypedRangeManifest<D>>,
    pub(crate) directory: PathBuf,
}
impl<D: RangeDomain> PreparedRange<D> {
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn for_fixture(manifest: TypedRangeManifest<D>, directory: PathBuf) -> Self {
        Self { manifest: Arc::new(manifest), directory }
    }

    pub fn directory(&self) -> &Path {
        &self.directory
    }

    pub fn manifest(&self) -> &TypedRangeManifest<D> {
        &self.manifest
    }
    pub fn from_validated<F>(
        directory: &Path,
        manifest: &CaptureFileManifest<F>,
        contract: Contract,
        mut advances: Vec<StreamAdvance>,
    ) -> Result<Self>
    where
        F: CaptureFileDomain<Description = D::Source, Investigation = D::Investigation, ReadMetrics = D::ReadMetrics>,
        D::Source: culprit_model::EngineOwners<culprit_model::EngineId>,
        F::Request: DeserializeOwned,
        F::Investigation: ManifestInvestigation<F::Request, F::Description> + SavedInvestigation<F::Request>,
    {
        contract.validate()?;
        if manifest.format_version != EXPORT_FORMAT_VERSION {
            return Err(locate_error!(DeliveryProblem::UnsupportedSchema.error()));
        }
        if manifest.status != CollectionStatus::Complete
            || !manifest.references.is_valid()
            || !manifest.references.integrity_complete
        {
            return Err(locate_error!(DeliveryProblem::NotReady.error()));
        }
        F::validate_request(&manifest.request).map_err(|_| locate_error!(DeliveryProblem::Integrity.error()))?;
        manifest.investigation_intent().map_err(|_| locate_error!(DeliveryProblem::Integrity.error()))?;
        let mut native_manifest_bytes = Vec::new();
        let manifest_path = directory.join("manifest.json");
        crate::durable_fs::regular_file(&manifest_path)
            .map_err(|io| io_failure_at(locate_error!(DeliveryProblem::Storage.error()), &io, &manifest_path))?
            .take(128 * 1024 + 1)
            .read_to_end(&mut native_manifest_bytes)
            .map_err(|io| io_failure(locate_error!(DeliveryProblem::Storage.error()), &io))?;
        if native_manifest_bytes.len() > 128 * 1024 {
            return Err(locate_error!(DeliveryProblem::Integrity.error()));
        }
        #[derive(serde::Deserialize)]
        struct ManifestHeader {
            format_version: u32,
        }
        let header: ManifestHeader = serde_json::from_slice(&native_manifest_bytes)
            .map_err(|_| locate_error!(DeliveryProblem::Integrity.error()))?;
        if header.format_version != EXPORT_FORMAT_VERSION {
            return Err(locate_error!(DeliveryProblem::UnsupportedSchema.error()));
        }
        let recorded = serde_json::from_slice::<crate::capture_binding::ManifestRead<CaptureFileManifest<F>>>(
            &native_manifest_bytes,
        )
        .map_err(|_| locate_error!(DeliveryProblem::Integrity.error()))?;
        if serde_json::to_value(&recorded.manifest).map_err(|_| locate_error!(DeliveryProblem::Integrity.error()))?
            != serde_json::to_value(manifest).map_err(|_| locate_error!(DeliveryProblem::Integrity.error()))?
        {
            return Err(locate_error!(DeliveryProblem::Integrity.error()));
        }
        let source = manifest.description.as_ref().ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error()))?;
        let scope = D::captured_range(source)?.scope_id;
        let mut batches = Vec::new();
        let mut total_rows = 0usize;
        for file in &manifest.files {
            let path = directory.join(&file.file);
            let mut input = BufReader::new(
                crate::durable_fs::regular_file(&path)
                    .map_err(|io| io_failure_at(locate_error!(DeliveryProblem::Storage.error()), &io, &path))?
                    .take(u64::from(file.bytes) + 1),
            );
            let mut rows = Vec::new();
            let mut line = Vec::new();
            loop {
                line.clear();
                let read = (&mut input)
                    .take(MAX_RECORD_BYTES as u64 + 1)
                    .read_until(b'\n', &mut line)
                    .map_err(|_| locate_error!(DeliveryProblem::Storage.error()))?;
                if read == 0 {
                    break;
                }
                if line.len() > MAX_RECORD_BYTES || line.last() != Some(&b'\n') {
                    return Err(locate_error!(DeliveryProblem::Integrity.error()));
                }
                let row = ExportedRecord::<F::Row>::decode_current(&line)?;
                if row.batch_id != file.batch_id || row.capture != manifest.capture || !row.record.is_valid() {
                    return Err(locate_error!(DeliveryProblem::Integrity.error()));
                }
                let ordinal =
                    u32::try_from(rows.len() + 1).map_err(|_| locate_error!(DeliveryProblem::Capacity.error()))?;
                rows.push(RowReceipt::from_export(&row, ordinal)?);
                total_rows += 1;
                if total_rows > MAX_RANGE_RECORDS {
                    return Err(locate_error!(DeliveryProblem::Capacity.error()));
                }
            }
            if rows.len() != file.rows as usize {
                return Err(locate_error!(DeliveryProblem::Integrity.error()));
            }
            let sha = file.sha256.as_deref().ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error()))?;
            batches.push(BatchManifest {
                batch_id: file.batch_id.clone(),
                stream: file.stream,
                object: PayloadObject::batch_key(file.stream, &scope, sha),
                sha256: sha.to_owned(),
                bytes: u64::from(file.bytes),
                rows,
                delivery_required: file.stream.delivery_required(),
            });
        }
        let range_id = range_id_for(&contract, &manifest.capture)?;
        if let Some(advance) = D::file_feed_advance(source)?
            && !advances.contains(&advance)
        {
            advances.push(advance);
        }
        let value = TypedRangeManifest {
            contract,
            range_id,
            capture: manifest.capture.clone(),
            capture_manifest_sha256: digest(&native_manifest_bytes),
            investigation: manifest.investigation.clone(),
            source: source.clone(),
            reference_coverage: manifest.references.clone(),
            collected_from: manifest.started_at.clone(),
            collected_until: manifest
                .finished_at
                .clone()
                .ok_or_else(|| locate_error!(DeliveryProblem::NotReady.error()))?,
            source_queries: manifest.source_queries,
            read_metrics: manifest.read_metrics.clone(),
            batches,
            advances,
            partial: None,
        };
        value.validate()?;
        Ok(Self { manifest: Arc::new(value), directory: directory.into() })
    }
    /// Adds what the failed read itself left behind to the record of its attempt.
    pub fn with_partial(mut self, partial: PartialCapture) -> Result<Self> {
        Arc::make_mut(&mut self.manifest).partial = Some(partial);
        self.manifest.validate()?;
        Ok(self)
    }
    pub fn batch_path(&self, batch: &BatchManifest) -> PathBuf {
        self.directory.join(batch.stream.file_name())
    }
    /// Every file to upload, in the manifest's order. A failed read keeps its files in its own directory, beside
    /// that of its record.
    pub(crate) fn payloads(&self) -> Vec<(PayloadObject, PathBuf)> {
        let batches = self.manifest.batches.iter().map(|batch| self.batch_path(batch));
        let partial = self.manifest.partial.iter().flat_map(|partial| {
            let directory = self.directory.with_file_name(&partial.observation_id);
            partial.files.iter().map(move |file| directory.join(&file.name))
        });
        self.manifest.payloads().zip(batches.chain(partial)).collect()
    }
}
