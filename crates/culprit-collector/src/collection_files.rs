//! Local observation artifacts. A manifest is incomplete until source verification and file sealing finish.
use crate::capture::CaptureAdmission;
use crate::failure::{io_failure, io_failure_at};
use crate::record_verification::RecordFileErrors;
use crate::record_verification::RecordVerification;
use crate::record_verification::{AdmittedRecords, NoObservation};
use crate::{
    capture::{CaptureResult, CaptureStop},
    durable_fs,
};
use chrono::Utc;
use culprit_core::telemetry::{
    CollectionDescription, CollectionManifest, CollectionRequest, DiagnosticInvestigationLineage, ExportedRecord,
    TelemetryRecord,
};
use culprit_evidence::collection_references::ObservationReferences;
use culprit_model::CaptureIdentity;
use culprit_model::error_detail::CollectionStop;
use culprit_model::locate_error;
use culprit_model::{Error, Result, error::ErrorDiagnostic, t};
use culprit_protocol::{
    CollectedFile, CollectionStatus, EXPORT_FORMAT_VERSION, NativeRecordIdentity, ReferenceCoverage,
};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs;
use std::fs::File;
use std::io::Write;
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;

struct OutputFile {
    handle: Option<File>,
    digest: Sha256,
    seen_rows: HashSet<NativeRecordIdentity>,
    diagnostic: Option<ErrorDiagnostic>,
}

struct EncodedPage {
    bytes: Vec<u8>,
    records: Vec<TelemetryRecord>,
}

pub(crate) const MAX_MANIFEST_BYTES: usize = 128 * 1024;

pub(crate) struct ObservationFiles {
    directory: PathBuf,
    pub(crate) manifest: CollectionManifest,
    local_saved_binding: Option<crate::outbox::saved_binding::SavedBindingSeal>,
    outputs: Vec<OutputFile>,
    source_rechecked: bool,
    owner: Option<culprit_model::ResolvedEngine>,
    admission: Arc<dyn CaptureAdmission>,
    references: ObservationReferences,
}

impl ObservationFiles {
    #[cfg(test)]
    pub(crate) fn create(
        directory: &Path,
        request: CollectionRequest,
        capture: CaptureIdentity,
        investigation: Option<DiagnosticInvestigationLineage>,
    ) -> Result<Self> {
        Self::create_bound(crate::capture::test_capture_admission(), directory, request, capture, investigation, None)
    }

    pub(crate) fn create_bound(
        admission: Arc<dyn CaptureAdmission>,
        directory: &Path,
        request: CollectionRequest,
        capture: CaptureIdentity,
        investigation: Option<DiagnosticInvestigationLineage>,
        local_saved_binding: Option<crate::outbox::saved_binding::SavedBindingSeal>,
    ) -> Result<Self> {
        if investigation.as_ref().is_some_and(|lineage| !lineage.matches_request(&request)) {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        let streams = request.collection().streams();
        let mut writer = Self {
            directory: directory.into(),
            local_saved_binding,
            manifest: CollectionManifest {
                format_version: EXPORT_FORMAT_VERSION,
                capture: capture.clone(),
                started_at: Utc::now().to_rfc3339(),
                finished_at: None,
                request,
                investigation,
                description: None,
                status: CollectionStatus::Incomplete(CollectionStop::Pending),
                source_queries: 0,
                read_metrics: None,
                directory_synced: cfg!(unix),
                files: streams
                    .iter()
                    .map(|&stream| {
                        Ok(CollectedFile {
                            batch_id: culprit_protocol::batch_id(&capture.observation_id, stream)?,
                            stream,
                            semantics: stream.semantics(),
                            file: format!("{}.part", stream.file_name()),
                            status: CollectionStatus::Incomplete(CollectionStop::Pending),
                            error_code: None,
                            rows: 0,
                            bytes: 0,
                            pages: 0,
                            sha256: None,
                        })
                    })
                    .collect::<Result<Vec<_>>>()?,
                references: ReferenceCoverage::default(),
            },
            outputs: vec![],
            source_rechecked: false,
            owner: None,
            admission,
            references: ObservationReferences::default(),
        };
        let initial_manifest = writer.manifest_bytes()?;
        durable_fs::create_directory(directory)
            .map_err(|io| io_failure_at(locate_error!(file_error()), &io, directory))?;
        writer.publish_manifest(&initial_manifest)?;
        for &stream in streams {
            let path = directory.join(format!("{}.part", stream.file_name()));
            writer.outputs.push(OutputFile {
                handle: Some(
                    durable_fs::create_file(&path)
                        .map_err(|io| io_failure_at(locate_error!(file_error()), &io, &path))?,
                ),
                digest: Sha256::new(),
                seen_rows: HashSet::new(),
                diagnostic: None,
            });
        }
        durable_fs::sync_directory(directory)
            .map_err(|io| io_failure_at(locate_error!(file_error()), &io, directory))?;
        Ok(writer)
    }
    pub(crate) fn describe(&mut self, description: CollectionDescription) -> Result<()> {
        let owner = self.check_description(&description).map_err(|mismatch| {
            Error::new(culprit_model::ErrorCode::QueryFailed, t!("collection.invalid_source"))
                .with_detail(culprit_model::ErrorDetail::CollectionStopped(CollectionStop::InvalidPage))
                .with_diagnostic_from(&mismatch)
        })?;
        self.manifest.description = Some(description);
        self.owner = Some(owner);
        self.persist()
    }

    fn check_description(&self, description: &CollectionDescription) -> Result<culprit_model::ResolvedEngine> {
        description.matches_request(&self.manifest.request)?;
        let id = self.owner.map_or_else(|| description.target.engine(), |owner| owner.id());
        culprit_model::OwnerVisitor::walk(description, &mut |owner| *owner == id).map_err(|_| {
            locate_error!(CollectionStop::InvalidPage.error(), "capture.description.owner_matches_target")
        })?;
        let owner = match self.owner {
            Some(owner) => owner,
            None => self.admission.require(&id)?,
        };
        if owner.id() != id {
            return Err(locate_error!(
                CollectionStop::InvalidPage.error(),
                "capture.description.admission_matches_owner"
            ));
        }
        self.admission.check_description(description)?;
        Ok(owner)
    }

    pub(crate) fn write_stream(&mut self, index: usize, records: &[TelemetryRecord]) -> Result<()> {
        let mut offset = 0;
        while offset < records.len() {
            self.begin_page(index).map_err(CaptureStop::into_error)?;
            let mut end = (offset + self.manifest.request.budget.page_rows as usize).min(records.len());
            loop {
                match self.write_page(index, &records[offset..end])? {
                    None => break,
                    Some(stop)
                        if matches!(stop.reason, CollectionStop::ByteLimit | CollectionStop::RowLimit)
                            && end - offset > 1 =>
                    {
                        end = offset + (end - offset) / 2;
                    }
                    Some(stop) => return Err(stop.into_error()),
                }
            }
            offset = end;
        }
        self.seal(index)
    }

    pub(crate) fn begin_page(&mut self, index: usize) -> Result<(), CaptureStop> {
        let budget = &self.manifest.request.budget;
        if matches!(self.manifest.request.selection, culprit_core::telemetry::CollectionSelection::Snapshot { .. })
            && self.manifest.files.iter().map(|file| u64::from(file.rows)).sum::<u64>()
                >= u64::from(budget.max_snapshot_rows)
        {
            return Err(CaptureStop::from_error(locate_error!(
                CollectionStop::RowLimit.error(),
                "capture.page.snapshot_row_limit"
            )));
        }
        if self.manifest.files.iter().map(|file| file.pages).sum::<u32>() >= budget.max_pages {
            return Err(CaptureStop::from_error(locate_error!(
                CollectionStop::PageLimit.error(),
                "capture.page.count_limit"
            )));
        }
        self.manifest.files[index].pages += 1;
        Ok(())
    }
    pub(crate) fn write_page(&mut self, index: usize, records: &[TelemetryRecord]) -> Result<Option<CaptureStop>> {
        let page = match self.encode_page(index, records) {
            Ok(page) => page,
            Err(reason) => return Ok(Some(reason)),
        };
        self.append_page(index, &page.records, &page.bytes)?;
        Ok(None)
    }

    fn encode_page(&self, index: usize, records: &[TelemetryRecord]) -> Result<EncodedPage, CaptureStop> {
        let budget = &self.manifest.request.budget;
        if matches!(self.manifest.request.selection, culprit_core::telemetry::CollectionSelection::Snapshot { .. })
            && self.manifest.files.iter().map(|file| u64::from(file.rows)).sum::<u64>() + records.len() as u64
                > u64::from(budget.max_snapshot_rows)
        {
            return Err(CaptureStop::from_error(locate_error!(
                CollectionStop::RowLimit.error(),
                "capture.encode.snapshot_row_limit"
            )));
        }
        if records.len() > budget.page_rows as usize {
            return Err(CaptureStop::from_error(locate_error!(
                CollectionStop::RowLimit.error(),
                "capture.encode.page_row_limit"
            )));
        }
        if !self.references.accepts_page(records) {
            return Err(CaptureStop::from_error(locate_error!(
                CollectionStop::SourceChanged.error(),
                "capture.encode.references_compatible"
            )));
        }
        let mut buffer = durable_fs::LimitedBuffer::new(budget.page_bytes as usize);
        let stream = self.manifest.files[index].stream;
        let mut page_ids = HashSet::new();
        let (source, owner) = self.manifest.description.as_ref().zip(self.owner).ok_or_else(|| {
            CaptureStop::from_error(locate_error!(CollectionStop::InvalidPage.error(), "capture.encode.source_present"))
        })?;
        let mut prepared = Vec::with_capacity(records.len());
        for record in records {
            let exported = ExportedRecord::new_in(source, &self.manifest.capture, record.clone(), owner)
                .map_err(|error| CaptureStop::with_reason(CollectionStop::InvalidPage, error))?;
            self.admission
                .check_record(source, &exported.record)
                .map_err(|error| CaptureStop::with_reason(CollectionStop::InvalidPage, error))?;
            let record = &exported.record;
            if record.stream() != stream
                || !record.is_valid()
                || !page_ids.insert(record.native_identity())
                || self.outputs[index].seen_rows.contains(&record.native_identity())
            {
                return Err(CaptureStop::from_error(locate_error!(
                    CollectionStop::InvalidPage.error(),
                    "capture.encode.record_valid_for_stream"
                )));
            }
            if serde_json::to_writer(&mut buffer, &exported).is_err() || buffer.write_all(b"\n").is_err() {
                let error = if buffer.exceeded() {
                    locate_error!(CollectionStop::ByteLimit.error(), "capture.encode.page_byte_limit")
                } else {
                    locate_error!(CollectionStop::InvalidPage.error(), "capture.encode.record_serializes")
                };
                return Err(CaptureStop::from_error(error));
            }
            prepared.push(exported.record);
        }
        let previous = self.manifest.files.iter().map(|file| u64::from(file.bytes)).sum::<u64>();
        if previous + buffer.len() as u64 > u64::from(budget.total_bytes) {
            return Err(CaptureStop::from_error(locate_error!(
                CollectionStop::ByteLimit.error(),
                "capture.encode.total_byte_limit"
            )));
        }
        Ok(EncodedPage { bytes: buffer.into_bytes(), records: prepared })
    }

    fn append_page(&mut self, index: usize, records: &[TelemetryRecord], bytes: &[u8]) -> Result<()> {
        let output = &mut self.outputs[index];
        output
            .handle
            .as_mut()
            .ok_or_else(|| locate_error!(Error::internal(t!("collection.file_closed"))))?
            .write_all(bytes)
            .map_err(|io| io_failure(locate_error!(file_error()), &io))?;
        output.digest.update(bytes);
        output.seen_rows.extend(records.iter().map(TelemetryRecord::native_identity));
        for record in records {
            self.references.record(record);
        }
        let file = &mut self.manifest.files[index];
        file.rows += records.len() as u32;
        file.bytes += bytes.len() as u32;
        Ok(())
    }
    pub(crate) fn seal(&mut self, index: usize) -> Result<()> {
        let output = &mut self.outputs[index];
        if let Some(mut handle) = output.handle.take() {
            handle.flush().map_err(|io| io_failure(locate_error!(file_error()), &io))?;
            handle.sync_all().map_err(|io| io_failure(locate_error!(file_error()), &io))?;
        }
        let file = &mut self.manifest.files[index];
        let name = file.stream.file_name();
        let destination = self.directory.join(name);
        fs::rename(self.directory.join(&file.file), &destination)
            .map_err(|io| io_failure_at(locate_error!(file_error()), &io, &destination))?;
        durable_fs::sync_directory(&self.directory)
            .map_err(|io| io_failure_at(locate_error!(file_error()), &io, &self.directory))?;
        file.file = name.into();
        file.sha256 = Some(output.digest.clone().finalize().iter().map(|byte| format!("{byte:02x}")).collect());
        file.status = CollectionStatus::Complete;
        output.diagnostic = None;
        self.persist()
    }
    pub(crate) fn stop(&mut self, index: usize, reason: CollectionStop, diagnostic: Option<&ErrorDiagnostic>) {
        self.manifest.files[index].status = CollectionStatus::Incomplete(reason);
        self.outputs[index].diagnostic = diagnostic.cloned();
    }

    pub(crate) fn fail_stream(&mut self, index: usize, error: &Error) {
        self.stop(index, CollectionStop::from_error(error), error.diagnostic());
        self.manifest.files[index].error_code = Some(error.code);
    }

    pub(crate) fn confirm_source(&mut self, completion: culprit_core::telemetry::SourceCompletion) -> Result<()> {
        let initial = self
            .manifest
            .description
            .as_ref()
            .ok_or_else(|| locate_error!(Error::internal(t!("collection.invalid_source"))))?;
        let Some(description) = initial.completed(completion)? else {
            let error = locate_error!(CollectionStop::SourceChanged.error(), "capture.final_header.completion_present");
            self.invalidate(CollectionStop::SourceChanged, error.diagnostic());
            return Ok(());
        };
        self.check_description(&description)?;
        self.manifest.description = Some(description);
        self.source_rechecked = true;
        if !self
            .manifest
            .description
            .as_ref()
            .is_some_and(|source| source.observation.matches_file_counts(&self.manifest.files))
        {
            let error = locate_error!(CollectionStop::SourceChanged.error(), "capture.final_header.file_counts_match");
            self.invalidate(CollectionStop::SourceChanged, error.diagnostic());
            return Ok(());
        }
        if let Some(source) = &self.manifest.description
            && !source.observation.covers_request()
        {
            let reason = if let Some(history) = source.observation.sample_history() {
                history.coverage_stop().unwrap_or(CollectionStop::InvalidPage)
            } else {
                match source.observation {
                    culprit_core::telemetry::SourceObservation::Activity { .. } => CollectionStop::SourceUnavailable,
                    _ => CollectionStop::RetentionGap,
                }
            };
            let error = locate_error!(reason.error(), "capture.final_header.covers_request");
            self.invalidate(reason, error.diagnostic());
        }
        Ok(())
    }
    pub(crate) fn invalidate(&mut self, reason: CollectionStop, diagnostic: Option<&ErrorDiagnostic>) {
        for (file, output) in self.manifest.files.iter_mut().zip(&mut self.outputs) {
            file.status = CollectionStatus::Incomplete(reason);
            output.diagnostic = diagnostic.cloned();
        }
    }
    pub(crate) fn finish(self, queries: u32) -> Result<CollectionManifest> {
        self.finish_diagnosed(queries).map(|result| result.manifest)
    }

    pub(crate) fn finish_diagnosed(mut self, queries: u32) -> Result<CaptureResult> {
        if self.manifest.read_metrics.as_ref().is_some_and(|metrics| !metrics.is_valid()) {
            self.manifest.read_metrics = None;
            let error = locate_error!(CollectionStop::InvalidPage.error(), "capture.finalize.read_metrics_valid");
            for (file, output) in self.manifest.files.iter_mut().zip(&mut self.outputs) {
                if file.status == CollectionStatus::Complete {
                    file.status = CollectionStatus::Incomplete(CollectionStop::InvalidPage);
                    output.diagnostic = error.diagnostic().cloned();
                }
            }
        }
        for output in &mut self.outputs {
            if let Some(mut handle) = output.handle.take() {
                handle.flush().map_err(|io| io_failure(locate_error!(file_error()), &io))?;
                handle.sync_all().map_err(|io| io_failure(locate_error!(file_error()), &io))?;
            }
        }
        // This blocking finalizer runs only after the original native owner has closed. Provisional pages
        // retain their original bytes; only a final-header proof can promote all of them to a complete capture.
        if self.source_rechecked
            && self.manifest.files.iter().all(|file| file.status == CollectionStatus::Complete)
            && let Err(error) = self.verify_source_records()
        {
            if CollectionStop::from_error(&error) != CollectionStop::InvalidPage {
                return Err(error);
            }
            self.source_rechecked = false;
            self.invalidate(CollectionStop::InvalidPage, error.diagnostic());
        }
        self.manifest.source_queries = queries;
        self.manifest.finished_at = Some(Utc::now().to_rfc3339());
        self.manifest.references = self.references.coverage(self.source_rechecked, self.manifest.description.as_ref());
        let mut diagnostic = None;
        self.manifest.status = CollectionStatus::Complete;
        for (file, output) in self.manifest.files.iter().zip(&mut self.outputs) {
            if matches!(file.status, CollectionStatus::Incomplete(_)) {
                self.manifest.status = file.status.clone();
                diagnostic = output.diagnostic.take();
                break;
            }
        }
        if matches!(self.manifest.status, CollectionStatus::Complete) && !self.manifest.references.integrity_complete {
            let reason = if !self.source_rechecked {
                CollectionStop::SourceChanged
            } else if matches!(
                self.manifest.request.collection(),
                culprit_core::telemetry::TelemetryCollection::Activity
                    | culprit_core::telemetry::TelemetryCollection::Diagnostics
                    | culprit_core::telemetry::TelemetryCollection::Snapshot(_)
            ) {
                CollectionStop::InvalidPage
            } else {
                CollectionStop::MissingDefinitions
            };
            self.manifest.status = CollectionStatus::Incomplete(reason);
            diagnostic =
                locate_error!(reason.error(), "capture.finalize.reference_coverage_complete").diagnostic().cloned();
        }
        self.persist()?;
        Ok(CaptureResult { manifest: self.manifest, diagnostic: diagnostic.map(Box::new) })
    }
    fn verify_source_records(&self) -> Result<()> {
        let bytes = self.manifest.files.iter().map(|file| u64::from(file.bytes)).sum::<u64>();
        if bytes > u64::from(self.manifest.request.budget.total_bytes) {
            return Err(locate_error!(CollectionStop::InvalidPage.error(), "capture.finalize.artifact_bytes_bounded"));
        }
        let errors = RecordFileErrors { integrity: || CollectionStop::InvalidPage.error(), storage: file_error };
        let owner = self.owner.ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))?;
        let mut verification = RecordVerification::new(owner);
        for file in &self.manifest.files {
            crate::record_verification::verify_file(
                &self.directory,
                file,
                AdmittedRecords { manifest: &self.manifest, admission: self.admission.as_ref() },
                None,
                &mut verification,
                &mut NoObservation,
                errors,
            )?;
        }
        let source = self.manifest.description.as_ref();
        if verification.references().coverage(true, source) != self.references.coverage(true, source) {
            return Err(locate_error!(CollectionStop::InvalidPage.error(), "capture.finalize.references_match"));
        }
        Ok(())
    }
    fn persist(&self) -> Result<()> {
        self.publish_manifest(&self.manifest_bytes()?)
    }
    fn manifest_bytes(&self) -> Result<Vec<u8>> {
        let manifest = crate::outbox::saved_binding::ManifestWithBinding {
            manifest: &self.manifest,
            local_saved_binding: self.local_saved_binding.as_ref(),
        };
        durable_fs::json_bytes(&manifest, MAX_MANIFEST_BYTES).map_err(|_| locate_error!(file_error()))
    }
    fn publish_manifest(&self, bytes: &[u8]) -> Result<()> {
        let path = self.directory.join("manifest.json");
        durable_fs::publish(&path, bytes).map_err(|io| io_failure_at(locate_error!(file_error()), &io, &path))
    }
}

fn file_error() -> Error {
    Error::internal(t!("collection.file_error"))
        .with_detail(culprit_model::ErrorDetail::CollectionStopped(CollectionStop::StorageFailed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_core::engine_ids;
    use culprit_protocol::CollectionBudget;

    fn request() -> CollectionRequest {
        CollectionRequest {
            subject: culprit_core::telemetry::CollectionSubject::Database,
            selection: culprit_core::telemetry::CollectionSelection::QueryHistory {
                from: "2020-01-01T06:00:00Z".into(),
                until: "2020-01-01T07:00:00Z".into(),
            },
            budget: CollectionBudget::default(),
        }
    }

    #[test]
    fn a_valid_header_cannot_fall_back_to_a_builtin_outside_the_supplied_roster() {
        use culprit_core::telemetry::*;

        let (source, _) = culprit_evidence::analytical::test_support::runtime_distribution_evidence_cases().remove(2);
        let request = CollectionRequest {
            subject: CollectionSubject::Database,
            selection: CollectionSelection::plain_snapshot(SnapshotDataset::Mysql(MysqlDataset::RuntimeDistributions)),
            budget: CollectionBudget::default(),
        };
        source.matches_request(&request).unwrap();
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("capture");
        let capture = CaptureIdentity { observation_id: "excluded-runtime-fixture".into(), revision: None };
        let roster = culprit_model::Roster::new([], &[]).unwrap();
        let mut files =
            ObservationFiles::create_bound(Arc::new(roster), &directory, request, capture, None, None).unwrap();
        let manifest = fs::read(directory.join("manifest.json")).unwrap();
        let error = files.describe(source).unwrap_err();
        assert_eq!(error.detail, Some(culprit_model::ErrorDetail::CollectionStopped(CollectionStop::InvalidPage)));
        assert_eq!(fs::read(directory.join("manifest.json")).unwrap(), manifest);
        assert!(files.owner.is_none());
    }

    #[test]
    fn empty_capture_headers_cannot_publish_a_foreign_dataset() {
        use culprit_core::telemetry::*;

        let (owned, rows) = culprit_evidence::analytical::test_support::runtime_distribution_evidence_cases().remove(2);
        assert!(rows.is_empty());
        let mut foreign = owned.clone();
        let CollectionTarget::Database(database) = &mut foreign.target else { unreachable!() };
        database.engine = engine_ids::POSTGRES;
        let request = CollectionRequest {
            subject: CollectionSubject::Database,
            selection: CollectionSelection::plain_snapshot(SnapshotDataset::Mysql(MysqlDataset::RuntimeDistributions)),
            budget: CollectionBudget::default(),
        };
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("capture");
        let capture = CaptureIdentity { observation_id: "empty-runtime-fixture".into(), revision: None };
        let mut files = ObservationFiles::create(&directory, request, capture, None).unwrap();
        let manifest_path = directory.join("manifest.json");
        let original_manifest = fs::read(&manifest_path).unwrap();
        let error = files.describe(foreign).expect_err("an empty capture still has an owner-bearing header");
        assert_eq!(error.code, culprit_model::ErrorCode::QueryFailed);
        assert_eq!(error.detail, Some(culprit_model::ErrorDetail::CollectionStopped(CollectionStop::InvalidPage)));
        assert_eq!(error.diagnostic().unwrap().locator(), Some("capture.description.owner_matches_target"));
        assert_eq!(fs::read(manifest_path).unwrap(), original_manifest);
        assert!(files.manifest.description.is_none());

        files.describe(owned).unwrap();
        files.write_stream(0, &rows).unwrap();
        files.confirm_source(SourceCompletion::Verified).unwrap();
        assert_eq!(files.finish_diagnosed(0).unwrap().manifest.status, CollectionStatus::Complete);
    }

    #[test]
    fn foreign_rows_are_refused_during_append_and_record_reopen() {
        use culprit_core::telemetry::*;
        use culprit_evidence::analytical::test_support::{
            node_statement_work_evidence_cases, runtime_distribution_evidence_cases,
        };

        let (source, rows) = runtime_distribution_evidence_cases().remove(0);
        let (_, mut other) = node_statement_work_evidence_cases().remove(0);
        let foreign = other.remove(0);
        assert_eq!(foreign.stream(), rows[0].stream());
        let request = CollectionRequest {
            subject: CollectionSubject::Database,
            selection: CollectionSelection::plain_snapshot(SnapshotDataset::Mysql(MysqlDataset::RuntimeDistributions)),
            budget: CollectionBudget::default(),
        };
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("capture");
        let capture = CaptureIdentity { observation_id: "mixed-row-fixture".into(), revision: None };
        let mut files = ObservationFiles::create(&directory, request, capture, None).unwrap();
        files.describe(source.clone()).unwrap();

        let stop = files.write_page(0, std::slice::from_ref(&foreign)).unwrap().unwrap();
        assert_eq!(stop.reason, CollectionStop::InvalidPage);
        let rule = Some("telemetry.export.owner_matches_capture");
        assert_eq!(stop.diagnostic().unwrap().locator(), rule);
        assert_eq!(files.manifest.files[0].rows, 0);

        files.write_stream(0, &rows).unwrap();
        files.verify_source_records().unwrap();
        let path = directory.join(&files.manifest.files[0].file);
        let original = fs::read_to_string(&path).unwrap();
        let mut first: ExportedRecord = serde_json::from_str(original.lines().next().unwrap()).unwrap();
        first.record = foreign;
        let error = DiagnosticEvidenceRef::from_export(&source, &digest(b"fixture-manifest"), &first, 0).unwrap_err();
        assert_eq!(error.diagnostic().unwrap().locator(), rule);
        let mut replacement = serde_json::to_string(&first).unwrap();
        replacement.push_str(&original[original.find('\n').unwrap()..]);
        fs::write(&path, replacement.as_bytes()).unwrap();
        files.manifest.files[0].bytes = u32::try_from(replacement.len()).unwrap();
        files.manifest.files[0].sha256 = Some(digest(replacement.as_bytes()));
        let error = files.verify_source_records().unwrap_err();
        assert_eq!(error.diagnostic().unwrap().locator(), rule);
    }

    #[test]
    fn the_first_incomplete_stream_supplies_the_capture_rule_even_when_reasons_match() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("capture");
        let capture = CaptureIdentity { observation_id: "fixture".into(), revision: None };
        let mut files = ObservationFiles::create(&path, request(), capture, None).unwrap();
        let first = locate_error!(CollectionStop::InvalidPage.error(), "capture.test.first_stream");
        let later = locate_error!(CollectionStop::InvalidPage.error(), "capture.test.later_stream");
        for (index, error) in [first, later].iter().enumerate() {
            files.stop(index, CollectionStop::InvalidPage, error.diagnostic());
        }
        let result = files.finish_diagnosed(0).unwrap();
        assert_eq!(result.manifest.status, CollectionStatus::Incomplete(CollectionStop::InvalidPage));
        assert_eq!(result.diagnostic.unwrap().locator(), Some("capture.test.first_stream"));
    }

    #[test]
    fn export_creation_keeps_the_io_class_without_exposing_the_path() {
        use culprit_model::error::{FailureClass, IoFailure, StorageCode, local_operation_error_detail};

        let temporary = tempfile::tempdir().unwrap();
        let directory = temporary.path().join("private-path-canary").join("observation");
        let capture = CaptureIdentity { observation_id: "missing-parent".into(), revision: None };

        let error = ObservationFiles::create(&directory, request(), capture, None).err().unwrap();

        assert_eq!(error.code, culprit_model::ErrorCode::Internal);
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::StorageFailed);
        assert_eq!(error.message, t!("collection.file_error"));
        assert_eq!(error.hint, None);
        let diagnostic = error.diagnostic().unwrap();
        let cause = fs::create_dir(&directory).unwrap_err();
        assert_eq!(
            diagnostic.class,
            Some(FailureClass::Io { kind: IoFailure::NotFound, code: cause.raw_os_error().map(StorageCode::Os) })
        );
        let local = local_operation_error_detail(&error).unwrap();
        assert!(local.contains(&cause.to_string()));
        assert!(local.contains(directory.to_str().unwrap()));
        let owner = module_path!().strip_suffix("::tests").unwrap();
        let line = diagnostic.locator().unwrap().strip_prefix(owner).unwrap().strip_prefix(':').unwrap();
        assert!(line.parse::<u32>().unwrap() > 0);
    }

    #[test]
    fn final_header_verification_rejects_clock_member_source_byte_hash_and_count_tampering() {
        use culprit_core::telemetry::*;
        for change in ["clock", "member", "source", "bytes", "hash", "count"] {
            let temporary = tempfile::tempdir().unwrap();
            let directory = temporary.path().join("observation");
            let (completed, records) =
                culprit_evidence::analytical::test_support::node_statement_work_evidence_cases().remove(0);
            let snapshot = completed.observation.snapshot().unwrap().clone();
            let mut provisional = completed.clone();
            provisional.observation = SourceObservation::paged(PagedSnapshotDescription {
                dataset: snapshot.dataset,
                observed_from: snapshot.observed_from.clone(),
                sources: snapshot.sources.iter().map(|scope| scope.source.clone()).collect(),
            });
            let request = CollectionRequest {
                subject: CollectionSubject::Database,
                selection: CollectionSelection::plain_snapshot(SnapshotDataset::StatementCounters),
                budget: CollectionBudget::default(),
            };
            let capture = CaptureIdentity { observation_id: "closed-row-proof".into(), revision: None };
            let mut files = ObservationFiles::create(&directory, request, capture.clone(), None).unwrap();
            files.describe(provisional).unwrap();
            files.begin_page(0).unwrap();
            assert!(files.write_page(0, &records).unwrap().is_none());
            files.seal(0).unwrap();
            files.confirm_source(SourceCompletion::plain_snapshot(snapshot)).unwrap();
            let path = directory.join(&files.manifest.files[0].file);
            match change {
                "bytes" => files.manifest.files[0].bytes += 1,
                "hash" => files.manifest.files[0].sha256 = Some("0".repeat(64)),
                "count" => files.manifest.files[0].rows += 1,
                _ => {
                    let text = std::fs::read_to_string(&path).unwrap();
                    let mut rows = text
                        .lines()
                        .map(|line| serde_json::from_str::<ExportedRecord>(line).unwrap())
                        .collect::<Vec<_>>();
                    let TelemetryRecord::Operational(row) = &mut rows[0].record else { panic!() };
                    let culprit_core::ObservationBody::StatementCounters(point) = &mut row.body else { panic!() };
                    match change {
                        "clock" => point.observed_at = "2020-01-01T12:00:02Z".into(),
                        "member" => {
                            point.member = culprit_core::engines::ysql_node_member("11111111111111111111111111111111")
                        }
                        "source" => row.source.0.push_str("-tampered"),
                        _ => unreachable!(),
                    }
                    assert!(rows[0].record.is_valid());
                    assert!(ExportedRecord::new(&completed, &capture, rows[0].record.clone()).is_err(), "{change}");
                    let mut bytes = Vec::new();
                    for row in rows {
                        serde_json::to_writer(&mut bytes, &row).unwrap();
                        bytes.push(b'\n');
                    }
                    std::fs::write(&path, &bytes).unwrap();
                    // Isolate semantic final-header validation: matching file bytes/hash cannot authorize
                    // a point outside its native clock/member/source, even after its initial staging succeeded.
                    files.manifest.files[0].bytes = bytes.len().try_into().unwrap();
                    files.manifest.files[0].sha256 = Some(digest(&bytes));
                }
            }
            let manifest = files.finish(3).unwrap();
            assert_eq!(manifest.status, CollectionStatus::Incomplete(CollectionStop::InvalidPage), "{change}");
            assert!(!manifest.references.integrity_complete, "{change}");
            assert!(path.is_file(), "failed final proof preserves original retained artifacts");
        }
    }
    #[test]
    fn paged_snapshots_stream_before_counts_exist_and_commit_only_with_matching_final_coverage() {
        use culprit_core::telemetry::*;
        for (reported, limit) in [(1, 2), (2, 2), (2, 1)] {
            let temporary = tempfile::TempDir::new().unwrap();
            let request = CollectionRequest {
                subject: culprit_core::telemetry::CollectionSubject::Database,
                selection: CollectionSelection::plain_snapshot(SnapshotDataset::Operational),
                budget: CollectionBudget { max_snapshot_rows: limit, ..Default::default() },
            };
            let mut files = ObservationFiles::create(
                &temporary.path().join("observation"),
                request,
                CaptureIdentity { observation_id: durable_fs::random_id().unwrap(), revision: None },
                None,
            )
            .unwrap();
            files
                .describe(CollectionDescription {
                    partition: culprit_core::telemetry::SourcePartition::Target,
                    target: culprit_model::DatabaseIdentity::server(
                        engine_ids::MSSQL,
                        "sample",
                        "fixture.invalid",
                        1433,
                        None,
                    )
                    .into(),
                    source: "paged-fixture".into(),
                    continuity: SourceContinuity::Unverified,
                    observation: SourceObservation::paged(PagedSnapshotDescription {
                        dataset: SnapshotDataset::Operational,
                        observed_from: "2020-01-01T00:00:00Z".into(),
                        sources: vec!["fixture".into()],
                    }),
                })
                .unwrap();
            let record = |key: &str| {
                TelemetryRecord::Operational(culprit_core::Observation::sample(
                    "fixture",
                    key,
                    culprit_core::ObservationBody::CounterSample(NativeCounterSample::gauge(
                        key,
                        7,
                        CounterUnit::Count,
                        culprit_model::MeasurementScope::Database,
                        "native",
                        "count",
                    )),
                ))
            };
            files.begin_page(0).unwrap();
            assert!(files.write_page(0, &[record("one")]).unwrap().is_none());
            if limit == 1 {
                assert_eq!(files.begin_page(0).unwrap_err().reason, CollectionStop::RowLimit);
                assert_eq!(files.write_page(0, &[record("two")]).unwrap().unwrap().reason, CollectionStop::RowLimit);
            }
            assert_eq!(files.manifest.files[0].rows, 1);
            files.seal(0).unwrap();
            assert!(!files.source_rechecked);
            let completion = SourceCompletion::plain_snapshot(StateSnapshotDescription {
                dataset: SnapshotDataset::Operational,
                observed_from: "2020-01-01T00:00:00Z".into(),
                observed_until: "2020-01-01T00:00:01Z".into(),
                records: reported,
                sources: vec![StateSourceCoverage::collected("fixture".into(), reported)],
            });
            if reported == 1 {
                files.confirm_source(completion).unwrap();
                let manifest = files.finish(0).unwrap();
                assert_eq!(manifest.status, CollectionStatus::Complete);
                assert!(manifest.references.complete);
                assert!(matches!(
                    manifest.description.unwrap().observation,
                    SourceObservation::Snapshot { header: None, scope: None, .. }
                ));
            } else if limit == 2 {
                files.confirm_source(completion).unwrap();
                assert_eq!(
                    files.finish(0).unwrap().status,
                    CollectionStatus::Incomplete(CollectionStop::SourceChanged)
                );
            } else {
                assert!(files.confirm_source(completion).is_err(), "final counts cannot exceed admitted row budget");
                let manifest = files.finish(0).unwrap();
                assert_ne!(manifest.status, CollectionStatus::Complete);
            }
        }
    }
    #[test]
    fn object_definition_stream_counts_and_seals_typed_versions_without_becoming_an_operational_sample() {
        use culprit_core::telemetry::*;
        let foreign_key: MssqlForeignKey = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/telemetry-foreign-key.json"
        )))
        .unwrap();
        let column: MssqlColumnDefinition = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/telemetry-column.json"
        )))
        .unwrap();
        for (dataset, source, fact, unavailable) in [
            (
                SnapshotDataset::ForeignKeys,
                "foreign_keys",
                ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
                    culprit_core::facts::MssqlFact::MssqlForeignKey(Box::new(foreign_key)),
                )),
                0,
            ),
            (
                SnapshotDataset::Columns,
                "columns",
                ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
                    culprit_core::facts::MssqlFact::MssqlColumn(Box::new(column)),
                )),
                1,
            ),
        ] {
            let temporary = tempfile::TempDir::new().unwrap();
            let capture = CaptureIdentity { observation_id: durable_fs::random_id().unwrap(), revision: None };
            let request = CollectionRequest {
                subject: culprit_core::telemetry::CollectionSubject::Database,
                selection: CollectionSelection::plain_snapshot(dataset),
                budget: Default::default(),
            };
            let directory = temporary.path().join("observation");
            let mut files = ObservationFiles::create(&directory, request, capture, None).unwrap();
            files
                .describe(CollectionDescription {
                    partition: culprit_core::telemetry::SourcePartition::Target,
                    target: culprit_model::DatabaseIdentity::server(
                        engine_ids::MSSQL,
                        "db",
                        "fixture.invalid",
                        1433,
                        None,
                    )
                    .into(),
                    source: format!("{source}-state"),
                    continuity: SourceContinuity::Unverified,
                    observation: SourceObservation::paged(PagedSnapshotDescription {
                        dataset,
                        observed_from: "2026-11-10T08:00:00Z".into(),
                        sources: vec![source.into()],
                    }),
                })
                .unwrap();
            let record = TelemetryRecord::ObjectDefinition(ObjectDefinitionRecord::new(source.into(), fact).unwrap());
            files.begin_page(0).unwrap();
            assert!(files.write_page(0, &[record]).unwrap().is_none());
            files.seal(0).unwrap();
            files
                .confirm_source(SourceCompletion::plain_snapshot(StateSnapshotDescription {
                    dataset,
                    observed_from: "2026-11-10T08:00:00Z".into(),
                    observed_until: "2026-11-10T08:00:01Z".into(),
                    records: 1,
                    sources: vec![StateSourceCoverage::collected(source.into(), 1)],
                }))
                .unwrap();
            let manifest = files.finish(0).unwrap();
            assert_eq!(manifest.status, CollectionStatus::Complete);
            assert!(manifest.references.complete);
            assert_eq!(manifest.references.unavailable_payloads, unavailable);
            assert_eq!(manifest.files[0].stream, TelemetryStream::ObjectDefinitions);
            assert_eq!(manifest.files[0].rows, 1);
            assert!(directory.join("objects.ndjson").is_file());
            let row: ExportedRecord =
                serde_json::from_str(&std::fs::read_to_string(directory.join("objects.ndjson")).unwrap()).unwrap();
            assert_eq!(row.record.stream(), TelemetryStream::ObjectDefinitions);
            assert!(row.record.is_valid());
        }
    }
    #[test]
    fn failed_final_manifest_commit_leaves_the_previous_manifest_incomplete() {
        let temporary = tempfile::TempDir::new().unwrap();
        let directory = temporary.path().join("observation");
        let mut files = ObservationFiles::create(
            &directory,
            request(),
            CaptureIdentity { observation_id: durable_fs::random_id().unwrap(), revision: None },
            None,
        )
        .unwrap();
        for index in 0..files.manifest.files.len() {
            files.seal(index).unwrap();
        }
        files
            .describe(CollectionDescription {
                partition: culprit_core::telemetry::SourcePartition::Target,
                target: culprit_model::DatabaseIdentity::server(
                    engine_ids::MSSQL,
                    "sample",
                    "fixture.invalid",
                    1433,
                    None,
                )
                .into(),
                source: "query-store".into(),
                observation: culprit_core::telemetry::SourceObservation::QueryHistory(
                    culprit_core::telemetry::QueryHistoryDescription {
                        acquisition_owner: None,
                        population_binding: culprit_core::telemetry::QueryHistoryPopulationBinding::Unknown,
                        population_catalog: None,
                        waits: None,
                        interval: culprit_model::TelemetryInterval {
                            native_id: "1".into(),
                            from: request().bounds().unwrap().0.to_rfc3339(),
                            until: request().bounds().unwrap().1.to_rfc3339(),
                        },
                        dimensions: [("replica_group_id".into(), vec!["1".into()])].into(),
                        native_properties: [
                            ("capture_mode".into(), "AUTO".into()),
                            ("waits_capture_enabled".into(), (true).to_string()),
                        ]
                        .into(),
                    },
                ),
                continuity: culprit_model::SourceContinuity::Unverified,
            })
            .unwrap();
        files.confirm_source(culprit_core::telemetry::SourceCompletion::Verified).unwrap();
        fs::write(directory.join(".manifest.json.new"), b"injected commit failure").unwrap();
        assert!(files.finish(0).is_err());
        let manifest: serde_json::Value =
            serde_json::from_slice(&fs::read(directory.join("manifest.json")).unwrap()).unwrap();
        assert_eq!(manifest["status"]["state"], "incomplete");
    }
    #[test]
    fn sealed_files_alone_cannot_promote_source_completeness() {
        let temporary = tempfile::TempDir::new().unwrap();
        let directory = temporary.path().join("observation");
        let mut files = ObservationFiles::create(
            &directory,
            request(),
            CaptureIdentity { observation_id: durable_fs::random_id().unwrap(), revision: None },
            None,
        )
        .unwrap();
        for index in 0..files.manifest.files.len() {
            files.seal(index).unwrap();
        }
        let manifest = files.finish(0).unwrap();
        assert_eq!(manifest.status, CollectionStatus::Incomplete(CollectionStop::SourceChanged));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&directory).unwrap().permissions().mode() & 0o777, 0o700);
            assert_eq!(fs::metadata(directory.join("manifest.json")).unwrap().permissions().mode() & 0o777, 0o600);
        }
    }
}
