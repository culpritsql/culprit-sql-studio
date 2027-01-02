//! Local observation artifacts. A manifest is incomplete until source verification and file sealing finish.
use crate::failure::{io_failure, io_failure_at};
use crate::record_file::{self, NoRecordObservation, RecordFileContext, RecordFileErrors, RecordVerification};
use crate::{capture::CaptureStop, durable_fs};
use culprit_model::CaptureIdentity;
use culprit_model::advice_sql::for_the_store;
use culprit_model::error_detail::CollectionStop;
use culprit_model::locate_error;
use culprit_model::{Error, Result, error::ErrorDiagnostic, t};
use culprit_protocol::collector_outbox::CaptureReferences;
use culprit_protocol::{
    CaptureArtifact, CaptureFileAdmission, CaptureFileDomain, CaptureFileManifest, CollectedFile, CollectionStatus,
    EXPORT_FORMAT_VERSION, ExportedRecord, NativeRecordIdentity, ReferenceCoverage, RetainedRecord, TelemetryStream,
    write_in_manifest,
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

struct EncodedPage<Row> {
    bytes: Vec<u8>,
    records: Vec<Row>,
}

pub const MAX_MANIFEST_BYTES: usize = 128 * 1024;

/// What a capture takes: a header that answers its request, and rows that fit this header. Its files are written by these
/// rules, and whoever has to know before there are files whether something fits asks here too. So a rule for a single row
/// belongs here and not in the writer.
pub struct Takes<'a, D: CaptureFileDomain> {
    source: &'a D::Description,
    owner: culprit_model::Engine,
    admission: &'a dyn CaptureFileAdmission<D::Description, D::Row>,
}

impl<'a, D: CaptureFileDomain> Takes<'a, D> {
    /// `owner` is the engine that an earlier header of the same capture named.
    pub fn header(
        admission: &'a dyn CaptureFileAdmission<D::Description, D::Row>,
        request: &D::Request,
        source: &'a D::Description,
        owner: Option<culprit_model::Engine>,
    ) -> Result<Self> {
        D::describe(request, source)?;
        let id = owner.map_or_else(|| D::Row::source_owner(source), |owner| owner.id());
        culprit_model::OwnerVisitor::walk(source, &mut |owner| *owner == id).map_err(|_| {
            locate_error!(CollectionStop::InvalidPage.error(), "capture.description.owner_matches_target")
        })?;
        let owner = match owner {
            Some(owner) => owner,
            None => admission.require(&id)?,
        };
        if owner.id() != id {
            return Err(locate_error!(
                CollectionStop::InvalidPage.error(),
                "capture.description.admission_matches_owner"
            ));
        }
        admission.check_description(source)?;
        Ok(Self { source, owner, admission })
    }

    pub fn row(
        &self,
        capture: &CaptureIdentity,
        stream: TelemetryStream,
        record: &D::Row,
    ) -> Result<ExportedRecord<D::Row>> {
        let exported = ExportedRecord::new_in(self.source, capture, record.clone(), self.owner)?;
        self.admission.check_record(self.source, &exported.record)?;
        if exported.record.stream() != stream {
            return Err(locate_error!(CollectionStop::InvalidPage.error(), "capture.encode.record_in_stream"));
        }
        if !exported.record.is_valid() {
            return Err(locate_error!(CollectionStop::InvalidPage.error(), "capture.encode.record_well_formed"));
        }
        Ok(exported)
    }
}

pub struct CaptureFiles<D: CaptureFileDomain, References> {
    directory: PathBuf,
    pub manifest: CaptureFileManifest<D>,
    local_saved_binding: Option<crate::capture_binding::SavedBindingSeal>,
    outputs: Vec<OutputFile>,
    source_rechecked: bool,
    owner: Option<culprit_model::Engine>,
    admission: Arc<dyn CaptureFileAdmission<D::Description, D::Row>>,
    references: References,
}

impl<D, References> CaptureFiles<D, References>
where
    D: CaptureFileDomain,
    References: CaptureReferences<D::Row>,
{
    pub fn create_in(
        admission: Arc<dyn CaptureFileAdmission<D::Description, D::Row>>,
        directory: &Path,
        request: D::Request,
        capture: CaptureIdentity,
        investigation: Option<D::Investigation>,
        local_saved_binding: Option<crate::capture_binding::SavedBindingSeal>,
    ) -> Result<Self> {
        if investigation.as_ref().is_some_and(|lineage| !D::validate_investigation(&request, lineage)) {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        let streams = D::streams(&request);
        let mut writer = Self {
            directory: directory.into(),
            local_saved_binding,
            manifest: culprit_protocol::CollectionManifest {
                format_version: EXPORT_FORMAT_VERSION,
                capture: capture.clone(),
                started_at: crate::clock::now().to_rfc3339(),
                finished_at: None,
                request,
                investigation,
                description: None,
                status: CollectionStatus::Incomplete(CollectionStop::Pending),
                source_queries: 0,
                read_metrics: None,
                stopped_read: None,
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
            references: References::default(),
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
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn test_admitted_owner(&self) -> Option<culprit_model::Engine> {
        self.owner
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn test_source_rechecked(&self) -> bool {
        self.source_rechecked
    }

    pub fn describe(&mut self, description: D::Description) -> Result<()> {
        let owner = self.check_description(&description).map_err(|mismatch| {
            Error::new(culprit_model::ErrorCode::QueryFailed, t!("collection.invalid_source"))
                .with_detail(culprit_model::ErrorDetail::CollectionStopped(CollectionStop::InvalidPage))
                .with_diagnostic_from(&mismatch)
        })?;
        self.manifest.description = Some(description);
        self.owner = Some(owner);
        self.persist()
    }

    fn check_description(&self, description: &D::Description) -> Result<culprit_model::Engine> {
        let takes = Takes::<D>::header(&*self.admission, &self.manifest.request, description, self.owner)?;
        Ok(takes.owner)
    }

    pub fn write_stream(&mut self, index: usize, records: &[D::Row]) -> Result<()> {
        let mut offset = 0;
        while offset < records.len() {
            self.begin_page(index).map_err(CaptureStop::into_error)?;
            let mut end = (offset + D::budget(&self.manifest.request).page_rows as usize).min(records.len());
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

    pub fn begin_page(&mut self, index: usize) -> Result<(), CaptureStop> {
        let budget = D::budget(&self.manifest.request);
        if self.manifest.files.iter().map(|file| file.pages).sum::<u32>() >= budget.max_pages {
            return Err(CaptureStop::from_error(locate_error!(
                CollectionStop::PageLimit.error(),
                "capture.page.count_limit"
            )));
        }
        self.manifest.files[index].pages += 1;
        Ok(())
    }
    pub fn write_page(&mut self, index: usize, records: &[D::Row]) -> Result<Option<CaptureStop>> {
        let page = match self.encode_page(index, records) {
            Ok(page) => page,
            Err(reason) => return Ok(Some(reason)),
        };
        self.append_page(index, &page.records, &page.bytes)?;
        Ok(None)
    }

    fn encode_page(&self, index: usize, records: &[D::Row]) -> Result<EncodedPage<D::Row>, CaptureStop> {
        let budget = D::budget(&self.manifest.request);
        if D::is_snapshot(&self.manifest.request)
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
        let takes = Takes::<D> { source, owner, admission: &*self.admission };
        let mut prepared = Vec::with_capacity(records.len());
        for record in records {
            let exported = takes
                .row(&self.manifest.capture, stream, record)
                .map_err(|error| CaptureStop::with_reason(CollectionStop::InvalidPage, error))?;
            let record = &exported.record;
            if !page_ids.insert(record.native_identity())
                || self.outputs[index].seen_rows.contains(&record.native_identity())
            {
                let error = locate_error!(CollectionStop::InvalidPage.error(), "capture.encode.record_identity_unique");
                return Err(CaptureStop::from_error(error));
            }
            let written = for_the_store(|| serde_json::to_writer(&mut buffer, &exported));
            if written.is_err() || buffer.write_all(b"\n").is_err() {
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

    fn append_page(&mut self, index: usize, records: &[D::Row], bytes: &[u8]) -> Result<()> {
        let output = &mut self.outputs[index];
        output
            .handle
            .as_mut()
            .ok_or_else(|| locate_error!(Error::internal(t!("collection.file_closed"))))?
            .write_all(bytes)
            .map_err(|io| io_failure(locate_error!(file_error()), &io))?;
        output.digest.update(bytes);
        output.seen_rows.extend(records.iter().map(D::Row::native_identity));
        for record in records {
            self.references.record(record);
        }
        let file = &mut self.manifest.files[index];
        file.rows += records.len() as u32;
        file.bytes += bytes.len() as u32;
        Ok(())
    }
    pub fn seal(&mut self, index: usize) -> Result<()> {
        let output = &mut self.outputs[index];
        if let Some(mut handle) = output.handle.take() {
            handle.flush().map_err(|io| io_failure(locate_error!(file_error()), &io))?;
            durable_fs::sync(&handle).map_err(|io| io_failure(locate_error!(file_error()), &io))?;
        }
        let file = &mut self.manifest.files[index];
        let name = file.stream.file_name();
        let destination = self.directory.join(name);
        fs::rename(self.directory.join(&file.file), &destination)
            .map_err(|io| io_failure_at(locate_error!(file_error()), &io, &destination))?;
        durable_fs::sync_directory(&self.directory)
            .map_err(|io| io_failure_at(locate_error!(file_error()), &io, &self.directory))?;
        file.file = name.into();
        let sha256: String = output.digest.clone().finalize().iter().map(|byte| format!("{byte:02x}")).collect();
        file.sha256 = Some(sha256.into());
        file.status = CollectionStatus::Complete;
        output.diagnostic = None;
        self.persist()
    }
    pub fn stop(&mut self, index: usize, reason: CollectionStop, diagnostic: Option<&ErrorDiagnostic>) {
        self.manifest.files[index].status = CollectionStatus::Incomplete(reason);
        self.outputs[index].diagnostic = diagnostic.cloned();
    }

    pub fn fail_stream(&mut self, index: usize, error: &Error) {
        self.stop(index, CollectionStop::from_error(error), error.diagnostic());
        self.manifest.files[index].error_code = Some(error.code);
    }

    pub fn confirm_source(&mut self, completion: D::Completion) -> Result<()> {
        let initial = self
            .manifest
            .description
            .as_ref()
            .ok_or_else(|| locate_error!(Error::internal(t!("collection.invalid_source"))))?;
        let Some(description) = D::complete(initial, completion)? else {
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
            .is_some_and(|source| D::matches_file_counts(source, &self.manifest.files))
        {
            let error = locate_error!(CollectionStop::SourceChanged.error(), "capture.final_header.file_counts_match");
            self.invalidate(CollectionStop::SourceChanged, error.diagnostic());
            return Ok(());
        }
        if let Some(reason) = self.manifest.description.as_ref().and_then(D::coverage_stop) {
            let error = locate_error!(reason.error(), "capture.final_header.covers_request");
            self.invalidate(reason, error.diagnostic());
        }
        Ok(())
    }
    pub fn invalidate(&mut self, reason: CollectionStop, diagnostic: Option<&ErrorDiagnostic>) {
        for (file, output) in self.manifest.files.iter_mut().zip(&mut self.outputs) {
            file.status = CollectionStatus::Incomplete(reason);
            output.diagnostic = diagnostic.cloned();
        }
    }
    pub fn finish(self, queries: u32) -> Result<CaptureFileManifest<D>> {
        self.finish_diagnosed(queries).map(|result| result.manifest)
    }

    pub fn finish_diagnosed(mut self, queries: u32) -> Result<CaptureArtifact<CaptureFileManifest<D>>> {
        if self.manifest.read_metrics.as_ref().is_some_and(|metrics| !D::valid_read_metrics(metrics)) {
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
                durable_fs::sync(&handle).map_err(|io| io_failure(locate_error!(file_error()), &io))?;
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
        self.manifest.finished_at = Some(crate::clock::now().to_rfc3339());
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
            } else {
                D::incomplete_references(&self.manifest.request)
            };
            self.manifest.status = CollectionStatus::Incomplete(reason);
            diagnostic =
                locate_error!(reason.error(), "capture.finalize.reference_coverage_complete").diagnostic().cloned();
        }
        if self.manifest.status == CollectionStatus::Complete {
            self.manifest.stopped_read = None;
        } else if let Some(stopped) = &self.manifest.stopped_read {
            diagnostic.get_or_insert_default().stopped_read = Some(stopped.clone());
        }
        self.persist()?;
        Ok(CaptureArtifact { manifest: self.manifest, diagnostic: diagnostic.map(Box::new) })
    }
    pub fn verify_source_records(&self) -> Result<()> {
        let bytes = self.manifest.files.iter().map(|file| u64::from(file.bytes)).sum::<u64>();
        if bytes > u64::from(D::budget(&self.manifest.request).total_bytes) {
            return Err(locate_error!(CollectionStop::InvalidPage.error(), "capture.finalize.artifact_bytes_bounded"));
        }
        let errors = RecordFileErrors { integrity: || CollectionStop::InvalidPage.error(), storage: file_error };
        let owner = self.owner.ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))?;
        let source = record_file::require_source(self.manifest.description.as_ref(), errors)?;
        let mut verification = RecordVerification::<D::Row, References>::new(owner);
        for file in &self.manifest.files {
            record_file::verify_file(
                &self.directory,
                file,
                RecordFileContext {
                    source,
                    capture: &self.manifest.capture,
                    max_line_bytes: D::budget(&self.manifest.request).page_bytes,
                    validate_record: &|row| {
                        self.admission
                            .check_record(source, row)
                            .map_err(|cause| (errors.integrity)().with_diagnostic_from(&cause))
                    },
                },
                None,
                &mut verification,
                &mut NoRecordObservation,
                errors,
            )?;
        }
        let source = Some(source);
        if verification.references().coverage(true, source) != self.references.coverage(true, source) {
            return Err(locate_error!(CollectionStop::InvalidPage.error(), "capture.finalize.references_match"));
        }
        Ok(())
    }
    fn persist(&self) -> Result<()> {
        self.publish_manifest(&self.manifest_bytes()?)
    }
    fn manifest_bytes(&self) -> Result<Vec<u8>> {
        let manifest = crate::capture_binding::ManifestWithBinding {
            manifest: &self.manifest,
            local_saved_binding: self.local_saved_binding.as_ref(),
        };
        let mut file = durable_fs::LimitedBuffer::new(MAX_MANIFEST_BYTES);
        write_in_manifest(&mut file, &manifest)
            .and_then(|()| file.write_all(b"\n"))
            .map_err(|_| locate_error!(file_error()))?;
        Ok(file.into_bytes())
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
mod tests;
