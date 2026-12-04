//! Bounded canonical record-file verification. The host supplies the retained row and reference policy.
use crate::durable_fs;
use crate::failure::{io_failure, io_failure_at};
use culprit_model::{CaptureIdentity, Error, Result, error_detail::DeliveryProblem, locate_error};
use culprit_protocol::{
    CaptureExport, CollectedFile, EXPORT_FORMAT_VERSION, ExportedRecord, NativeRecordIdentity, REPRESENTATION_VERSION,
    RetainedRecord,
};
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::Path;

/// The two owners preserve their established error domains; row-validation policy is shared here once.
#[derive(Clone, Copy)]
pub(crate) struct RecordFileErrors {
    pub integrity: fn() -> Error,
    pub storage: fn() -> Error,
}

pub(crate) fn require_source<T>(source: Option<&T>, errors: RecordFileErrors) -> Result<&T> {
    source.ok_or_else(|| locate_error!((errors.integrity)(), "outbox.record_file.source_exists"))
}

pub(crate) trait ByteObserver {
    fn check(&self) -> Result<()>;
    fn allowance(&self, requested: usize) -> Result<usize>;
    fn charged(&mut self, bytes: usize) -> Result<()>;
}

pub(crate) trait RecordObserver<Row>: ByteObserver {
    fn row(&mut self, row: &ExportedRecord<Row>, ordinal: u32) -> Result<()>;
}

pub(crate) struct NoRecordObservation;

impl ByteObserver for NoRecordObservation {
    fn check(&self) -> Result<()> {
        Ok(())
    }

    fn allowance(&self, requested: usize) -> Result<usize> {
        Ok(requested)
    }

    fn charged(&mut self, _: usize) -> Result<()> {
        Ok(())
    }
}

impl<Row> RecordObserver<Row> for NoRecordObservation {
    fn row(&mut self, _: &ExportedRecord<Row>, _: u32) -> Result<()> {
        Ok(())
    }
}

pub(crate) trait RecordReferences<Row> {
    fn accepts(&self, row: &Row) -> bool;
    fn record(&mut self, row: &Row);
}

pub(crate) struct RecordVerification<Row, References> {
    owner: culprit_model::ResolvedEngine,
    references: References,
    row: std::marker::PhantomData<fn() -> Row>,
    native: HashSet<NativeRecordIdentity>,
    semantic: HashSet<String>,
}
impl<Row: RetainedRecord, References: RecordReferences<Row> + Default> RecordVerification<Row, References> {
    pub fn new(owner: culprit_model::ResolvedEngine) -> Self {
        Self {
            owner,
            references: References::default(),
            row: std::marker::PhantomData,
            native: HashSet::new(),
            semantic: HashSet::new(),
        }
    }

    pub fn references(&self) -> &References {
        &self.references
    }
    pub fn into_references(self) -> References {
        self.references
    }
    fn record(&mut self, row: &ExportedRecord<Row>, errors: RecordFileErrors) -> Result<()> {
        if !self.references.accepts(&row.record) {
            return Err(locate_error!((errors.integrity)(), "outbox.record_file.references_compatible"));
        }
        if !self.native.insert(row.record.native_identity()) {
            return Err(locate_error!((errors.integrity)(), "outbox.record_file.native_identity_unique"));
        }
        if row.record_id.as_ref().is_some_and(|id| !self.semantic.insert(id.clone())) {
            return Err(locate_error!((errors.integrity)(), "outbox.record_file.semantic_identity_unique"));
        }
        self.references.record(&row.record);
        Ok(())
    }
}

pub(crate) struct RecordFileContext<'a, Row: CaptureExport> {
    pub source: &'a Row::Source,
    pub capture: &'a CaptureIdentity,
    pub max_line_bytes: u32,
    pub validate_record: &'a dyn Fn(&Row) -> Result<()>,
}

pub(crate) fn verify_file<Row, References, Observer>(
    directory: &Path,
    file: &CollectedFile,
    context: RecordFileContext<'_, Row>,
    destination: Option<&Path>,
    verification: &mut RecordVerification<Row, References>,
    observer: &mut Observer,
    errors: RecordFileErrors,
) -> Result<()>
where
    Row: RetainedRecord + DeserializeOwned,
    References: RecordReferences<Row> + Default,
    Observer: RecordObserver<Row> + ?Sized,
{
    observer.check()?;
    let input_path = directory.join(&file.file);
    let input = durable_fs::regular_file(&input_path).map_err(|io| {
        io_failure_at(locate_error!((errors.integrity)(), "outbox.record_file.open"), &io, &input_path)
    })?;
    if input
        .metadata()
        .map_err(|io| io_failure(locate_error!((errors.storage)(), "outbox.record_file.metadata"), &io))?
        .len()
        != u64::from(file.bytes)
    {
        return Err(locate_error!((errors.integrity)(), "outbox.record_file.size_matches"));
    }
    let mut input = BufReader::new(ObservedFile::new(input, u64::from(file.bytes), observer, errors));
    let mut output = destination
        .map(|path| {
            let output_path = path.join(&file.file);
            durable_fs::create_file(&output_path)
                .map_err(|io| io_failure_at(locate_error!((errors.storage)()), &io, &output_path))
        })
        .transpose()?;
    let mut digest = Sha256::new();
    let mut count = 0;
    let mut bytes = 0;
    let mut line = Vec::new();
    loop {
        line.clear();
        let read =
            (&mut input).take(u64::from(context.max_line_bytes) + 1).read_until(b'\n', &mut line).map_err(|error| {
                read_error(&error, || io_failure(locate_error!((errors.storage)(), "outbox.record_file.read"), &error))
            })?;
        if read == 0 {
            break;
        }
        if line.len() > context.max_line_bytes as usize || line.last() != Some(&b'\n') {
            return Err(locate_error!((errors.integrity)(), "outbox.record_file.row.line_framing"));
        }
        bytes += read as u64;
        count += 1;
        if bytes > u64::from(file.bytes) || count > file.rows {
            return Err(locate_error!((errors.integrity)(), "outbox.record_file.row.within_descriptor_bounds"));
        }
        let value: serde_json::Value = serde_json::from_slice(&line)
            .map_err(|_| locate_error!((errors.integrity)(), "outbox.record_file.row.json_decodes"))?;
        let row: ExportedRecord<Row> = serde_json::from_value(value.clone())
            .map_err(|_| locate_error!((errors.integrity)(), "outbox.record_file.row.shape_decodes"))?;
        let descriptor_mismatch = || locate_error!((errors.integrity)(), "outbox.record_file.row.matches_descriptor");
        if serde_json::to_value(&row)
            .map_err(|_| locate_error!((errors.integrity)(), "outbox.record_file.row.shape_encodes"))?
            != value
            || row.capture != *context.capture
            || row.format_version != EXPORT_FORMAT_VERSION
            || row.representation_version != REPRESENTATION_VERSION
            || row.batch_id != file.batch_id
            || row.record.stream() != file.stream
        {
            return Err(descriptor_mismatch());
        }
        let expected = ExportedRecord::new_in(context.source, context.capture, row.record.clone(), verification.owner)
            .map_err(|cause| match cause.diagnostic() {
                Some(_) => (errors.integrity)().with_diagnostic_from(&cause),
                None => locate_error!((errors.integrity)(), "outbox.record_file.row.reconstructs"),
            })?;
        if !row.record.is_valid() {
            return Err(descriptor_mismatch());
        }
        if expected != row || expected.payload_sha256()? != row.payload_sha256()? {
            return Err(locate_error!((errors.integrity)(), "outbox.record_file.row.matches_reconstruction"));
        }
        (context.validate_record)(&row.record).map_err(|cause| (errors.integrity)().with_diagnostic_from(&cause))?;
        verification.record(&row, errors)?;
        input.get_mut().observer.row(&row, count - 1)?;
        digest.update(&line);
        if let Some(output) = &mut output {
            output.write_all(&line).map_err(|io| io_failure(locate_error!((errors.storage)()), &io))?;
        }
    }
    input.get_mut().finish()?;
    let actual = digest.finalize().iter().map(|byte| format!("{byte:02x}")).collect::<String>();
    if bytes != u64::from(file.bytes) || count != file.rows || file.sha256.as_deref() != Some(&actual) {
        return Err(locate_error!((errors.integrity)(), "outbox.record_file.file.matches_descriptor"));
    }
    if let Some(output) = output {
        output.sync_all().map_err(|io| io_failure(locate_error!((errors.storage)()), &io))?;
    }
    Ok(())
}
pub(crate) struct ObservedFile<'a, O: ByteObserver + ?Sized> {
    input: File,
    length: u64,
    remaining: u64,
    errors: RecordFileErrors,
    pub observer: &'a mut O,
}
impl<'a, O: ByteObserver + ?Sized> ObservedFile<'a, O> {
    pub fn new(input: File, length: u64, observer: &'a mut O, errors: RecordFileErrors) -> Self {
        Self { input, length, remaining: length, observer, errors }
    }
    pub fn finish(&self) -> Result<()> {
        self.observer.check()?;
        if self.remaining != 0
            || self
                .input
                .metadata()
                .map_err(|io| {
                    io_failure(locate_error!((self.errors.storage)(), "outbox.record_file.finish.metadata"), &io)
                })?
                .len()
                != self.length
        {
            return Err(locate_error!((self.errors.integrity)(), "outbox.record_file.finish.length_stable"));
        }
        Ok(())
    }
}
impl<O: ByteObserver + ?Sized> Read for ObservedFile<'_, O> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.observer.check().map_err(io::Error::other)?;
        if self.remaining == 0 || bytes.is_empty() {
            return Ok(0);
        }
        let requested = bytes.len().min(usize::try_from(self.remaining).unwrap_or(usize::MAX));
        let allowed = self.observer.allowance(requested).map_err(io::Error::other)?.min(requested);
        if allowed == 0 {
            return Err(io::Error::other(locate_error!(DeliveryProblem::Capacity.error())));
        }
        let count = self.input.read(&mut bytes[..allowed])?;
        self.remaining -= count as u64;
        self.observer.charged(count).map_err(io::Error::other)?;
        Ok(count)
    }
}

pub(crate) fn read_error(error: &io::Error, storage_error: impl FnOnce() -> Error) -> Error {
    error.get_ref().and_then(|error| error.downcast_ref::<Error>()).cloned().unwrap_or_else(storage_error)
}
