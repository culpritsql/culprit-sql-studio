//! Receipt validation binds an exact historical position to its authenticated capture.
use super::{
    CaptureDomain, ExportCapture, ExportProjection, OriginalProjection, OriginalProjectionRecord,
    OriginalProjectionTypes, invalid,
};
use crate::analytical::evidence::{EvidenceCapture, EvidenceDomain, VerifiedEvidenceRecord};
use culprit_model::{Result, error_detail::DeliveryProblem, locate_error, time::ObservationBounds, valid_digest};
use culprit_protocol::{
    DiagnosticCaptureRef, DiagnosticEvidenceRef, EvidenceGap, ExportedRecord, RetainedRecord, TelemetryStream,
};

pub fn validate_capture<D: EvidenceDomain>(capture: &EvidenceCapture<D>) -> Result<()> {
    if !valid_digest(capture.range_id())
        || !valid_digest(capture.recovery_manifest_sha256())
        || !valid_digest(capture.capture_manifest_sha256())
        || ObservationBounds::new(capture.collected_from(), capture.collected_until()).is_none()
    {
        return Err(locate_error!(invalid()));
    }
    Ok(())
}

/// Validate all selected streams, positions and digests before borrowing any retained payload.
/// This works identically on warehouse and local proofs, including non-head catalog inputs.
pub fn verified_range<D: EvidenceDomain>(
    original: &dyn OriginalProjection<ExportProjection<D::Row>>,
) -> Result<culprit_protocol::CapturedRange> {
    let source = original.source();
    let range = D::captured_range(source)?;
    validate_projection(original, &range.scope_id, D::streams(source))?;
    Ok(range)
}

/// An authenticated whole-capture pointer uses the original scope even after a partial selection.
pub fn from_capture<D: EvidenceDomain>(capture: &EvidenceCapture<D>) -> Result<DiagnosticCaptureRef> {
    validate_capture(capture)?;
    Ok(DiagnosticCaptureRef {
        capture: capture.capture().clone(),
        manifest_sha256: capture.capture_manifest_sha256().into(),
        source_scope_id: D::captured_range(capture.source())?.scope_id,
    })
}
pub fn from_record<D: EvidenceDomain>(
    capture: &EvidenceCapture<D>,
    record: &VerifiedEvidenceRecord<D::Row>,
) -> Result<DiagnosticEvidenceRef> {
    if record.row().capture != *capture.capture() {
        return Err(locate_error!(invalid()));
    }
    record.reference(capture.source(), capture.capture_manifest_sha256())
}

/// An exact historical pointer must match the independently authenticated original, never a latest same-name source.
pub fn validate_capture_reference<D: EvidenceDomain>(
    capture: &EvidenceCapture<D>,
    reference: &DiagnosticCaptureRef,
) -> Result<()> {
    validate_capture(capture)?;
    if !reference.is_valid()
        || capture.capture() != &reference.capture
        || capture.capture_manifest_sha256() != reference.manifest_sha256
        || D::captured_range(capture.source())?.scope_id != reference.source_scope_id
    {
        return Err(locate_error!(invalid()));
    }
    Ok(())
}

/// A read gap may withhold this row; an actually returned different row at its original position is an integrity error.
pub fn selected_record<'a, D: EvidenceDomain>(
    capture: &'a EvidenceCapture<D>,
    reference: &DiagnosticEvidenceRef,
) -> Result<Option<&'a VerifiedEvidenceRecord<D::Row>>> {
    if !reference.is_valid() {
        return Err(locate_error!(invalid()));
    }
    validate_capture_reference(capture, &reference.capture_ref())?;
    let matches = capture.records().iter().filter(|record| {
        record.row().record.stream() == reference.stream
            && record.row_ordinal().checked_sub(1) == Some(reference.row_ordinal)
    });
    let count = capture.captured_rows(reference.stream);
    let Some(record) = unique_position(reference, count, capture.gaps(), matches)? else { return Ok(None) };
    if from_record(capture, record)? != *reference {
        return Err(locate_error!(invalid()));
    }
    Ok(Some(record))
}

type ResolvedPosition<'a, Row> = (&'a dyn OriginalProjection<ExportProjection<Row>>, usize);

/// A referenced original or family may not have been opened. Once selected,
/// resolve the exact native row and retain its position in the caller's slice.
pub fn resolve<'a, Row: RetainedRecord>(
    originals: &[&'a dyn OriginalProjection<ExportProjection<Row>>],
    reference: &DiagnosticEvidenceRef,
) -> Result<Option<ResolvedPosition<'a, Row>>> {
    if !reference.is_valid() {
        return Err(locate_error!(invalid()));
    }
    let mut matching = originals.iter().copied().filter(|original| original.capture() == &reference.capture);
    let Some(original) = matching.next() else { return Ok(None) };
    if matching.next().is_some() || original.original() != &reference.capture_ref() {
        return Err(locate_error!(invalid()));
    }
    if !original.selected_streams().any(|stream| stream == reference.stream) {
        return Ok(None);
    }
    let matches =
        original.records().iter().enumerate().filter(|(_, row)| {
            row.row().record.stream() == reference.stream && row.row_ordinal() == reference.row_ordinal
        });
    let count = original.captured_rows(reference.stream);
    let Some((position, row)) = unique_position(reference, count, original.gaps(), matches)? else {
        return Ok(None);
    };
    // A public projection cannot attest to its own payload by supplying a copied hash.
    let actual = ExportProjection::<Row>::reference(original.source(), original.original(), row)
        .map_err(|_| locate_error!(invalid()))?;
    if &actual != reference {
        return Err(locate_error!(invalid()));
    }
    Ok(Some((original, position)))
}

/// The pointer is zero-based. Warehouse gaps use the one-based batch ordinal.
/// A broader gap can withhold the batch or capture, never justify a nonexistent row.
fn unique_position<T>(
    reference: &DiagnosticEvidenceRef,
    captured_rows: Option<u32>,
    gaps: &[EvidenceGap],
    mut matches: impl Iterator<Item = T>,
) -> Result<Option<T>> {
    if captured_rows.is_none_or(|count| reference.row_ordinal >= count) {
        return Err(locate_error!(invalid()));
    }
    if let Some(record) = matches.next() {
        if matches.next().is_some() {
            return Err(locate_error!(invalid()));
        }
        return Ok(Some(record));
    }
    let withheld = gaps.iter().any(|gap| {
        gap.stream.is_none_or(|stream| stream == reference.stream)
            && gap.batch_id.as_ref().is_none_or(|batch| batch == &reference.batch_id)
            && gap.row_ordinal.is_none_or(|ordinal| ordinal.checked_sub(1) == Some(reference.row_ordinal))
    });
    if !withheld {
        return Err(locate_error!(invalid()));
    }
    Ok(None)
}

/// An unrequested family has no measurement. A gap in another family leaves this one intact.
pub(crate) fn stream_complete<D: OriginalProjectionTypes>(
    original: &dyn OriginalProjection<D>,
    stream: TelemetryStream,
) -> bool {
    original.selected_streams().any(|selected| selected == stream)
        && !original.gaps().iter().any(|gap| gap.stream.is_none_or(|missing| missing == stream))
}

/// Replay the original positions and payloads under their authenticated source.
/// A physically valid fragment can lack a diagnostic record ID, so use the row
/// receipt directly instead of requiring a resolved diagnostic reference.
pub fn validate_projection<Row: RetainedRecord>(
    original: &dyn OriginalProjection<ExportProjection<Row>>,
    scope_id: &str,
    streams: &[TelemetryStream],
) -> Result<()> {
    let capture = original.original();
    if !capture.is_valid()
        || capture.source_scope_id != scope_id
        || ObservationBounds::new(original.collected_from(), original.collected_until()).is_none()
    {
        return Err(locate_error!(invalid()));
    }
    let domain = ExportCapture::<Row>::new();
    let mut selected = Vec::new();
    let mut admitted = 0;
    for stream in original.selected_streams() {
        if !streams.contains(&stream) || selected.contains(&stream) {
            return Err(locate_error!(invalid()));
        }
        selected.push(stream);
        for row in ordered_positions(original, stream)? {
            let ordinal = row.row_ordinal().checked_add(1).ok_or_else(|| locate_error!(invalid()))?;
            if domain.receipt(row.row(), ordinal)?.payload_digest != row.native_payload_sha256()
                || !domain.matches_source(original.source(), &capture.capture, row.row())?
            {
                return Err(locate_error!(invalid()));
            }
            admitted += 1;
        }
    }
    if selected.is_empty() || admitted != original.records().len() {
        return Err(locate_error!(invalid()));
    }
    Ok(())
}

type SelectedRows<'a, Row> = Vec<&'a OriginalProjectionRecord<'a, ExportedRecord<Row>>>;

/// Order one selected stream by the original zero-based ordinal. A gap can withhold positions,
/// but cannot renumber them, supply another capture's row, or turn a missing stream into an empty one.
pub fn ordered_stream<Row: RetainedRecord>(
    original: &dyn OriginalProjection<ExportProjection<Row>>,
    stream: TelemetryStream,
) -> Result<SelectedRows<'_, Row>> {
    if !original.selected_streams().any(|selected| selected == stream) {
        return Err(DeliveryProblem::UnsupportedSchema.error());
    }
    let selected = ordered_positions(original, stream)?;
    for row in &selected {
        if row.row().payload_sha256()? != row.native_payload_sha256() {
            return Err(locate_error!(invalid()));
        }
    }
    Ok(selected)
}

/// Typed projections of a single authenticated stream, ordered by original ordinal.
/// Selection can be sparse. A report's sort order never becomes a source position.
pub struct ReferencedRows<'a, T> {
    entries: Vec<(&'a T, DiagnosticEvidenceRef)>,
    read_complete: bool,
}

impl<'a, T> ReferencedRows<'a, T> {
    pub fn bind<Row: RetainedRecord + 'a>(
        original: &'a dyn OriginalProjection<ExportProjection<Row>>,
        stream: TelemetryStream,
        declared_rows: u32,
        project: impl Fn(&'a ExportedRecord<Row>) -> Result<&'a T>,
    ) -> Result<Self> {
        if original.selected_streams().filter(|selected| *selected == stream).count() != 1
            || original.captured_rows(stream) != Some(declared_rows)
        {
            return Err(locate_error!(invalid()));
        }
        let rows = ordered_positions(original, stream)?;
        let mut entries = Vec::with_capacity(rows.len());
        for row in rows {
            let receipt = ExportProjection::<Row>::reference(original.source(), original.original(), row)?;
            entries.push((project(row.row())?, receipt));
        }
        Ok(Self { entries, read_complete: original.is_read_complete() })
    }

    pub fn entries(&self) -> &[(&'a T, DiagnosticEvidenceRef)] {
        &self.entries
    }

    pub fn is_read_complete(&self) -> bool {
        self.read_complete
    }

    pub fn resolve(&self, original: &DiagnosticEvidenceRef) -> Result<&'a T> {
        let index = self
            .entries
            .binary_search_by_key(&original.row_ordinal, |(_, receipt)| receipt.row_ordinal)
            .map_err(|_| locate_error!(invalid()))?;
        let (entry, receipt) = &self.entries[index];
        if receipt != original {
            return Err(locate_error!(invalid()));
        }
        Ok(entry)
    }
}

fn ordered_positions<Row: RetainedRecord>(
    original: &dyn OriginalProjection<ExportProjection<Row>>,
    stream: TelemetryStream,
) -> Result<SelectedRows<'_, Row>> {
    let count = original.captured_rows(stream).ok_or_else(|| locate_error!(invalid()))?;
    let mut selected = original.records().iter().filter(|row| row.row().record.stream() == stream).collect::<Vec<_>>();
    selected.sort_unstable_by_key(|row| row.row_ordinal());
    if (stream_complete(original, stream) && selected.len() != count as usize)
        || selected.windows(2).any(|pair| pair[0].row_ordinal() == pair[1].row_ordinal())
    {
        return Err(locate_error!(invalid()));
    }
    for row in &selected {
        let export = row.row();
        if row.row_ordinal() >= count || export.capture != original.original().capture {
            return Err(locate_error!(invalid()));
        }
    }
    Ok(selected)
}
