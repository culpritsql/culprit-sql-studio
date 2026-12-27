//! Receipt validation binds an exact historical position to its authenticated capture.
use super::{CaptureDomain, ExportCapture, OriginalProjection, OriginalProjectionRecord, invalid};
use crate::analytical::evidence::{EvidenceCapture, EvidenceDomain, VerifiedEvidenceRecord};
use culprit_model::{
    CaptureIdentity, ErrorDetail, OriginalDigest, Result,
    derived_diagnosis::DerivedContextIssue,
    error::ReadInterval,
    error_detail::{DeliveryProblem, OutboxProblem},
    locate_error,
    time::ObservationBounds,
    valid_digest,
};
use culprit_protocol::{
    DiagnosticCapturePolicy, DiagnosticCaptureRef, DiagnosticEvidenceRef, EvidenceGap, ExportedRecord, RetainedRecord,
    TelemetryStream, captured_snapshot::CapturedStreamRows,
};
use std::{
    collections::{HashMap, HashSet},
    sync::OnceLock,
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

impl<D: EvidenceDomain> EvidenceCapture<D> {
    /// Link a focused row only when composing reports. A standalone report
    /// does not require the durable revision used to link its observation.
    pub fn focused_reference(&self) -> Result<Option<DiagnosticEvidenceRef>> {
        match self.records() {
            [] => Ok(None),
            [record] => from_record(self, record).map(Some),
            _ => Err(locate_error!(invalid())),
        }
    }

    /// Independent report inputs cannot reuse a range or the same original revision.
    /// Publishing to another destination changes the range ID, not the measurement.
    pub fn require_independent_inputs(&self, companions: &[Option<&Self>]) -> Result<()> {
        for (index, input) in companions.iter().enumerate() {
            let Some(input) = input else { continue };
            let mut earlier = std::iter::once(self).chain(companions[..index].iter().copied().flatten());
            if earlier.any(|other| input.range_id() == other.range_id() || input.capture() == other.capture()) {
                return Err(DeliveryProblem::InvalidContract.error());
            }
        }
        Ok(())
    }

    /// Selections from one range must pin the same acquisition, even when they request disjoint streams.
    pub fn check_shared_range(&self, companion: &Self) -> Result<()> {
        if self.range_id() == companion.range_id()
            && (self.capture() != companion.capture()
                || self.source() != companion.source()
                || self.capture_manifest_sha256() != companion.capture_manifest_sha256()
                || self.recovery_manifest_sha256() != companion.recovery_manifest_sha256()
                || self.collected_from() != companion.collected_from()
                || self.collected_until() != companion.collected_until())
        {
            return Err(DeliveryProblem::InvalidContract.error());
        }
        Ok(())
    }
}

/// Validate all selected streams, positions and digests before borrowing any retained payload.
/// This works identically on warehouse and local proofs, including non-head catalog inputs.
pub fn verified_range<D: EvidenceDomain>(
    original: &OriginalProjection<'_, D::Row>,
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
            && (record.row_ordinal().checked_sub(1) == Some(reference.row_ordinal)
                || record.row().record_id.as_deref() == Some(reference.record_id.as_str()))
    });
    let count = capture.captured_rows(reference.stream);
    let Some(record) = unique_position(reference, count, capture.gaps(), matches)? else { return Ok(None) };
    if from_record(capture, record)? != *reference {
        return Err(locate_error!(invalid()));
    }
    Ok(Some(record))
}

type Original<'a, Row> = &'a OriginalProjection<'a, Row>;
type ResolvedPosition<'a, Row> = (Original<'a, Row>, usize);

/// A replay selects immutable originals in caller order. Only streams used by a receipt
/// need an index. The index establishes position, never authority over the row's contents.
pub struct ReferenceIndex<'a, Row: RetainedRecord> {
    originals: &'a [Original<'a, Row>],
    captures: HashMap<&'a CaptureIdentity, Option<IndexedCapture<'a, Row>>>,
    refused: RefusedCaptures,
    not_here: &'a [RefusedOriginal],
}

/// The captures that can't be used for what is explained now, each with the reason.
pub type RefusedCaptures = HashMap<CaptureIdentity, culprit_model::Error>;

/// A capture that belongs to an analysis and that its reader refused, so that it isn't among the originals.
#[derive(Clone, Debug)]
pub struct RefusedOriginal {
    pub capture: DiagnosticCaptureRef,
    pub why: culprit_model::Error,
    /// What was read is what `capture` names, so what it says is wrong. Otherwise nobody can read it any more.
    pub is_intact: bool,
    /// When that was, if it says what the machines below the server had left. No incident refers to such a read, so only its
    /// time says which one goes without it.
    pub machines_at: Option<ReadInterval>,
}

impl RefusedOriginal {
    /// Nobody has looked at it: the captures before it took all the room of the analysis.
    pub fn no_room(capture: DiagnosticCaptureRef) -> Self {
        Self { capture, why: OutboxProblem::NoRoom.error(), is_intact: false, machines_at: None }
    }

    /// Whether nothing is known to be wrong with it.
    pub fn had_no_room(&self) -> bool {
        self.why.detail == Some(ErrorDetail::Outbox(OutboxProblem::NoRoom))
    }

    /// What the analysis as a whole says about it.
    pub fn context_issue(&self) -> DerivedContextIssue {
        if self.had_no_room() { DerivedContextIssue::ContextLimit } else { DerivedContextIssue::UnavailableOriginal }
    }
}

/// A capture selected by its manifest, with the positions of its rows.
pub struct IndexedCapture<'a, Row: RetainedRecord> {
    original: Original<'a, Row>,
    streams: HashMap<TelemetryStream, OnceLock<Option<Positions<'a>>>>,
}

#[derive(Default)]
struct Positions<'a> {
    by_ordinal: HashMap<u32, usize>,
    by_record: HashMap<&'a str, usize>,
}

impl<'a> Positions<'a> {
    fn index<Row: RetainedRecord + 'a>(original: Original<'a, Row>, stream: TelemetryStream) -> Option<Self> {
        let count = original.captured_rows(stream)?;
        let mut positions = Self::default();
        for (position, row) in original.records().iter().enumerate() {
            if row.row().record.stream() != stream {
                continue;
            }
            if row.row_ordinal() >= count
                || positions.by_ordinal.insert(row.row_ordinal(), position).is_some()
                || row.row().record_id.as_deref().is_some_and(|id| positions.by_record.insert(id, position).is_some())
            {
                return None;
            }
        }
        Some(positions)
    }

    fn lookup(&self, reference: &DiagnosticEvidenceRef) -> Result<Option<usize>> {
        let position = self.by_ordinal.get(&reference.row_ordinal);
        if position != self.by_record.get(reference.record_id.as_str()) {
            return Err(locate_error!(invalid()));
        }
        Ok(position.copied())
    }
}

impl<'a, Row: RetainedRecord + 'a> ReferenceIndex<'a, Row> {
    pub fn new(originals: &'a [Original<'a, Row>]) -> Self {
        let mut captures = HashMap::new();
        for &original in originals {
            let streams = original.selected_streams().map(|stream| (stream, OnceLock::new())).collect();
            // The same capture identity twice is ambiguous even if both manifests agree.
            captures
                .entry(original.capture())
                .and_modify(|entry| *entry = None)
                .or_insert(Some(IndexedCapture { original, streams }));
        }
        Self { originals, captures, refused: RefusedCaptures::new(), not_here: &[] }
    }

    /// Whoever asks for one of these gets the reason too, and not that nobody has it.
    pub fn with_refused(self, not_here: &'a [RefusedOriginal]) -> Self {
        Self { not_here, ..self }
    }

    /// The same originals for a reader that can't use some of them. Whoever asks for one of those gets the reason.
    pub fn refusing(&self, refused: RefusedCaptures) -> Self {
        Self { refused, not_here: self.not_here, ..Self::new(self.originals) }
    }

    /// Every original that isn't refused, in the caller's order.
    pub fn usable(&self) -> Vec<Original<'a, Row>> {
        let usable = |original: &&Original<'a, Row>| !self.refused.contains_key(original.capture());
        self.originals.iter().filter(usable).copied().collect()
    }

    pub fn refused(&self) -> &RefusedCaptures {
        &self.refused
    }

    /// Those that aren't among the originals, because whoever read them has refused them.
    pub fn refused_by_reader(&self) -> &'a [RefusedOriginal] {
        self.not_here
    }

    /// Whether somebody has read this very content now, usable or not. A capture with the same name and another digest is
    /// another one.
    pub fn holds(&self, reference: &DiagnosticCaptureRef) -> bool {
        let here = self.captures.get(&reference.capture).and_then(Option::as_ref);
        here.is_some_and(|here| here.original.original() == reference)
            || self.not_here.iter().any(|refused| refused.is_intact && refused.capture == *reference)
    }

    /// Why nobody can have this content, if its reader has refused it. Whoever asks for it under another scope gets the
    /// same reason, and not that nobody has it.
    fn refusal(&self, capture: &CaptureIdentity, manifest: &OriginalDigest) -> Option<culprit_model::Error> {
        let is_it = |refused: &&RefusedOriginal| {
            refused.capture.capture == *capture && refused.capture.manifest_sha256 == *manifest
        };
        self.not_here.iter().find(is_it).map(|refused| refused.why.clone())
    }

    fn selected(&self, capture: &CaptureIdentity) -> Result<Option<&IndexedCapture<'a, Row>>> {
        if let Some(reason) = self.refused.get(capture) {
            return Err(reason.clone());
        }
        let Some(selected) = self.captures.get(capture) else { return Ok(None) };
        let selected = selected.as_ref().ok_or_else(|| locate_error!(invalid()))?;
        if selected.streams.len() != selected.original.streams.len() {
            return Err(locate_error!(invalid()));
        }
        check_native_population(selected.original)?;
        Ok(Some(selected))
    }

    pub fn capture(&self, reference: &DiagnosticCaptureRef) -> Result<Option<&IndexedCapture<'a, Row>>> {
        if !reference.is_valid() {
            return Err(locate_error!(invalid()));
        }
        let Some(selected) = self.selected(&reference.capture)? else {
            return self.refusal(&reference.capture, &reference.manifest_sha256).map_or(Ok(None), Err);
        };
        if selected.original.original() != reference {
            return Err(locate_error!(invalid()));
        }
        Ok(Some(selected))
    }

    /// Authenticate each selected contribution in ancestry order. A whole-capture
    /// receipt can refer to an empty population, so it must be checked independently
    /// of row receipts. A native binding decides whether the row supports the episode.
    pub fn verify_ancestry<'r>(
        &self,
        expected: culprit_model::EngineId,
        ancestry: impl IntoIterator<Item = culprit_protocol::DiagnosticAncestryReference<'r>>,
        mut contributes: impl FnMut(&DiagnosticEvidenceRef, &Row::Source, &ExportedRecord<Row>) -> Result<bool>,
    ) -> Result<()> {
        use culprit_protocol::DiagnosticAncestryTarget;
        let mut checked = HashSet::new();
        for link in ancestry {
            match link.target {
                DiagnosticAncestryTarget::Capture(capture) => {
                    if self
                        .capture(capture)?
                        .is_some_and(|selected| Row::source_owner(selected.original.source()) != expected)
                    {
                        return Err(locate_error!(invalid()));
                    }
                }
                DiagnosticAncestryTarget::Record(reference) => {
                    if !checked.insert(reference) {
                        continue;
                    }
                    let Some((original, position)) = self.resolve(reference)? else { continue };
                    let source = original.source();
                    let row = original.records()[position].row();
                    let mut owners = super::OriginalOwners::default();
                    owners.include(source, [row]).map_err(|_| locate_error!(invalid()))?;
                    if Row::source_owner(source) != expected
                        || !owners.agree_with(expected.clone())
                        || !contributes(reference, source, row)?
                    {
                        return Err(locate_error!(invalid()));
                    }
                }
            }
        }
        Ok(())
    }

    /// Missing originals, unselected streams and explicit gaps cannot supply a row.
    /// Once selected, the receipt must match both its ordinal and its canonical payload.
    pub fn resolve(&self, reference: &DiagnosticEvidenceRef) -> Result<Option<ResolvedPosition<'a, Row>>> {
        let Some(selected) = self.selected(&reference.capture)? else {
            if !reference.is_valid() {
                return Err(locate_error!(invalid()));
            }
            return self.refusal(&reference.capture, &reference.manifest_sha256).map_or(Ok(None), Err);
        };
        Ok(selected.position(reference)?.map(|position| (selected.original, position)))
    }
}

impl<'a, Row: RetainedRecord + 'a> IndexedCapture<'a, Row> {
    pub fn projection(&self) -> Original<'a, Row> {
        self.original
    }

    fn position(&self, reference: &DiagnosticEvidenceRef) -> Result<Option<usize>> {
        let original = self.original;
        if !reference.is_valid() || !reference.belongs_to(original.original()) {
            return Err(locate_error!(invalid()));
        }
        let Some(index) = self.streams.get(&reference.stream) else { return Ok(None) };
        let positions = index
            .get_or_init(|| Positions::index(original, reference.stream))
            .as_ref()
            .ok_or_else(|| locate_error!(invalid()))?;
        let matches = positions.lookup(reference)?.into_iter();
        let count = original.captured_rows(reference.stream);
        let Some(position) = unique_position(reference, count, original.gaps(), matches)? else { return Ok(None) };
        let actual = original.reference(position).map_err(|_| locate_error!(invalid()))?;
        if &actual != reference {
            return Err(locate_error!(invalid()));
        }
        Ok(Some(position))
    }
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
pub(crate) fn stream_complete<D: RetainedRecord>(
    original: &OriginalProjection<'_, D>,
    stream: TelemetryStream,
) -> bool {
    original.selected_streams().any(|selected| selected == stream)
        && !original.gaps().iter().any(|gap| gap.stream.is_none_or(|missing| missing == stream))
}

/// Replay the original positions and payloads under their authenticated source.
/// A physically valid fragment can lack a diagnostic record ID, so use the row
/// receipt directly instead of requiring a resolved diagnostic reference.
pub fn validate_projection<Row: RetainedRecord>(
    original: &OriginalProjection<'_, Row>,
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
        for (_, row) in ordered_positions(original, stream)? {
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

/// The index in the supplied capture stays attached when we restore stream order.
/// A sparse archive or an interleaved stream can make it differ from the native ordinal.
pub(super) type SelectedRows<'a, Row> = Vec<(usize, &'a OriginalProjectionRecord<'a, ExportedRecord<Row>>)>;

/// Order one selected stream by the original zero-based ordinal. A gap can withhold positions,
/// but cannot renumber them, supply another capture's row, or turn a missing stream into an empty one.
pub(crate) fn ordered_stream<'a, Row: RetainedRecord>(
    original: &'a OriginalProjection<'a, Row>,
    stream: TelemetryStream,
) -> Result<SelectedRows<'a, Row>> {
    if !original.selected_streams().any(|selected| selected == stream) {
        return Err(DeliveryProblem::UnsupportedSchema.error());
    }
    let selected = ordered_positions(original, stream)?;
    for (_, row) in &selected {
        if row.row().payload_sha256()? != row.native_payload_sha256() {
            return Err(locate_error!(invalid()));
        }
    }
    Ok(selected)
}

/// A partially reopened response can corroborate an individual row. Only a
/// complete population can prove a missing point or reconstruct the whole answer.
pub struct AnswerRows<'a, Row> {
    entries: Vec<(DiagnosticEvidenceRef, &'a ExportedRecord<Row>)>,
    complete: bool,
}

impl<'a, Row> AnswerRows<'a, Row> {
    pub fn entries(&self) -> impl Iterator<Item = (&DiagnosticEvidenceRef, &'a ExportedRecord<Row>)> {
        self.entries.iter().map(|(receipt, row)| (receipt, *row))
    }

    pub fn is_complete(&self) -> bool {
        self.complete
    }
}

/// Authenticate each selected stream before applying the same native row
/// selection used by the local journal. Missing streams provide no evidence.
pub fn answer_rows<'a, D, P>(
    original: &'a OriginalProjection<'a, D::Row>,
    focus: &P::Focus,
) -> Result<Option<AnswerRows<'a, D::Row>>>
where
    D: EvidenceDomain,
    P: DiagnosticCapturePolicy<Description = D::Source, Row = D::Row>,
{
    let streams = D::streams(original.source());
    if streams.iter().any(|&stream| !original.selected_streams().any(|selected| selected == stream)) {
        return Ok(None);
    }
    if streams.is_empty() || original.selected_streams().count() != streams.len() {
        return Err(locate_error!(invalid()));
    }

    let mut rows = Vec::new();
    let mut examined = 0;
    for &stream in streams {
        for (_, row) in ordered_stream(original, stream)? {
            examined += 1;
            if P::retains_record(focus, &row.row().record) {
                let receipt = row.reference(original.source(), original.original())?;
                rows.push((receipt, row.row()));
            }
        }
    }
    if examined != original.records().len() {
        return Err(locate_error!(invalid()));
    }
    Ok(Some(AnswerRows { entries: rows, complete: original.is_read_complete() }))
}

/// Reconstruct the canonical receipt once per supplied row, before passing its original
/// position or payload to any typed projection. Empty reads still bind the source.
pub(super) fn project_stream<'a, Row: RetainedRecord, Entry>(
    original: &'a OriginalProjection<'a, Row>,
    stream: TelemetryStream,
    declared_rows: u32,
    mut project: impl FnMut(usize, &'a ExportedRecord<Row>, DiagnosticEvidenceRef) -> Result<Entry>,
) -> Result<Vec<Entry>> {
    if original.selected_streams().filter(|selected| *selected == stream).count() != 1
        || original.captured_rows(stream) != Some(declared_rows)
    {
        return Err(locate_error!(invalid()));
    }
    let rows = ordered_positions(original, stream)?;
    require_original::<Row>(
        original.source(),
        original.original(),
        &CapturedStreamRows { stream, rows: declared_rows },
        rows.is_empty(),
    )?;
    rows.into_iter()
        .map(|(position, row)| {
            let receipt = row.reference(original.source(), original.original())?;
            project(position, row.row(), receipt)
        })
        .collect()
}

fn require_original<Row: RetainedRecord>(
    source: &Row::Source,
    original: &DiagnosticCaptureRef,
    population: &CapturedStreamRows,
    empty: bool,
) -> Result<()> {
    if !original.is_valid()
        || Row::receipt_scope_id(source)? != original.source_scope_id
        || Row::declared_population(source).as_ref().is_some_and(|declared| declared != population)
    {
        return Err(locate_error!(invalid()));
    }
    if empty {
        culprit_protocol::require_capture_owner(source, &Row::source_owner(source))?;
    }
    Ok(())
}

/// Typed projections of a single authenticated stream, ordered by original ordinal.
/// Selection can be sparse. A report's sort order never becomes a source position.
pub struct ReferencedRows<'a, T> {
    entries: Vec<(&'a T, DiagnosticEvidenceRef)>,
    read_complete: bool,
}

impl<'a, T> ReferencedRows<'a, T> {
    /// A journal can supply detached exports from one original batch, including
    /// sparse rows in transport order. Authenticate their owner even for an empty read.
    pub fn from_exports<Row: RetainedRecord + 'a>(
        source: &Row::Source,
        original: &DiagnosticCaptureRef,
        population: CapturedStreamRows,
        rows: &[(&'a ExportedRecord<Row>, u32)],
        read_complete: bool,
        project: impl Fn(&'a ExportedRecord<Row>) -> Result<&'a T>,
    ) -> Result<Self> {
        require_original::<Row>(source, original, &population, rows.is_empty())?;
        if rows.len() > population.rows as usize || (read_complete && rows.len() != population.rows as usize) {
            return Err(locate_error!(invalid()));
        }
        let mut entries = Vec::with_capacity(rows.len());
        for &(row, ordinal) in rows {
            if row.capture != original.capture || ordinal >= population.rows || row.record.stream() != population.stream
            {
                return Err(locate_error!(invalid()));
            }
            let receipt = DiagnosticEvidenceRef::from_export(source, &original.manifest_sha256, row, ordinal)?;
            entries.push((project(row)?, receipt));
        }
        entries.sort_unstable_by_key(|(_, receipt)| receipt.row_ordinal);
        Self::selected(entries, read_complete)
    }

    pub fn bind<Row: RetainedRecord + 'a>(
        original: &'a OriginalProjection<'a, Row>,
        stream: TelemetryStream,
        declared_rows: u32,
        project: impl Fn(&'a ExportedRecord<Row>) -> Result<&'a T>,
    ) -> Result<Self> {
        let entries = project_stream(original, stream, declared_rows, |_, row, receipt| Ok((project(row)?, receipt)))?;
        Self::selected(entries, original.is_read_complete())
    }

    fn selected(entries: Vec<(&'a T, DiagnosticEvidenceRef)>, read_complete: bool) -> Result<Self> {
        if !DiagnosticEvidenceRef::are_distinct(entries.iter().map(|(_, receipt)| receipt)) {
            return Err(locate_error!(invalid()));
        }
        Ok(Self { entries, read_complete })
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

fn check_native_population<Row: RetainedRecord>(original: &OriginalProjection<'_, Row>) -> Result<()> {
    if Row::declared_population(original.source())
        .is_some_and(|native| !native.agrees_with(original.streams.iter().copied()))
    {
        return Err(locate_error!(invalid()));
    }
    Ok(())
}

fn ordered_positions<'a, Row: RetainedRecord>(
    original: &'a OriginalProjection<'a, Row>,
    stream: TelemetryStream,
) -> Result<SelectedRows<'a, Row>> {
    check_native_population(original)?;
    let count = original.captured_rows(stream).ok_or_else(|| locate_error!(invalid()))?;
    let mut selected = original
        .records()
        .iter()
        .enumerate()
        .filter(|(_, row)| row.row().record.stream() == stream)
        .collect::<Vec<_>>();
    selected.sort_unstable_by_key(|(_, row)| row.row_ordinal());
    if (stream_complete(original, stream) && selected.len() != count as usize)
        || selected.windows(2).any(|pair| pair[0].1.row_ordinal() == pair[1].1.row_ordinal())
    {
        return Err(locate_error!(invalid()));
    }
    for (_, row) in &selected {
        let export = row.row();
        if row.row_ordinal() >= count || export.capture != original.original().capture {
            return Err(locate_error!(invalid()));
        }
    }
    Ok(selected)
}
