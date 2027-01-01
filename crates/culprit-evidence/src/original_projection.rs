//! A shared view over local journal and analytical archive rows. Read authority stays with the reader.
use crate::analytical::evidence::{EvidenceCapture, EvidenceDomain};
use culprit_model::{CaptureIdentity, Result, Roster, error_detail::DeliveryProblem, locate_error};
use culprit_protocol::{
    DiagnosticCaptureRef, DiagnosticEvidenceRef, EvidenceGap, ExportedRecord, MAX_SYNTHESIS_CAPTURES,
    ReferenceCoverage, ReplaySource, RetainedRecord, TelemetryStream, derived_diagnosis::JUDGED_INPUT,
};

pub mod activity;
pub mod analysis;
pub mod catalog;
pub mod changes;
pub mod cleanup;
pub mod commit_pipeline;
pub mod context;
pub mod coverage;
pub mod deadlocks;
mod domain;
pub mod finding;
mod proof;
pub mod query_history;
pub mod references;
pub mod reopened;
pub mod revisions;
pub mod settings;
pub mod state;
pub mod statements;
#[cfg(test)]
pub(crate) mod test_support;
pub mod wait_intervals;
pub mod waits;
pub mod window;
pub use proof::{OriginalOwners, OriginalProjectionRecord, validate_native_records_in};

use references::RefusedOriginal;

pub use domain::{CaptureDomain, RecordBinding};
pub(crate) use domain::{ExportCapture, authenticate_row};

/// Caller-ordered originals with distinct capture identities. The selection borrows existing
/// receipts. It cannot grant access to another reader or substitute a derived report for a source.
pub struct SelectedOriginals<'a, D: RetainedRecord> {
    originals: &'a [&'a OriginalProjection<'a, D>],
    primary: &'a OriginalProjection<'a, D>,
    refused: &'a [RefusedOriginal],
}

impl<'a, D: RetainedRecord> SelectedOriginals<'a, D> {
    pub fn check(originals: &'a [&'a OriginalProjection<'a, D>]) -> Result<Self>
    where
        D::Source: ReplaySource,
    {
        let primary = *originals.get(usize::from(JUDGED_INPUT)).ok_or_else(|| locate_error!(invalid()))?;
        if originals.len() > MAX_SYNTHESIS_CAPTURES {
            return Err(locate_error!(invalid()));
        }
        for (index, original) in originals.iter().enumerate() {
            if !original.original().is_valid()
                || original.source().replay_origin().is_none()
                || originals[..index].iter().any(|before| before.capture() == original.capture())
            {
                return Err(locate_error!(invalid()));
            }
        }
        Ok(Self { originals, primary, refused: &[] })
    }

    /// The same with those that their reader refused, so that whatever rests on one can say why it's missing.
    pub fn with_refused(self, refused: &'a [RefusedOriginal]) -> Result<Self> {
        let is_here = |one: &RefusedOriginal| self.originals.iter().any(|original| *original.original() == one.capture);
        if refused.iter().any(|one| !one.capture.is_valid() || is_here(one)) {
            return Err(locate_error!(invalid()));
        }
        Ok(Self { refused, ..self })
    }

    pub fn refused(&self) -> &'a [RefusedOriginal] {
        self.refused
    }

    pub fn primary(&self) -> &'a OriginalProjection<'a, D> {
        self.primary
    }

    /// What the judged one is compared with. Each has its number among the inputs of the analysis.
    pub fn others(&self) -> impl Iterator<Item = (usize, &'a OriginalProjection<'a, D>)> + use<'a, D> {
        let numbered = self.originals.iter().copied().enumerate();
        numbered.filter(|(input, _)| *input != usize::from(JUDGED_INPUT))
    }

    pub fn all(&self) -> &'a [&'a OriginalProjection<'a, D>] {
        self.originals
    }
}

/// Admit the selected rows after the reader has authenticated their receipt and membership.
pub fn admit_records_in<'a, Row: culprit_protocol::RetainedRecord + 'a>(
    source: &Row::Source,
    rows: impl IntoIterator<Item = &'a culprit_protocol::ExportedRecord<Row>>,
    roster: &Roster,
) -> Result<()> {
    let mut owners = OriginalOwners::default();
    owners.include(source, rows)?;
    owners.admit(roster)
}

impl OriginalOwners {
    pub fn include<'a, Row: culprit_protocol::RetainedRecord + 'a>(
        &mut self,
        source: &Row::Source,
        rows: impl IntoIterator<Item = &'a culprit_protocol::ExportedRecord<Row>>,
    ) -> Result<()> {
        self.include_in(&ExportCapture::<Row>::new(), source, rows)
    }
}

/// Complete the owner walk for the entire caller-selected batch before consulting the roster.
pub fn admit_captures_in<'a, D: EvidenceDomain>(
    captures: impl IntoIterator<Item = &'a EvidenceCapture<D>>,
    roster: &Roster,
) -> Result<()> {
    admit_selection(captures, roster, |owners, capture| {
        owners.include(capture.source(), capture.records().iter().map(|row| row.row()))
    })
}

/// A local journal proof and an analytical archive proof have the same owner semantics.
pub fn admit_originals_in<Row: culprit_protocol::RetainedRecord>(
    originals: &[&OriginalProjection<'_, Row>],
    roster: &Roster,
) -> Result<()> {
    admit_selection(originals.iter().copied(), roster, |owners, original| {
        owners.include(original.source(), original.records().iter().map(|row| row.row()))
    })
}

fn admit_selection<Read>(
    reads: impl IntoIterator<Item = Read>,
    roster: &Roster,
    include: impl Fn(&mut OriginalOwners, Read) -> Result<()>,
) -> Result<()> {
    let mut owners = OriginalOwners::default();
    for read in reads {
        include(&mut owners, read)?;
    }
    owners.admit(roster)
}

/// Validate row-to-original structure independently of the caller's roster.
pub fn validate_native_records<'a, Row: culprit_protocol::RetainedRecord + 'a>(
    source: &Row::Source,
    rows: impl IntoIterator<Item = &'a culprit_protocol::ExportedRecord<Row>>,
) -> Result<()> {
    validate_native_records_in(&ExportCapture::<Row>::new(), source, rows)
}

/// Input to pure analysis. The values describe an original but grant no proof of custody.
/// Readers authenticate the selection before use. Ordinals are zero-based in the original
/// stream, independent of the order in which the records were delivered.
#[derive(Clone)]
pub struct OriginalProjection<'a, Row: RetainedRecord> {
    pub source: &'a Row::Source,
    pub receipt: DiagnosticCaptureRef,
    pub rows: Vec<OriginalProjectionRecord<'a, ExportedRecord<Row>>>,
    pub coverage: &'a ReferenceCoverage,
    pub streams: Vec<(TelemetryStream, u32)>,
    pub collected_from: &'a str,
    pub collected_until: &'a str,
    pub gaps: &'a [EvidenceGap],
}

impl<'a, Row: RetainedRecord> OriginalProjection<'a, Row> {
    pub fn source(&self) -> &'a Row::Source {
        self.source
    }

    pub fn original(&self) -> &DiagnosticCaptureRef {
        &self.receipt
    }

    pub fn records(&self) -> &[OriginalProjectionRecord<'a, ExportedRecord<Row>>] {
        &self.rows
    }

    pub fn reference_coverage(&self) -> &'a ReferenceCoverage {
        self.coverage
    }

    pub fn captured_rows(&self, stream: TelemetryStream) -> Option<u32> {
        self.streams.iter().find_map(|(known, rows)| (*known == stream).then_some(*rows))
    }

    pub fn selected_streams(&self) -> impl Iterator<Item = TelemetryStream> + '_ {
        self.streams.iter().map(|(stream, _)| *stream)
    }

    pub fn collected_from(&self) -> &'a str {
        self.collected_from
    }

    pub fn collected_until(&self) -> &'a str {
        self.collected_until
    }

    pub fn gaps(&self) -> &'a [EvidenceGap] {
        self.gaps
    }

    pub fn capture(&self) -> &CaptureIdentity {
        &self.receipt.capture
    }

    pub fn capture_manifest_sha256(&self) -> &str {
        &self.receipt.manifest_sha256
    }

    pub fn is_read_complete(&self) -> bool {
        self.gaps.is_empty()
    }

    pub fn reference(&self, position: usize) -> Result<DiagnosticEvidenceRef> {
        let row = self.rows.get(position).ok_or_else(|| locate_error!(invalid()))?;
        row.reference(self.source, &self.receipt)
    }
}

impl<D: EvidenceDomain> EvidenceCapture<D> {
    fn selected_count(&self, stream: TelemetryStream) -> Result<u32> {
        self.captured_rows(stream).ok_or_else(|| locate_error!(invalid()))
    }

    /// Existing warehouse intake remains responsible for publication, row proof, EOF and recovery authentication.
    pub fn verified_original(&self) -> Result<OriginalProjection<'_, D::Row>> {
        let source = self.source();
        let original = DiagnosticCaptureRef {
            capture: self.capture().clone(),
            manifest_sha256: self.capture_manifest_sha256().into(),
            source_scope_id: D::captured_range(source)?.scope_id,
        };
        if !original.is_valid() {
            return Err(locate_error!(invalid()));
        }
        let rows = self
            .records()
            .iter()
            .map(|row| {
                if row.batch_id() != row.row().batch_id || row.row().capture != *self.capture() {
                    return Err(locate_error!(invalid()));
                }
                Ok(OriginalProjectionRecord::new(
                    row.row(),
                    row.row_ordinal().checked_sub(1).ok_or_else(|| locate_error!(invalid()))?,
                    row.native_payload_sha256().into(),
                ))
            })
            .collect::<Result<Vec<_>>>()?;
        let captured_rows = self
            .families()
            .iter()
            .map(|family| {
                let stream = family.stream();
                Ok((stream, self.selected_count(stream)?))
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(OriginalProjection {
            source,
            receipt: original,
            rows,
            coverage: self.reference_coverage(),
            streams: captured_rows,
            collected_from: self.collected_from(),
            collected_until: self.collected_until(),
            gaps: self.gaps(),
        })
    }
}
/// A caller interpreting native evidence reports an integrity failure while
/// preserving the original diagnostic site, or locating an unannotated refusal.
pub fn remap_integrity(
    cause: &culprit_model::Error,
    locate: impl FnOnce(culprit_model::Error) -> culprit_model::Error,
) -> culprit_model::Error {
    let error = invalid();
    if cause.diagnostic().is_some() { error.with_diagnostic_from(cause) } else { locate(error) }
}

/// What was read for one answer, or why that can't be used. An error of the store or a stopped step says nothing about what
/// was read, so it stays an error and ends the work.
pub fn usable<T>(read: Result<T>) -> Result<std::result::Result<T, culprit_model::Error>> {
    match read {
        Err(reason) if !reason.ends_the_work() => Ok(Err(reason)),
        read => read.map(Ok),
    }
}

fn invalid() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{EngineId, EngineOwners, EngineRefusal, OwnerVisitor, OwnerWalkResult};

    use crate::analytical::{
        catalog::PhysicalCatalog,
        test_support::{FixtureRecovery, FixtureRow, JsonProjection},
    };
    use culprit_model::{CaptureIdentity, CaptureRevision, derived_diagnosis::DerivedContextIssue};

    pub(super) fn receipt(observation: &str, owner: &str, epoch: &str, sequence: &str) -> DiagnosticCaptureRef {
        DiagnosticCaptureRef {
            capture: CaptureIdentity {
                observation_id: observation.into(),
                revision: Some(CaptureRevision {
                    outbox_id: owner.into(),
                    owner_epoch: epoch.into(),
                    sequence: sequence.into(),
                }),
            },
            source_scope_id: "a".repeat(64),
            manifest_sha256: "b".repeat(64).into(),
        }
    }

    /// The row of a fixture as it was captured, at this place in its stream.
    pub(super) fn captured(fixture: &FixtureRecovery, ordinal: u32) -> OriginalProjection<'_, FixtureRow> {
        let FixtureRecovery { manifest, row, .. } = fixture;
        let digest = &manifest.capture_manifest_sha256;
        let reference = DiagnosticEvidenceRef::from_export(&manifest.source, digest, row, ordinal).unwrap();
        OriginalProjection {
            source: &manifest.source,
            receipt: reference.capture_ref(),
            rows: vec![OriginalProjectionRecord::new(row, ordinal, reference.payload_sha256.as_str().to_owned())],
            coverage: &manifest.reference_coverage,
            streams: vec![(TelemetryStream::ResourceSamples, 1)],
            collected_from: &manifest.collected_from,
            collected_until: &manifest.collected_until,
            gaps: &[],
        }
    }

    pub(super) fn fixture(sequence: u32) -> FixtureRecovery {
        let catalog = PhysicalCatalog::<JsonProjection>::new().unwrap();
        FixtureRecovery::with_sequence("file:warehouse", &catalog, sequence).unwrap()
    }

    #[test]
    fn the_distinct_owner_limit_applies_to_the_whole_selection() {
        let mut owners = OriginalOwners::default();
        for index in 0..culprit_model::engine_owners::MAX_DISTINCT_OWNERS {
            let id: EngineId = serde_json::from_value(serde_json::json!(format!("fixture-{index}"))).unwrap();
            owners.inspect(&id).unwrap();
            owners.inspect(&id).unwrap();
        }
        let error = owners.inspect(&EngineId::from_static("extra-owner")).unwrap_err();
        let expected = culprit_model::Error::from(EngineRefusal::InvalidSource);
        assert_eq!(serde_json::to_value(error).unwrap(), serde_json::to_value(expected).unwrap());
    }

    #[test]
    fn reopening_a_capture_cannot_borrow_a_row_from_a_sibling_in_the_same_report() {
        let fixtures = [fixture(1), fixture(2)];
        let rows = fixtures.each_ref().map(|one| captured(one, 0));
        let inputs = rows.each_ref();
        let index = references::ReferenceIndex::new(&inputs);
        let here = index.reopen(&rows[0]);
        assert!(index.holds(rows[0].original()));
        let mut changed = rows[0].original().clone();
        changed.manifest_sha256 = "f".repeat(64).into();
        assert!(!index.holds(&changed));
        assert_eq!(here.position(&rows[0].reference(0).unwrap()).unwrap(), Some(0));
        assert!(here.position(&rows[1].reference(0).unwrap()).is_err());
    }

    #[test]
    fn an_imported_revision_must_prove_its_row_identity_before_unpacking() {
        let mut row = fixture(1).row;
        row.batch_id =
            culprit_protocol::batch_id(&row.capture.observation_id, TelemetryStream::OperationalSamples).unwrap();
        for id in [None, Some("bad".into())] {
            row.record_id = id;
            assert!(revisions::imported_revision(row.clone(), |_| Some(Box::new(()))).is_err());
        }
    }

    #[test]
    fn comparison_inputs_keep_their_original_positions_and_exclude_the_judged_capture() {
        let fixtures = [fixture(1), fixture(2), fixture(3)];
        let rows = fixtures.each_ref().map(|one| captured(one, 0));
        let inputs = rows.each_ref();
        let selection = SelectedOriginals { originals: &inputs, primary: inputs[0], refused: &[] };
        assert_eq!(selection.primary().capture(), rows[0].capture());
        let others: Vec<_> = selection.others().map(|(i, row)| (i, row.capture())).collect();
        assert_eq!(others, [(1, rows[1].capture()), (2, rows[2].capture())]);
    }

    #[test]
    fn a_reader_says_why_it_refused_a_capture_and_whether_that_was_the_content_that_was_asked_for() {
        let (first, second) = (fixture(1), fixture(2));
        let (here, refused) = (captured(&first, 0), captured(&second, 0));
        let (originals, asked) = ([&here], refused.original().clone());
        let why = DeliveryProblem::UnsupportedSchema.error();
        let selected = || SelectedOriginals { originals: &originals, primary: &here, refused: &[] };
        for is_intact in [true, false] {
            let by_reader =
                [RefusedOriginal { capture: asked.clone(), why: why.clone(), is_intact, machines_at: None }];
            let selection = selected().with_refused(&by_reader).unwrap();
            let index = references::ReferenceIndex::new(selection.all()).with_refused(selection.refused());
            assert_eq!(index.capture(&asked).err().unwrap().detail, why.detail);
            let row = refused.reference(0).unwrap();
            assert_eq!(index.resolve(&row).err().unwrap().detail, why.detail);
            // This content under a scope that isn't its own: nobody may use it either, and the reason is known.
            let elsewhere = "d".repeat(64);
            let claimed = DiagnosticCaptureRef { source_scope_id: elsewhere.clone(), ..asked.clone() };
            assert_eq!(index.capture(&claimed).err().unwrap().detail, why.detail);
            let claimed = DiagnosticEvidenceRef { source_scope_id: elsewhere, ..row };
            assert_eq!(index.resolve(&claimed).err().unwrap().detail, why.detail);
            assert_eq!(index.holds(&asked), is_intact);
            assert!(index.capture(here.original()).unwrap().is_some());
            // Another content under the same name is another capture, and nobody has said anything about that one.
            let other = DiagnosticCaptureRef { manifest_sha256: "c".repeat(64).into(), ..asked.clone() };
            assert!(index.capture(&other).unwrap().is_none() && !index.holds(&other));
        }
        let twice = [RefusedOriginal { capture: here.original().clone(), why, is_intact: true, machines_at: None }];
        assert!(selected().with_refused(&twice).is_err(), "it can't be used and be refused");
    }

    #[test]
    fn an_analysis_without_room_for_a_capture_does_not_say_that_the_capture_could_not_be_read() {
        let fixture = fixture(1);
        let no_room = RefusedOriginal::no_room(captured(&fixture, 0).original().clone());
        assert!(no_room.had_no_room() && !no_room.is_intact, "nobody has read it");
        assert_eq!(no_room.context_issue(), DerivedContextIssue::ContextLimit);
        for why in [DeliveryProblem::Integrity.error(), DeliveryProblem::Capacity.error()] {
            let refused = RefusedOriginal { why, ..no_room.clone() };
            assert!(!refused.had_no_room());
            assert_eq!(refused.context_issue(), DerivedContextIssue::UnavailableOriginal);
        }
    }

    struct NestedRow(u16);

    impl EngineOwners<EngineId> for NestedRow {
        fn visit_engine_owners(&self, visitor: &mut OwnerVisitor<'_, EngineId>) -> OwnerWalkResult {
            if self.0 == 0 {
                visitor.claim(&EngineId::from_static("test-owner"))
            } else {
                visitor.descend(|visitor| Self(self.0 - 1).visit_engine_owners(visitor))
            }
        }
    }

    #[test]
    fn a_later_structural_owner_walk_failure_precedes_roster_membership() {
        {
            let roster = Roster::new([], &[]).unwrap();
            let mut owners = OriginalOwners::default();
            let result = owners
                .inspect(&NestedRow(0))
                .and_then(|_| owners.inspect(&NestedRow(256)))
                .and_then(|_| owners.admit(&roster));
            let expected = culprit_model::Error::from(EngineRefusal::DepthLimit);
            assert_eq!(serde_json::to_value(result.unwrap_err()).unwrap(), serde_json::to_value(expected).unwrap());
        }
    }
}
