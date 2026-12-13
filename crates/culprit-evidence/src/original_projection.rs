//! Borrowed analysis input and the privately constructed warehouse adapter.
//! The public projection interface is not a proof/capability and invents no warehouse range.
use crate::{
    analytical::evidence::{EvidenceCapture, EvidenceDomain},
    delivery::range::RangeDomain,
};
use culprit_model::locate_error;
use culprit_model::{Result, Roster, error_detail::DeliveryProblem};
use culprit_protocol::TelemetryStream;
use culprit_protocol::{DiagnosticCaptureRef, ReferenceCoverage};
use culprit_protocol::{EvidenceGap, MAX_SYNTHESIS_CAPTURES, ReplaySource};

pub mod activity;
pub mod analysis;
pub mod catalog;
pub mod changes;
pub mod cleanup;
pub mod context;
pub mod coverage;
pub mod deadlocks;
mod domain;
pub mod finding;
mod proof;
pub mod references;
pub mod settings;
pub mod state;
pub mod statements;
pub mod wait_intervals;
pub mod waits;
pub mod window;
pub use proof::{
    ExportProjection, OriginalOwners, OriginalProjection, OriginalProjectionRecord, OriginalProjectionTypes,
    validate_native_records_in,
};

pub use domain::{CaptureDomain, RecordBinding};
pub(crate) use domain::{ExportCapture, authenticate_row};

/// Caller-ordered originals with distinct capture identities. The selection borrows existing
/// receipts. It cannot grant access to another reader or substitute a derived report for a source.
pub struct SelectedOriginals<'a, D: OriginalProjectionTypes> {
    originals: &'a [&'a dyn OriginalProjection<D>],
    primary: &'a dyn OriginalProjection<D>,
}

impl<'a, D: OriginalProjectionTypes> SelectedOriginals<'a, D> {
    pub fn check(originals: &'a [&'a dyn OriginalProjection<D>]) -> Result<Self>
    where
        D::Source: ReplaySource,
    {
        let primary = *originals.first().ok_or_else(|| locate_error!(invalid()))?;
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
        Ok(Self { originals, primary })
    }

    pub fn primary(&self) -> &'a dyn OriginalProjection<D> {
        self.primary
    }

    pub fn all(&self) -> &'a [&'a dyn OriginalProjection<D>] {
        self.originals
    }
}

/// Borrow journal and warehouse proofs without rematerializing their rows or changing caller order.
pub fn borrow_originals<D: OriginalProjectionTypes>(
    proofs: &[impl OriginalProjection<D>],
) -> Vec<&dyn OriginalProjection<D>> {
    proofs.iter().map(|proof| proof as &dyn OriginalProjection<D>).collect()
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
    originals: &[&dyn OriginalProjection<ExportProjection<Row>>],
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

/// Structural row qualification remains below the transport-specific proof wrappers. Every ordinal here is
/// zero-based in its original stream; destination RowReceipt ordinals are converted once by the warehouse adapter.
pub struct VerifiedOriginal<'a, D: EvidenceDomain> {
    source: &'a <D as RangeDomain>::Source,
    original: DiagnosticCaptureRef,
    rows: Vec<OriginalProjectionRecord<'a, culprit_protocol::ExportedRecord<D::Row>>>,
    coverage: &'a ReferenceCoverage,
    captured_rows: Vec<(TelemetryStream, u32)>,
    collected_from: &'a str,
    collected_until: &'a str,
    gaps: &'a [EvidenceGap],
}
impl<D: EvidenceDomain> OriginalProjection<ExportProjection<D::Row>> for VerifiedOriginal<'_, D> {
    fn source(&self) -> &D::Source {
        self.source
    }
    fn original(&self) -> &DiagnosticCaptureRef {
        &self.original
    }
    fn records(&self) -> &[OriginalProjectionRecord<'_, culprit_protocol::ExportedRecord<D::Row>>] {
        &self.rows
    }
    fn reference_coverage(&self) -> &ReferenceCoverage {
        self.coverage
    }
    fn captured_rows(&self, stream: TelemetryStream) -> Option<u32> {
        self.captured_rows.iter().find_map(|(known, rows)| (*known == stream).then_some(*rows))
    }
    fn selected_streams(&self) -> Box<dyn Iterator<Item = TelemetryStream> + '_> {
        Box::new(self.captured_rows.iter().map(|(stream, _)| *stream))
    }
    fn collected_from(&self) -> &str {
        self.collected_from
    }
    fn collected_until(&self) -> &str {
        self.collected_until
    }
    fn gaps(&self) -> &[EvidenceGap] {
        self.gaps
    }
}
impl<D: EvidenceDomain> EvidenceCapture<D> {
    /// Existing warehouse intake remains responsible for publication, row proof, EOF and recovery authentication.
    pub fn verified_original(&self) -> Result<VerifiedOriginal<'_, D>> {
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
                Ok((stream, self.captured_rows(stream).ok_or_else(|| locate_error!(invalid()))?))
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(VerifiedOriginal {
            source,
            original,
            rows,
            coverage: self.reference_coverage(),
            captured_rows,
            collected_from: self.collected_from(),
            collected_until: self.collected_until(),
            gaps: self.gaps(),
        })
    }
}
fn invalid() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{EngineId, EngineOwners, EngineRefusal, OwnerVisitor, OwnerWalkResult};

    use culprit_model::{CaptureIdentity, CaptureRevision};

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
            manifest_sha256: "b".repeat(64),
        }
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
