//! Typed original membership, owner traversal and borrowed interpretation.
use super::CaptureDomain;
use culprit_model::{
    CaptureIdentity, EngineId, EngineOwners, EngineRefusal, OwnerVisitor, OwnerWalkError, Result, Roster,
    error_detail::DeliveryProblem, locate_error,
};
use culprit_protocol::{DiagnosticCaptureRef, DiagnosticEvidenceRef, EvidenceGap, ReferenceCoverage, TelemetryStream};

#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, owner = Self::admission_owner)]
struct OriginalRowOwners<'a, P> {
    engine: EngineId,
    record: &'a P,
}

impl<P> OriginalRowOwners<'_, P> {
    fn admission_owner(&self) -> Option<EngineId> {
        Some(self.engine.clone())
    }
}

/// Complete the structural walk over all selected originals before disclosing a roster refusal.
#[derive(Default)]
pub struct OriginalOwners(Vec<EngineId>);

impl OriginalOwners {
    pub fn include_in<'a, D: CaptureDomain>(
        &mut self,
        domain: &D,
        source: &D::Source,
        rows: impl IntoIterator<Item = &'a D::Row>,
    ) -> Result<()>
    where
        D::Row: 'a,
    {
        self.inspect(source)?;
        let engine = domain.source_owner(source);
        for row in rows {
            self.inspect(&OriginalRowOwners { engine: engine.clone(), record: domain.payload(row) })?;
        }
        Ok(())
    }

    /// Accumulate an authenticated header or detached claim alongside the selected rows.
    /// No membership result is disclosed until the last value has passed its structural checks.
    pub fn inspect(&mut self, value: &impl EngineOwners<EngineId>) -> Result<()> {
        OwnerVisitor::walk(value, &mut |id| {
            if !self.0.contains(id) {
                if self.0.len() >= culprit_model::engine_owners::MAX_DISTINCT_OWNERS {
                    return false;
                }
                self.0.push(id.clone());
            }
            true
        })
        .map_err(|error| match error {
            OwnerWalkError::DepthLimit => EngineRefusal::DepthLimit,
            _ => EngineRefusal::InvalidSource,
        })?;
        Ok(())
    }

    pub fn admit(self, roster: &Roster) -> Result<()> {
        for owner in self.0 {
            roster.require(&owner)?;
        }
        Ok(())
    }

    pub fn agree_with(&self, owner: EngineId) -> bool {
        self.0.iter().all(|id| *id == owner)
    }
}

pub fn validate_native_records_in<'a, D: CaptureDomain>(
    domain: &D,
    source: &D::Source,
    rows: impl IntoIterator<Item = &'a D::Row>,
) -> Result<()>
where
    D::Row: 'a,
{
    let engine = domain.source_owner(source);
    let mut foreign = false;
    for row in rows {
        let record = domain.payload(row);
        domain.validate_retained(source, record).map_err(|_| locate_error!(invalid()))?;
        let value = OriginalRowOwners { engine: engine.clone(), record };
        OwnerVisitor::walk(&value, &mut |id| {
            foreign |= *id != engine;
            true
        })
        .map_err(|_| locate_error!(invalid()))?;
    }
    if foreign {
        return Err(locate_error!(invalid()));
    }
    Ok(())
}

pub struct OriginalProjectionRecord<'a, Row> {
    row: &'a Row,
    original_ordinal: u32,
    payload_sha256: String,
}
impl<'a, Row> OriginalProjectionRecord<'a, Row> {
    /// A pure borrowed analysis row. This constructor confers no source or read-proof authority.
    pub fn new(row: &'a Row, original_ordinal: u32, payload_sha256: String) -> Self {
        Self { row, original_ordinal, payload_sha256 }
    }
    pub fn row(&self) -> &'a Row {
        self.row
    }
    pub fn row_ordinal(&self) -> u32 {
        self.original_ordinal
    }
    pub fn native_payload_sha256(&self) -> &str {
        &self.payload_sha256
    }
}
impl<Row> OriginalProjectionRecord<'_, culprit_protocol::ExportedRecord<Row>> {
    pub fn batch_id(&self) -> &str {
        &self.row.batch_id
    }
}

/// Native interpretation for a borrowed projection. The authenticated reference stays portable.
pub trait OriginalProjectionTypes {
    type Source;
    type Row;

    fn reference(
        source: &Self::Source,
        original: &DiagnosticCaptureRef,
        row: &OriginalProjectionRecord<'_, Self::Row>,
    ) -> Result<DiagnosticEvidenceRef>;
}

/// The source owner qualifies references to an exported row.
pub struct ExportProjection<Row>(std::marker::PhantomData<fn() -> Row>);

impl<Row: culprit_protocol::RetainedRecord> OriginalProjectionTypes for ExportProjection<Row> {
    type Source = <Row as culprit_protocol::CaptureExport>::Source;
    type Row = culprit_protocol::ExportedRecord<Row>;

    fn reference(
        source: &Self::Source,
        original: &DiagnosticCaptureRef,
        row: &OriginalProjectionRecord<'_, Self::Row>,
    ) -> Result<DiagnosticEvidenceRef> {
        let reference =
            DiagnosticEvidenceRef::from_export(source, &original.manifest_sha256, row.row(), row.row_ordinal())?;
        if reference.capture_ref() != *original || reference.payload_sha256 != row.native_payload_sha256() {
            return Err(locate_error!(invalid()));
        }
        Ok(reference)
    }
}

/// Borrowed pure-analysis input. Only the existing custody carriers establish original-read authority.
pub trait OriginalProjection<D: OriginalProjectionTypes> {
    fn source(&self) -> &D::Source;
    fn original(&self) -> &DiagnosticCaptureRef;
    fn records(&self) -> &[OriginalProjectionRecord<'_, D::Row>];
    fn reference_coverage(&self) -> &ReferenceCoverage;
    fn captured_rows(&self, stream: TelemetryStream) -> Option<u32>;
    fn selected_streams(&self) -> Box<dyn Iterator<Item = TelemetryStream> + '_>;
    fn collected_from(&self) -> &str;
    fn collected_until(&self) -> &str;
    fn gaps(&self) -> &[EvidenceGap];
    fn capture(&self) -> &CaptureIdentity {
        &self.original().capture
    }
    fn capture_manifest_sha256(&self) -> &str {
        &self.original().manifest_sha256
    }
    fn is_read_complete(&self) -> bool {
        self.gaps().is_empty()
    }
    fn reference(&self, position: usize) -> Result<DiagnosticEvidenceRef> {
        super::references::reference_at(self, position)
    }
}
fn invalid() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}
