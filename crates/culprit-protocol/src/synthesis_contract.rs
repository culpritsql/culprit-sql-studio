//! Portable inputs and report assembly contracts for selected retained evidence.
use culprit_model::{CaptureIdentity, Engine, EngineOwners, EngineRefusal, OwnerVisitor, Result, Roster};
use serde::Serialize;
use ts_rs::TS;

use crate::{CollectedEvidenceMetrics, EvidenceGap, TelemetryStream};

#[derive(Clone, Debug, Serialize, TS)]
pub struct CollectedAnalysisRecord<Row> {
    pub batch_id: String,
    pub row_ordinal: u32,
    pub native_payload_sha256: String,
    pub row: Row,
}

/// Original read proof and rows, separate from any analysis of their meaning.
#[derive(Clone, Debug, Serialize, TS)]
pub struct CollectedEvidenceContext<Description, Row> {
    pub range_id: String,
    pub recovery_manifest_sha256: String,
    pub capture_manifest_sha256: String,
    pub source: Description,
    pub capture: CaptureIdentity,
    pub collected_from: String,
    pub collected_until: String,
    pub selected_streams: Vec<TelemetryStream>,
    pub read_gaps: Vec<EvidenceGap>,
    pub metrics: CollectedEvidenceMetrics,
    pub records: Vec<CollectedAnalysisRecord<Row>>,
}

/// The report assembler receives the same admitted owner used to qualify the captured input.
pub struct ReportInput<'a, Snapshot, Contributions> {
    pub snapshot: Snapshot,
    pub roster: &'a Roster,
    pub owner: Engine,
    pub contributions: &'a Contributions,
}

/// The union owns projection to and from the concrete report and its acquisition identity.
pub trait ReportParts {
    type Snapshot;
    type Report;
    type Binding;

    fn bind(snapshot: &Self::Snapshot, roster: &Roster, owner: Engine) -> Result<(Engine, Self::Binding)>;

    fn verify(report: &Self::Report, original: Self::Binding, roster: &Roster) -> Result<()>;
}

pub fn assemble_report<'a, Parts: ReportParts, Contributions: EngineOwners<culprit_model::EngineId>>(
    mut input: ReportInput<'a, Parts::Snapshot, Contributions>,
    build: impl FnOnce(ReportInput<'a, Parts::Snapshot, Contributions>) -> Result<Parts::Report>,
) -> Result<Parts::Report> {
    let (owner, binding) = Parts::bind(&input.snapshot, input.roster, input.owner)?;
    OwnerVisitor::walk(input.contributions, &mut |id| *id == owner.id()).map_err(|_| EngineRefusal::InvalidSource)?;
    input.owner = owner;
    let roster = input.roster;
    let report = build(input)?;
    Parts::verify(&report, binding, roster)?;
    Ok(report)
}

/// Borrowed original rows. Resolve a receipt only for a row selected by the native projection.
pub trait OperationalRows<Row> {
    fn rows(&self) -> Box<dyn Iterator<Item = &Row> + '_>;
    fn reference(&self, position: usize) -> Result<crate::DiagnosticEvidenceRef>;
}

/// The verified original passed to a native window projection.
pub struct OperationalWindow<'a, Description, Row> {
    pub source: &'a Description,
    pub original: crate::DiagnosticCaptureRef,
    pub rows: Box<dyn Iterator<Item = &'a Row> + 'a>,
    pub read_complete: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MeaningKey {
    pub owner: culprit_model::EngineId,
    pub stream: TelemetryStream,
    pub dataset: String,
    pub source: culprit_model::SourceId,
}

/// One retention declaration for capture files, publication, and replay. The native
/// binding adapts the retained envelope and supplies the meaning for that exact read.
pub struct RetainedRead<Description, Record, Meaning> {
    pub claims: fn(&MeaningKey) -> Result<bool>,
    pub check_description: fn(&Description) -> Result<()>,
    pub check_record: fn(&Description, &Record) -> Result<()>,
    /// Untagged payloads need source-level validation even when replayed independently.
    pub plain_records: bool,
    pub meaning: Meaning,
}

impl<Description, Record, Meaning> RetainedRead<Description, Record, Meaning> {
    /// Specific declarations precede family-wide ones. A refusal is terminal.
    pub fn select<'a>(declarations: &'a [Self], key: &MeaningKey) -> Result<Option<&'a Self>> {
        for declaration in declarations {
            if (declaration.claims)(key)? {
                return Ok(Some(declaration));
            }
        }
        Ok(None)
    }
}

pub trait OperationalDomain {
    type Read;
    type Snapshot;
    type Row;
    type Finding;
    type Query;
    type Window;
    type Description;
}

pub trait OperationalMeaning<Domain: OperationalDomain>: Send + Sync {
    fn populate(&self, read: &Domain::Read, snapshot: &mut Domain::Snapshot) -> Result<()>;
    fn includes(&self, row: &Domain::Row, finding: &Domain::Finding) -> bool;
    fn representative(
        &self,
        original: &dyn OperationalRows<Domain::Row>,
        finding: &Domain::Finding,
    ) -> Result<Option<Domain::Query>>;
    fn append_window(
        &self,
        capture: OperationalWindow<'_, Domain::Description, Domain::Row>,
        window: &mut Domain::Window,
    ) -> Result<()>;
}

/// Verify each requested original before building a reply. The limit covers the primary and its context.
pub fn verify_originals<'a, Capture, Proof>(
    primary: &'a Capture,
    context: &[&'a Capture],
    maximum: usize,
    verify: impl Fn(&'a Capture) -> Result<Proof>,
) -> Result<Vec<Proof>> {
    if context.len() >= maximum {
        return Err(culprit_model::error_detail::DeliveryProblem::Capacity.error());
    }
    std::iter::once(primary).chain(context.iter().copied()).map(verify).collect()
}

/// A prepared primary and context retain caller order. This helper confers no authority to open another source.
pub struct SelectedOriginals<'a, Original: ?Sized> {
    originals: &'a [&'a Original],
    primary: &'a Original,
}

impl<'a, Original: ?Sized> SelectedOriginals<'a, Original> {
    pub fn check<Id: Eq + ?Sized>(
        originals: &'a [&'a Original],
        maximum: usize,
        admissible_display: bool,
        id: impl Fn(&Original) -> &Id,
        valid: impl Fn(&Original) -> bool,
        is_original: impl Fn(&Original) -> bool,
    ) -> Result<Self> {
        use culprit_model::{error_detail::DeliveryProblem, locate_error};
        let primary = *originals.first().ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error()))?;
        if !admissible_display
            || originals.len() > maximum
            || originals.iter().enumerate().any(|(index, original)| {
                !valid(original) || originals[..index].iter().any(|before| id(before) == id(original))
            })
            || originals.iter().any(|original| !is_original(original))
        {
            return Err(locate_error!(DeliveryProblem::Integrity.error()));
        }
        Ok(Self { originals, primary })
    }

    pub fn primary(&self) -> &'a Original {
        self.primary
    }

    pub fn all(&self) -> &'a [&'a Original] {
        self.originals
    }
}

pub const MAX_SYNTHESIS_CAPTURES: usize = 256;

/// The caller supplies immutable originals and the exact roster for this synthesis action.
pub struct SynthesisRequest<'a, Original: ?Sized, Display, Issue> {
    pub originals: &'a [&'a Original],
    pub recorded_at: &'a str,
    pub display: &'a Display,
    pub context_issues: Vec<Issue>,
    pub roster: &'a Roster,
}

/// The native composition turns a selected original into the concrete output types it owns.
pub trait SynthesisBackend<Original: ?Sized, Display, Issue> {
    type Reply;
    fn analyze(&self, request: SynthesisRequest<'_, Original, Display, Issue>) -> Result<Self::Reply>;
}
