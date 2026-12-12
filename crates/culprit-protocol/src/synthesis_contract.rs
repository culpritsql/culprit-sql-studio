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

pub const MAX_SYNTHESIS_CAPTURES: usize = 256;

/// A stored source declares its role. Derived results cannot be replayed as originals.
#[derive(Clone, Copy)]
pub enum ReplayOrigin<'a> {
    Revision,
    Catalog { observed_until: &'a str },
    Observation,
}

pub trait ReplaySource {
    fn replay_origin(&self) -> Option<ReplayOrigin<'_>>;
}

use crate::derived_diagnosis::{DerivedChangeEvaluation, DerivedDiagnosisDescription, DerivedFindingScope};
use crate::synthesis_output_budget::OutputBudget;
use culprit_model::derived_diagnosis::{CollectedAnalysisLimit, DerivedContextIssue};
use culprit_model::{CheckAssessment, finding::LockedCheck};

/// One assessed population, including the unavailability facts behind its locked checks.
/// The scope and catalog indexes refer to the caller's authenticated original order.
pub struct AssessedChecks<'a> {
    pub owner: Engine,
    pub input: u16,
    pub scope: DerivedFindingScope,
    pub assessments: &'a [CheckAssessment],
    pub locked: &'a [LockedCheck],
    pub limitations: Vec<CollectedAnalysisLimit>,
    pub catalog_inputs: &'a [u16],
}

/// Record borrowed check results while their native report is still available.
pub trait EvaluationSink {
    fn record(&mut self, checks: AssessedChecks<'_>) -> Result<()>;
}

/// Only the native projection knows the concrete incident, finding and change unions.
/// An evaluated empty family must stay distinct from a family that could not be evaluated.
#[derive(Default)]
pub struct ProjectedEvidence {
    pub incidents: Option<usize>,
    pub findings: Option<usize>,
    pub changes: usize,
}

/// The native owner prepares the interpretations and lends a concrete reply to the portable replay service.
pub trait SynthesisProjection {
    type Reply: Serialize;

    fn context_issues(&self) -> Vec<DerivedContextIssue>;
    fn change_evaluations(&self) -> Result<Vec<DerivedChangeEvaluation>>;
    fn empty(description: DerivedDiagnosisDescription) -> Self::Reply;
    fn project(
        self,
        output: &mut Self::Reply,
        budget: &mut OutputBudget,
        evaluations: &mut dyn EvaluationSink,
    ) -> Result<ProjectedEvidence>;
    fn description(output: &mut Self::Reply) -> &mut DerivedDiagnosisDescription;
    fn validate(output: &Self::Reply) -> Result<()>;
}
