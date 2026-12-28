//! Portable inputs and report assembly contracts for selected retained evidence.
use culprit_model::{
    CaptureIdentity, Engine, EngineOwners, EngineRefusal, OriginalDigest, OwnerVisitor, Result, Roster, UtcInstant,
};
use serde::Serialize;
use ts_rs::TS;

use crate::{CollectedEvidenceMetrics, EvidenceGap, TelemetryStream};

#[derive(Clone, Debug, Serialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct CollectedAnalysisRecord<Row> {
    pub batch_id: String,
    pub row_ordinal: u32,
    pub native_payload_sha256: OriginalDigest,
    pub row: Row,
}

/// Original read proof and rows, separate from any analysis of their meaning.
#[derive(Clone, Debug, Serialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct CollectedEvidenceContext<Description, Row> {
    pub range_id: String,
    pub recovery_manifest_sha256: OriginalDigest,
    pub capture_manifest_sha256: OriginalDigest,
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
    /// The server's own time of what the capture tells: the interval of a history, or the moment of a snapshot. `None` if
    /// only the collector's clock is known.
    fn server_time(&self) -> Option<(&str, &str)>;
}

use crate::AnalyzedHour;
use crate::derived_diagnosis::{
    DerivedChange, DerivedChangeEvaluation, DerivedDiagnosisDescription, DerivedFinding, DerivedFindingScope,
    DerivedIncident, RecordedFinding,
};
use culprit_model::derived_diagnosis::{CollectedAnalysisLimit, DerivedContextIssue, DerivedOutputGap, EvidenceUse};
use culprit_model::reports::jobs::NativeJobIdentity;
use culprit_model::{CheckAssessment, CheckId, finding::LockedCheck};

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

/// What became of the search for findings.
pub enum ProjectedFindings<Finding> {
    /// The checks ran, also when they found nothing.
    Evaluated(Vec<Finding>),
    /// A check reads such captures, but this one lacks what it needs.
    Unavailable(DerivedOutputGap),
    /// No check looks for findings in such a capture, and none has to.
    EvidenceOnly(EvidenceUse),
    /// Such a capture could give findings, but these checks don't read it yet.
    AwaitsCheck(Vec<CheckId>),
}

/// A family that ran and returned no rows is different from one without a usable source.
/// Change coverage comes from the ordered change evaluations, even when no events occurred.
pub struct ProjectedEvidence<P: SynthesisProjection> {
    pub incidents: Option<Vec<DerivedIncident>>,
    pub findings: ProjectedFindings<DerivedFinding<P::Finding>>,
    pub changes: Vec<DerivedChange<P::JobIdentity>>,
    /// What is known of closed hours, for later ones to be compared with and for the incidents of their statements. It's
    /// no part of the diagnosis itself.
    pub hours: Vec<AnalyzedHour>,
    pub refused: Vec<RefusedEvidence>,
}

/// An incident that is explained without a part of its evidence, because that contradicts itself or belongs to something
/// else. One that lacks several parts can stand here for each of them. The others of the same original lose nothing.
#[derive(Clone, Debug)]
pub struct RefusedEvidence {
    pub incident: String,
    /// Where the check is that it didn't pass.
    pub error: culprit_model::Error,
}

/// A native interpretation supplies its concrete records. Synthesis owns the header,
/// coverage, counts and final validation of the assembled reply.
pub trait SynthesisProjection: Sized {
    type Finding: RecordedFinding;
    type JobIdentity: NativeJobIdentity;

    fn context_issues(&self) -> Vec<DerivedContextIssue>;
    fn change_evaluations(&self) -> Result<Vec<DerivedChangeEvaluation>>;
    /// From the beginning of the first incident of the original to the end of the last one, by the server's clock.
    fn incidents_seen(&self) -> Option<[UtcInstant; 2]>;
    /// Every row that the evidence supports, the most important ones first. Synthesis keeps those that there is room for.
    fn project(
        self,
        description: &DerivedDiagnosisDescription,
        evaluations: &mut dyn EvaluationSink,
    ) -> Result<ProjectedEvidence<Self>>;
}
