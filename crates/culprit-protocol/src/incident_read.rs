//! Bounded incident reads over exact original locators and caller-owned native reports.
use crate::{
    CollectedEvidenceMetrics, DamagedRows, DiagnosticCaptureRef, DiagnosticEvidenceRef, EvidenceGap,
    IncidentDatabaseSelector,
};
use serde::Serialize;
use ts_rs::TS;

mod interpretation;
pub use interpretation::{IncidentInterpretation, OtherInterpretation};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, TS)]
#[serde(tag = "state", rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum IncidentEvidenceAvailability {
    /// This read opened the original, or the archive has all of it.
    Authenticated,
    /// The archive's digest proves what it shows of the row. The rest is only in the private original, which nobody opened.
    Published,
    /// No row is invented from a public key or a neighboring capture. These are archive read gaps only.
    Unavailable {
        gaps: Vec<EvidenceGap>,
    },
    LimitReached,
}
#[derive(Clone, Debug, Serialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct IncidentEvidenceRelationship<Role, Catalog> {
    pub revision: DiagnosticEvidenceRef,
    pub role: Role,
    pub capture: DiagnosticCaptureRef,
    pub reference: Option<DiagnosticEvidenceRef>,
    /// Historical input catalog clock, never an assignment of current ownership or time basis.
    pub catalog: Option<Catalog>,
    pub availability: IncidentEvidenceAvailability,
}
#[derive(Clone, Debug, PartialEq, Serialize, TS)]
#[serde(tag = "kind", rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum IncidentReadGap {
    CandidateLimit,
    CandidateClockBoundary {
        range_id: String,
        batch_id: String,
        row_ordinal: u32,
    },
    EpisodeLimit,
    CaptureLimit,
    CandidateUnavailable {
        range_id: String,
        batch_id: String,
        row_ordinal: u32,
        gaps: Vec<EvidenceGap>,
    },
    CaptureUnavailable {
        capture: DiagnosticCaptureRef,
        gaps: Vec<EvidenceGap>,
    },
    OriginalUnavailable {
        reference: Box<DiagnosticEvidenceRef>,
        gaps: Vec<EvidenceGap>,
    },
    /// The private original of this revision says something else than what the archive shows of it.
    OriginalDiffers {
        episode_id: String,
        revision: crate::EpisodeRevision,
        reference: Box<DiagnosticEvidenceRef>,
    },
    PredecessorNotSelected {
        episode_id: String,
        controller_version: u32,
        revision: crate::EpisodeRevision,
    },
    /// The answer leaves out so many damaged rows of the archive.
    DamagedRows {
        damaged: DamagedRows,
    },
}
impl IncidentReadGap {
    /// What a person has to know of it, whatever else the read had.
    pub fn explanation(&self) -> Option<String> {
        match self {
            Self::DamagedRows { damaged } => Some(damaged.explanation()),
            Self::OriginalDiffers { episode_id, revision, .. } => {
                let revision = culprit_model::format::digits(revision.to_string());
                Some(culprit_model::t!("window.reader.original_differs", id = episode_id, revision = revision))
            }
            Self::CandidateLimit
            | Self::CandidateClockBoundary { .. }
            | Self::EpisodeLimit
            | Self::CaptureLimit
            | Self::CandidateUnavailable { .. }
            | Self::CaptureUnavailable { .. }
            | Self::OriginalUnavailable { .. }
            | Self::PredecessorNotSelected { .. } => None,
        }
    }
}

#[derive(Clone, Debug, Serialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct IncidentAnalysisContext<Description> {
    pub capture: DiagnosticCaptureRef,
    pub description: Description,
}

#[derive(Clone, Debug, Serialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct IncidentReadReport<Incident, Description, History, Role, Catalog> {
    /// Route-only candidate selector. It is not a historical database incarnation/member identity.
    pub database: IncidentDatabaseSelector,
    pub from: String,
    pub until: String,
    /// Fixed discovery cutoff, not a native source watermark or complete-history claim.
    pub recorded_before: String,
    /// Completion of this bounded Gold/ancestry read; never complete native history or population coverage.
    pub discovery_complete: bool,
    /// The same canonical derived contract used by synthesis, CLI, MCP and desktop. Each recorded revision is here
    /// once, however many versions of the rules analyzed it.
    pub incidents: Vec<Incident>,
    /// Where the analysis of a revision comes from. A revision that only the current rules analyzed has no entry.
    pub interpretations: Vec<IncidentInterpretation>,
    /// Original synthesis metadata preserves independent input completeness, clocks and rules per capture.
    pub analyses: Vec<IncidentAnalysisContext<Description>>,
    pub history: History,
    /// These links exist only because immutable native/capture receipts name their endpoints. Time adds no edge.
    pub relationships: Vec<IncidentEvidenceRelationship<Role, Catalog>>,
    pub gaps: Vec<IncidentReadGap>,
    /// Existing warehouse/selected-payload metrics. Per-object recovery metadata transport retains its own bounds;
    /// this is not a complete measurement of remote CPU/I/O or native source cost.
    pub archive_work: CollectedEvidenceMetrics,
    pub candidate_rows: u32,
}

impl<Incident, Description, History, Role, Catalog> IncidentReadReport<Incident, Description, History, Role, Catalog> {
    /// What there is to say about where the shown analysis of a revision comes from.
    pub fn interpretation(&self, analysis_id: &str, revision_id: &str) -> Option<&IncidentInterpretation> {
        self.interpretations.iter().find(|shown| shown.analysis_id == analysis_id && shown.revision_id == revision_id)
    }
}

pub const MAX_DIAGNOSTIC_ANCESTRY_LINKS: usize = 1024;
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, TS)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum DiagnosticAncestryRole {
    Input,
    SignalEvidence,
    ReportedEvidence,
    AnswerEvidence,
    FirstObservation,
    LatestObservation,
    PeakObservation,
    SourceBasis,
    SourceResult,
    Recovery,
    Investigation,
    SharedExecutionOwner,
    AnalysisObservation,
    AnalysisCatalog,
    AnalysisRevision,
    AnalysisRelatedEvidence,
}
#[derive(Clone, Copy, Debug)]
pub enum DiagnosticAncestryTarget<'a> {
    Record(&'a DiagnosticEvidenceRef),
    Capture(&'a DiagnosticCaptureRef),
}

impl DiagnosticAncestryTarget<'_> {
    pub fn capture_ref(self) -> DiagnosticCaptureRef {
        match self {
            Self::Record(row) => row.capture_ref(),
            Self::Capture(capture) => capture.clone(),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct DiagnosticAncestryReference<'a> {
    pub role: DiagnosticAncestryRole,
    pub target: DiagnosticAncestryTarget<'a>,
}

impl<'a> DiagnosticAncestryReference<'a> {
    /// Capture-only proofs have a storage lifetime even when no original row exists.
    pub fn observation_id(self) -> &'a str {
        match self.target {
            DiagnosticAncestryTarget::Record(row) => &row.capture.observation_id,
            DiagnosticAncestryTarget::Capture(proof) => &proof.capture.observation_id,
        }
    }

    pub fn record(self) -> Option<&'a DiagnosticEvidenceRef> {
        match self.target {
            DiagnosticAncestryTarget::Record(row) => Some(row),
            DiagnosticAncestryTarget::Capture(_) => None,
        }
    }
}
