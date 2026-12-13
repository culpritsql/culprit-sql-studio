//! Structural views of already authenticated native evidence for read-only replay.
//! Bindings have no reader or credential access. Warehouse owns every selection and read budget.
use crate::analytical::{
    evidence::{EvidenceCapture, EvidenceDomain},
    publication::PublishedSource,
};
use culprit_model::{
    EngineId, EngineOwners, ResolvedEngine, Result, Roster, SharedResourceKind, TelemetryInterval,
    derived_diagnosis::DerivedCatalogProvenance,
};
use culprit_protocol::{
    DefinitionReference, DiagnosticAncestryReference, DiagnosticAncestryRole, DiagnosticCaptureRef,
    DiagnosticEvidenceRef, ExportedRecord, IncidentDatabaseSelector, PublishedResourceCoverage,
    PublishedResourceWindow, SourcePartition, WarehouseIncidentReplies, WindowNativeClock, WindowRowPlacement,
    derived_diagnosis::DerivedDiagnosisDescription,
    reports::incident_history_report::{IncidentHistoryEntry, IncidentHistoryReport},
};
use serde::Serialize;

pub trait ArchiveSource: PublishedSource {
    type Collection: Serialize + Send + Sync;
    fn collection(&self) -> Self::Collection;
    fn partition(&self) -> &SourcePartition;
    fn snapshot_or_activity_bounds(&self) -> Option<(&str, &str)>;
    fn coverage(&self) -> PublishedResourceCoverage;
    fn native_clock(&self) -> WindowNativeClock;
    fn companion_primary(&self) -> Option<culprit_protocol::WarehousePrimary>;
    fn is_query_history(&self) -> bool;
    fn diagnosis(&self) -> Option<&DerivedDiagnosisDescription>;
}

/// A locator shown to the user still requires authentication against the selected namespace when opened.
pub struct WindowArtifactChoice<'a> {
    pub title: &'a str,
    pub references: Vec<&'a DiagnosticEvidenceRef>,
    pub sql_sha256: Option<&'a str>,
}

/// Keep presentation order identical when the selected rows are reopened for a detail read.
pub fn artifact_choices<'a, I: ArchivedIncident + 'a, P: PublishedAnswers>(
    incidents: impl Iterator<Item = &'a I>,
    published: &'a [P],
) -> Vec<WindowArtifactChoice<'a>> {
    let mut choices = Vec::new();
    for incident in incidents {
        incident.artifacts(&mut choices);
    }
    for analysis in published {
        analysis.artifacts(&mut choices);
    }
    choices
}

pub trait ArchivedIncident: Clone + PartialEq + Serialize + EngineOwners<EngineId> + Send + Sync {
    fn analysis_id(&self) -> &str;
    fn database(&self) -> Option<&IncidentDatabaseSelector>;
    fn entry(&self) -> &IncidentHistoryEntry;
    /// Refresh only the copy returned after authenticating the archived evidence.
    fn refresh_language(&mut self) -> Result<()>;
    fn original_interval(&self) -> Option<&TelemetryInterval>;
    fn revision_reference(&self) -> &DiagnosticEvidenceRef;
    fn fits_description(&self, description: &DerivedDiagnosisDescription) -> bool;
    fn shared_member(&self) -> Option<(SharedResourceKind, &str)>;
    fn artifacts<'a>(&'a self, choices: &mut Vec<WindowArtifactChoice<'a>>);
}

pub trait ArchivedFinding: Send + Sync {
    fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef>;
    fn actionable(&self) -> bool;
    fn high_severity(&self) -> bool;
}

pub trait ArchivedChange: Send + Sync {
    fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef>;
    fn minor(&self) -> bool;
    fn clock(&self) -> ChangeClock<'_>;
}

impl<Identity: Send + Sync> ArchivedChange for culprit_protocol::derived_diagnosis::DerivedChange<Identity> {
    fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        self.referenced_evidence()
    }
    fn minor(&self) -> bool {
        self.change.minor
    }
    fn clock(&self) -> ChangeClock<'_> {
        ChangeClock { at: &self.change.at, after: self.change.after.as_deref(), until: self.change.until.as_deref() }
    }
}

pub struct ChangeClock<'a> {
    pub at: &'a str,
    pub after: Option<&'a str>,
    pub until: Option<&'a str>,
}

/// A readable plan or the reason this retained definition could not be interpreted.
/// An engine refusal aborts the read before either outcome can be published.
pub enum RetainedPlan<Plan> {
    Parsed(Box<Plan>),
    Unavailable(String),
}

pub enum ArchivedRow<'a, D: ArchiveDomain> {
    Incident(&'a D::Incident),
    Finding(&'a D::Finding),
    Change(&'a D::Change),
}

pub type AnalysisContext = culprit_protocol::IncidentAnalysisContext<DerivedDiagnosisDescription>;
pub type EvidenceRelationship =
    culprit_protocol::IncidentEvidenceRelationship<DiagnosticAncestryRole, DerivedCatalogProvenance>;

/// One original analysis. Assembly keeps the same owner for every placement and copy.
pub trait PublishedAnswers: Serialize + EngineOwners<EngineId> + Send + Sync {
    type Finding: ArchivedFinding;
    type Change: ArchivedChange;
    fn from_original(
        context: AnalysisContext,
        owner: EngineId,
        findings: Vec<(&Self::Finding, WindowRowPlacement)>,
        changes: Vec<(&Self::Change, WindowRowPlacement)>,
        read_complete: bool,
    ) -> Self;
    fn description(&self) -> &DerivedDiagnosisDescription;
    fn copies(&self) -> &[DiagnosticCaptureRef];
    fn add_copy(&mut self, copy: DiagnosticCaptureRef);
    fn native_clock(&self) -> &WindowNativeClock;
    fn set_clock(&mut self, clock: WindowNativeClock, window: &PublishedResourceWindow) -> Result<()>;
    fn findings_mut(&mut self) -> impl Iterator<Item = (&Self::Finding, &mut WindowRowPlacement)>;
    fn artifacts<'a>(&'a self, choices: &mut Vec<WindowArtifactChoice<'a>>);
}

pub type IncidentReport<D> = culprit_protocol::IncidentReadReport<
    <D as ArchiveDomain>::Incident,
    DerivedDiagnosisDescription,
    IncidentHistoryReport,
    DiagnosticAncestryRole,
    DerivedCatalogProvenance,
>;
pub type WindowReport<D> = culprit_protocol::WarehouseWindowReport<
    <D as ArchiveDomain>::Collection,
    <D as ArchiveDomain>::Analysis,
    IncidentReport<D>,
    <D as ArchiveDomain>::Limitation,
    <D as ArchiveDomain>::Publication,
    <D as ArchiveDomain>::Telemetry,
>;

/// Native associations are fixed at composition. Only the authenticated read owner supplies these rows.
pub trait ArchiveDomain: EvidenceDomain<Source: ArchiveSource<Collection = Self::Collection>> {
    type Collection: Serialize + Send + Sync;
    type Incident: ArchivedIncident;
    type Finding: ArchivedFinding;
    type Change: ArchivedChange;
    type Revision: Clone + PartialEq + EngineOwners<EngineId> + Send + Sync;
    type Publication: PublishedAnswers<Finding = Self::Finding, Change = Self::Change>;
    type Analysis: Serialize + Send;
    type Limitation: Serialize + Send;
    type Telemetry: Serialize + Send;
    type Plan: Serialize + Send;
    type Replies: WarehouseIncidentReplies<
            Collection = Self::Collection,
            IncidentReport = IncidentReport<Self>,
            WindowReport = WindowReport<Self>,
            Plan = Self::Plan,
        >;
    type Pipeline: Send + Sync;
    type Qualified: Default + Send;

    fn pipeline() -> Self::Pipeline;
    fn published(row: &Self::Row) -> Option<ArchivedRow<'_, Self>>;
    fn bind_revision<'a>(
        source: &Self::Source,
        original: &DiagnosticEvidenceRef,
        row: &'a ExportedRecord<Self::Row>,
        entry: &IncidentHistoryEntry,
        description: &DerivedDiagnosisDescription,
    ) -> Result<&'a Self::Revision>;
    fn ancestry(revision: &Self::Revision) -> Result<Vec<DiagnosticAncestryReference<'_>>>;
    fn history<'a>(
        revisions: impl Iterator<Item = (&'a Self::Revision, &'a DiagnosticEvidenceRef)>,
        complete: bool,
    ) -> Result<IncidentHistoryReport>;

    fn definitions(row: &Self::Row) -> impl Iterator<Item = DefinitionReference<'_>>;
    fn retained_plan(text: &str, owner: ResolvedEngine, roster: &Roster) -> Result<RetainedPlan<Self::Plan>>;

    /// Qualification happens before admission. Only a later admitted action may interpret the observations.
    fn qualify(captures: &[&EvidenceCapture<Self>], check: &dyn Fn() -> Result<()>) -> Result<Self::Qualified>;
    fn workload(
        captures: &[&EvidenceCapture<Self>],
        window: &PublishedResourceWindow,
        pipeline: &Self::Pipeline,
        roster: &Roster,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<Self::Analysis>;
    fn telemetry(
        captures: &[&EvidenceCapture<Self>],
        qualified: Self::Qualified,
        roster: &Roster,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<Option<Self::Telemetry>>;
    fn prepare_window(report: &mut WindowReport<Self>);
}
