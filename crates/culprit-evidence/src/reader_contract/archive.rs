//! Structural views of already authenticated native evidence for read-only replay.
//! Bindings have no reader or credential access. Warehouse owns every selection and read budget.
use crate::analytical::{
    evidence::EvidenceCapture,
    publication::PublishedSource,
    ranked_answers::{AnalysisRules, Basis, CountedPage, JudgedAnalysis, Reading, of_the_window, worst_first},
};
use culprit_model::{
    Engine, EngineId, EngineOwners, Result, Roster, SharedResourceKind, TelemetryInterval,
    derived_diagnosis::DerivedCatalogProvenance, i18n::Message, plan::DefinitionPayload,
};
use culprit_protocol::{
    DefinitionReference, DiagnosticAncestryReference, DiagnosticAncestryRole, DiagnosticCaptureRef,
    DiagnosticEvidenceRef, IncidentDatabaseSelector, PublishedResourceWindow, WarehouseIncidentReplies,
    WindowNativeClock, WindowRowPlacement,
    derived_diagnosis::{
        DerivedCase, DerivedDiagnosisDescription, DerivedFinding, DerivedIncident, RankedAnswers, RecordedFinding,
        participants::DerivedActor,
    },
    reports::incident_history_report::{IncidentHistoryEntry, IncidentHistoryProvenance, IncidentHistoryReport},
};
use serde::Serialize;

pub trait ArchiveSource: PublishedSource {
    type Collection: Serialize + Send + Sync;
    fn collection(&self) -> Self::Collection;
    fn companion_primary(&self) -> Option<culprit_protocol::WarehousePrimary>;
}

/// A locator shown to the user still requires authentication against the selected namespace when opened.
pub struct WindowArtifactChoice<'a> {
    pub title: &'a str,
    pub references: Vec<&'a DiagnosticEvidenceRef>,
    pub sql_sha256: Option<&'a str>,
}

impl<'a> WindowArtifactChoice<'a> {
    /// The rows that each participant rests on, for an incident and for a finding alike.
    pub fn of_case(title: &'a str, case: &'a DerivedCase) -> Vec<Self> {
        let mut choices = Vec::new();
        for participant in &case.participants.entries {
            let mut references: Vec<&DiagnosticEvidenceRef> = Vec::new();
            for receipt in participant.receipts() {
                if !references.contains(&receipt) {
                    references.push(receipt);
                }
            }
            // One that ran several statements is offered once for each of them, because a reader asks for one text.
            let texts = participant.statements.iter().map(|known| sql_sha256(&known.statement().sql));
            let texts = if participant.statements.is_empty() { vec![None] } else { texts.collect() };
            choices.extend(texts.into_iter().map(|sql_sha256| Self {
                title,
                references: references.clone(),
                sql_sha256,
            }));
        }
        choices
    }
}

fn sql_sha256(sql: &DefinitionPayload) -> Option<&str> {
    match sql {
        DefinitionPayload::Available { sha256, .. } => Some(sha256),
        DefinitionPayload::Unavailable { .. } => None,
    }
}

/// What is wrong in this window, the worst first. Every view shows this list and none makes its own. Without a `page` this is
/// everything that the window has.
pub fn answers<D: ArchiveDomain>(
    incidents: &IncidentReport<D>,
    published: &[D::Publication],
    window: &PublishedResourceWindow,
    page: Option<CountedPage<'_>>,
) -> Result<RankedAnswers> {
    let mut readings: Vec<_> = incidents.incidents.iter().map(ArchivedIncident::reading).collect();
    for analysis in published {
        readings.extend(analysis.readings()?);
    }
    let described = incidents.analyses.iter().map(|analysis| &analysis.description);
    let described = described.chain(published.iter().map(PublishedAnswers::description));
    let rules = D::current_rules();
    let analyses = described.map(|description| JudgedAnalysis::of(description, rules.made(description)));
    let analyses = analyses.collect::<Result<Vec<_>>>()?;
    match page {
        Some(page) => of_the_window(analyses, readings, window, page),
        None => worst_first(analyses, readings, window),
    }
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
    fn reading(&self) -> Reading;
    fn analysis_id(&self) -> &str;
    /// Whether two analyses of the same revision say the same. Compare the copies that are ready for the reader, so
    /// that a sentence that was only reworded since is no difference.
    fn same_result(&self, other: &Self) -> bool;
    fn database(&self) -> Option<&IncidentDatabaseSelector>;
    fn entry(&self) -> &IncidentHistoryEntry;
    /// Refresh only the copy returned after authenticating the archived evidence.
    fn refresh_for_reader(&mut self) -> Result<()>;
    fn original_interval(&self) -> Option<&TelemetryInterval>;
    fn revision_reference(&self) -> &DiagnosticEvidenceRef;
    fn fits_description(&self, description: &DerivedDiagnosisDescription) -> bool;
    fn shared_member(&self) -> Option<(SharedResourceKind, &str)>;
    fn artifacts<'a>(&'a self, choices: &mut Vec<WindowArtifactChoice<'a>>);
}

impl ArchivedIncident for DerivedIncident {
    fn reading(&self) -> Reading {
        Reading { basis: Basis::Revision(self.entry.revision), answer: self.ranked() }
    }
    fn analysis_id(&self) -> &str {
        &self.analysis_id
    }
    fn same_result(&self, other: &Self) -> bool {
        // What the database was called at the time says nothing about the incident.
        let mut other = other.clone();
        other.analysis_id.clone_from(&self.analysis_id);
        other.display.clone_from(&self.display);
        *self == other
    }
    fn database(&self) -> Option<&IncidentDatabaseSelector> {
        self.database.as_ref()
    }
    fn refresh_for_reader(&mut self) -> Result<()> {
        DerivedIncident::refresh_for_reader(self)
    }
    fn entry(&self) -> &IncidentHistoryEntry {
        &self.entry
    }
    fn original_interval(&self) -> Option<&TelemetryInterval> {
        self.original_interval.as_ref()
    }
    fn revision_reference(&self) -> &DiagnosticEvidenceRef {
        &self.revision_reference
    }

    fn fits_description(&self, description: &DerivedDiagnosisDescription) -> bool {
        DerivedIncident::fits_description(self, description)
    }
    fn shared_member(&self) -> Option<(SharedResourceKind, &str)> {
        self.case.participants.entries.iter().find_map(|participant| match &participant.actor {
            Some(DerivedActor::Shared { member_id, member_kind, .. }) => Some((*member_kind, member_id.as_str())),
            Some(DerivedActor::Activity(_) | DerivedActor::WaitOwner(_)) | None => None,
        })
    }

    fn artifacts<'a>(&'a self, choices: &mut Vec<WindowArtifactChoice<'a>>) {
        choices.extend(WindowArtifactChoice::of_case(&self.entry.title, &self.case));
    }
}

pub trait ArchivedFinding: Send + Sync {
    fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef>;
    fn actionable(&self) -> bool;
    fn high_severity(&self) -> bool;
}

impl<F: RecordedFinding + Send + Sync> ArchivedFinding for DerivedFinding<F> {
    fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        self.referenced_evidence()
    }
    fn actionable(&self) -> bool {
        !self.finding.inactive && self.finding.actionability.is_actionable()
    }
    fn high_severity(&self) -> bool {
        self.finding.severity == culprit_model::Severity::High
    }
}

pub trait ArchivedChange: Send + Sync {
    fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef>;
    fn minor(&self) -> bool;
    /// Owners without a measured direction supply ordinary changes only.
    fn reports_regression(&self, _description: &DerivedDiagnosisDescription) -> bool {
        false
    }
    fn clock(&self) -> ChangeClock<'_>;
}

impl<Identity: Send + Sync> ArchivedChange for culprit_protocol::derived_diagnosis::DerivedChange<Identity> {
    fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        self.referenced_evidence()
    }
    fn minor(&self) -> bool {
        self.change.minor
    }
    fn reports_regression(&self, description: &DerivedDiagnosisDescription) -> bool {
        culprit_protocol::derived_diagnosis::DerivedChange::reports_regression(self, description)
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
    /// What its findings say about who or what is responsible.
    fn readings(&self) -> Result<Vec<Reading>>;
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
pub trait ArchiveDomain:
    crate::original_projection::window::history::index::HistorySource<Source: ArchiveSource<Collection = Self::Collection>>
{
    type Collection: Serialize + Send + Sync;
    type Incident: ArchivedIncident;
    type Finding: ArchivedFinding;
    type Change: ArchivedChange;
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
    /// Whether a saved incident explains exactly this revision. `source` is the capture of the revision, and `copy` what
    /// the archive shows of it.
    fn bind_revision(
        source: &Self::Source,
        original: &DiagnosticEvidenceRef,
        copy: &Self::PublicCopy,
        entry: &IncidentHistoryEntry,
        description: &DerivedDiagnosisDescription,
    ) -> Result<()>;
    /// Those that this build ships.
    fn current_rules() -> AnalysisRules;
    fn ancestry(copy: &Self::PublicCopy) -> Result<Vec<DiagnosticAncestryReference<'_>>>;
    /// Which troubles only the log of such a server shows, and how to let Culprit read it.
    fn only_in_its_log(engine: &EngineId) -> Option<Message>;
    /// In the words that the collector saved with each revision.
    fn history<'a>(
        entries: impl ExactSizeIterator<Item = &'a IncidentHistoryEntry>,
        provenance: IncidentHistoryProvenance,
        complete: bool,
    ) -> Result<IncidentHistoryReport>;

    fn definitions(row: &Self::Row) -> impl Iterator<Item = DefinitionReference<'_>>;
    fn retained_plan(text: &str, owner: Engine, roster: &Roster) -> Result<RetainedPlan<Self::Plan>>;

    /// Qualification happens before admission. Only a later admitted action may interpret the observations.
    /// Whether an answer about a window uses a capture with this description. No other one is worth a read for it.
    fn tells_of(source: &Self::Source) -> bool;
    fn qualify(captures: &[&EvidenceCapture<Self>], check: &dyn Fn() -> Result<()>) -> Result<Self::Qualified>;
    fn workload(
        captures: &[&EvidenceCapture<Self>],
        window: &PublishedResourceWindow,
        superseded: Vec<culprit_protocol::CollectedWindowSupersession>,
        pipeline: &Self::Pipeline,
        roster: &Roster,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<Self::Analysis>;
    /// A read that can't be explained is added to `gaps`.
    fn telemetry(
        captures: &[&EvidenceCapture<Self>],
        qualified: Self::Qualified,
        roster: &Roster,
        gaps: &mut Vec<culprit_protocol::WarehouseWindowGap>,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<Option<Self::Telemetry>>;
    fn prepare_window(report: &mut WindowReport<Self>);

    /// Keep a large window readable by leaving retrievable plan trees in the archive.
    fn defer_window_plans(report: &mut WindowReport<Self>);
}
