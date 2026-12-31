//! Database/time is candidate discovery only. Every relationship comes from an authenticated immutable receipt.
use super::{ArchiveDomain, EvidenceService, EvidenceSession, capacity, integrity as invalid, session::NamedCapture};
use culprit_evidence::analytical::publication::PublishedSource;
use culprit_evidence::delivery::contract::Contract;
use culprit_evidence::delivery::evidence::range_id_for;
use culprit_evidence::{
    analytical::evidence::{
        DamagedRowSet, EvidenceCapture, EvidenceCaptureMetadata, EvidenceFamily, EvidenceReadBudget,
        IncidentCandidateCursor, IncidentCandidateHint, IncidentCandidateSelection, IncidentDiscoveryPage,
        IncidentDiscoveryRequest, MAX_INCIDENT_CANDIDATE_PAGE_ROWS, Originals, RecoveryPayloadBudget,
        SelectedEvidenceRecords, VerifiedEvidenceRecord, intact,
    },
    original_projection::references,
    reader_contract::{
        IncidentTime, WarehouseArtifactsTask, WarehouseIncidentReader, WarehouseIncidentTask, WarehouseResourcesTask,
        WarehouseWindowTask,
        archive::{AnalysisContext, ArchivedIncident, ArchivedRow, EvidenceRelationship, IncidentReport, WindowReport},
    },
};
use culprit_model::{
    DatabaseIdentity, Error, ErrorDetail, Result, derived_diagnosis::DerivedInputRole, error_detail::DeliveryProblem, t,
};
use culprit_protocol::{
    DamagedRows, DiagnosticAncestryReference, DiagnosticAncestryRole, DiagnosticAncestryTarget, DiagnosticCaptureRef,
    DiagnosticEvidenceRef, EvidenceGap, EvidenceGapReason, IncidentDatabaseSelector, IncidentEvidenceAvailability,
    IncidentReadGap, MAX_COLLECTED_WINDOW_INPUTS, MAX_DERIVED_OUTPUT_BYTES, MAX_DIAGNOSTIC_ANCESTRY_LINKS,
    MAX_PUBLISHED_RESOURCE_PAGE_ROWS, PublishedResourceCursor, PublishedResourceRequest, PublishedResourceSelector,
    PublishedResourceWindow, TelemetryStream, UnreadReason, WarehouseArtifactQuery, WarehouseWindowGap,
    WarehouseWindowQuery, WarehouseWindowView, WindowOriginal, WindowWorkload, batch_id,
    derived_diagnosis::{DerivedDiagnosisDescription, DerivedInputReference},
    reports::incident_history_report::{IncidentHistoryProvenance, MAX_INCIDENT_HISTORY_REVISIONS},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
use tokio_util::sync::CancellationToken;
mod ancestry;
mod interpretation;
mod named;
mod records;
mod servers;
pub(in crate::replay) mod window;
use ancestry::Ancestry;
use named::NamedResource;
pub use window::NamedWindowQuery;

const INCIDENT_AROUND_SECONDS: i64 = 5 * 60;
const MAX_INCIDENT_EPISODES: usize = 8;
const MAX_INCIDENT_CAPTURES: usize = 32;
const MAX_INCIDENT_CANDIDATES: usize = 256;

pub struct IncidentRequest {
    pub database: IncidentDatabaseSelector,
    pub from: String,
    pub until: String,
    pub recorded_before: String,
    pub budget: EvidenceReadBudget,
}
impl IncidentRequest {
    /// Incident ancestry includes bounded private original recovery when a public projection cannot represent it.
    /// This is an archive-only read policy, independent of source acquisition or native cost approval.
    pub fn default_budget() -> EvidenceReadBudget {
        EvidenceReadBudget { recovery_payloads: Some(RecoveryPayloadBudget::default()), ..Default::default() }
    }

    /// A configured route selects candidates without opening a database or borrowing its present identity.
    pub fn around(database: &DatabaseIdentity, at: &str, budget: EvidenceReadBudget) -> Result<Self> {
        Self::for_selector(IncidentDatabaseSelector::from_route(database)?, IncidentTime::Around(at), budget)
    }
    fn in_window(
        database: IncidentDatabaseSelector,
        window: &PublishedResourceWindow,
        as_of: &str,
        budget: EvidenceReadBudget,
    ) -> Self {
        Self { database, from: window.from.clone(), until: window.until.clone(), recorded_before: as_of.into(), budget }
    }
    fn for_selector(
        database: IncidentDatabaseSelector,
        time: IncidentTime<'_>,
        budget: EvidenceReadBudget,
    ) -> Result<Self> {
        let request = match time {
            IncidentTime::Around(at) => {
                let at = around_clock(at)?;
                let radius = chrono::Duration::seconds(INCIDENT_AROUND_SECONDS);
                Self {
                    database,
                    from: at.checked_sub_signed(radius).ok_or_else(invalid)?.to_rfc3339(),
                    until: at.checked_add_signed(radius).ok_or_else(invalid)?.to_rfc3339(),
                    recorded_before: chrono::Utc::now().to_rfc3339(),
                    budget,
                }
            }
            IncidentTime::Window { window, as_of } => Self::in_window(database, window, as_of, budget),
        };
        request.discovery(&request.database, None, None).within_budget(budget)?;
        Ok(request)
    }
    fn discovery(
        &self,
        database: &IncidentDatabaseSelector,
        episode: Option<(&str, u32)>,
        after: Option<IncidentCandidateCursor>,
    ) -> IncidentDiscoveryRequest {
        let selection = match episode {
            Some((episode_id, controller_version)) => IncidentCandidateSelection::Episode {
                database: database.clone(),
                episode_id: episode_id.into(),
                controller_version,
            },
            None => IncidentCandidateSelection::Around {
                database: database.clone(),
                from: self.from.clone(),
                until: self.until.clone(),
            },
        };
        IncidentDiscoveryRequest {
            selection,
            recorded_before: self.recorded_before.clone(),
            after,
            page_rows: MAX_INCIDENT_CANDIDATE_PAGE_ROWS,
        }
    }
}
impl<D: ArchiveDomain> EvidenceService<D> {
    /// The selector comes from resource discovery; the same action authenticates its actual namespace before
    /// candidate queries, then keeps the remaining budget/deadline for the existing ancestry assembler.
    pub async fn resource_incident(
        &self,
        selector: &PublishedResourceSelector,
        time: IncidentTime<'_>,
        budget: EvidenceReadBudget,
        cancellation: &CancellationToken,
    ) -> Result<IncidentReport<D>> {
        selector.validate()?;
        let request = IncidentRequest::for_selector(selector.database.clone(), time, budget)?;
        let resource = NamedResource::from(selector.clone());
        complete_resource(self.session(budget, cancellation)?, &self.contract, resource, request).await
    }

    pub async fn incident(
        &self,
        request: &IncidentRequest,
        cancellation: &CancellationToken,
    ) -> Result<IncidentReport<D>> {
        request.discovery(&request.database, None, None).within_budget(request.budget)?;
        let session = self.session(request.budget, cancellation)?;
        Assembly::new(session, &self.contract, Originals::WithinRoom).read(request).await
    }
}

fn around_clock(at: &str) -> Result<chrono::DateTime<chrono::Utc>> {
    culprit_model::parse_utc_instant(at).map_err(|_| invalid())
}

async fn complete_resource<'a, D: ArchiveDomain>(
    mut session: EvidenceSession<'a, D>,
    contract: &'a Contract,
    resource: NamedResource,
    request: IncidentRequest,
) -> Result<IncidentReport<D>> {
    session.validate_resource_selector(&resource.selector).await?;
    let mut assembly = Assembly::new(session, contract, Originals::WithinRoom);
    assembly.servers = resource.servers;
    Box::pin(assembly.read(&request)).await
}

/// One revision as the archive shows it to everybody.
struct SelectedRevision<Copy> {
    copy: Copy,
    previous: Option<culprit_protocol::EpisodeRevision>,
    reference: DiagnosticEvidenceRef,
    /// This read opened the private original too, and both say the same.
    is_authenticated: bool,
}
struct Assembly<'a, D: ArchiveDomain> {
    session: EvidenceSession<'a, D>,
    contract: &'a Contract,
    /// Those of the database that is asked for. What happened to them happened to it.
    servers: BTreeSet<IncidentDatabaseSelector>,
    /// A list opens one only for what the archive can't show. The detail of an incident opens those that it has room for.
    originals: Originals,
    captures: BTreeMap<String, Arc<EvidenceCapture<D>>>,
    metadata: BTreeMap<String, EvidenceCaptureMetadata<D>>,
    missing_originals: BTreeSet<String>,
    /// The ranges that the archive named and the recovery store can't show, and why.
    unreadable: BTreeMap<String, EvidenceGapReason>,
    /// The damaged rows that no capture above has among its gaps.
    damaged: DamagedRowSet,
    selected_records: records::RecordSelections<D>,
    revisions: BTreeMap<(u32, String, culprit_protocol::EpisodeRevision), SelectedRevision<D::PublicCopy>>,
    incidents: BTreeMap<(String, String), D::Incident>,
    input_captures: BTreeMap<String, (DiagnosticEvidenceRef, DerivedInputReference)>,
    analyses: BTreeMap<String, AnalysisContext>,
    interpretations: Vec<culprit_protocol::IncidentInterpretation>,
    gaps: Vec<IncidentReadGap>,
    candidate_rows: u32,
    capture_limit: usize,
    /// Something had no room any more. What was read before stays, and whoever asked is told that it isn't everything.
    is_limited: bool,
}
/// An episode, and the database or the server that it happened to.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct EpisodeOf {
    episode_id: String,
    controller_version: u32,
    database: IncidentDatabaseSelector,
}
impl EpisodeOf {
    fn new(incident: &impl ArchivedIncident) -> Result<Self> {
        let entry = incident.entry();
        Ok(Self {
            episode_id: entry.episode_id.clone(),
            controller_version: entry.controller_version,
            database: incident.database().ok_or_else(invalid)?.clone(),
        })
    }
}
/// An incident that belongs to its revision, or why nobody can tell.
type Proven<Incident> = std::result::Result<Incident, UnreadReason>;

enum Captured<D: ArchiveDomain> {
    Read(Arc<EvidenceCapture<D>>),
    NoRoom,
    Unavailable(EvidenceGapReason),
}
impl<'a, D: ArchiveDomain> Assembly<'a, D> {
    fn new(session: EvidenceSession<'a, D>, contract: &'a Contract, originals: Originals) -> Self {
        Self {
            session,
            contract,
            servers: BTreeSet::new(),
            originals,
            captures: BTreeMap::new(),
            metadata: BTreeMap::new(),
            missing_originals: BTreeSet::new(),
            unreadable: BTreeMap::new(),
            damaged: DamagedRowSet::default(),
            selected_records: records::RecordSelections::new(),
            revisions: BTreeMap::new(),
            incidents: BTreeMap::new(),
            input_captures: BTreeMap::new(),
            analyses: BTreeMap::new(),
            interpretations: vec![],
            gaps: vec![],
            candidate_rows: 0,
            capture_limit: MAX_INCIDENT_CAPTURES,
            is_limited: false,
        }
    }
    async fn read(mut self, request: &IncidentRequest) -> Result<IncidentReport<D>> {
        self.collect(request).await?;
        if self.is_limited && self.incidents.is_empty() {
            return Err(capacity());
        }
        self.finish(request).await
    }
    /// Whether a read ended because its allowance is used up. Any other failure stays one.
    fn stops_at(&mut self, error: &Error) -> bool {
        let is_limit = self.session.reached_limit(error);
        self.is_limited |= is_limit;
        is_limit
    }
    fn note_capture_limit(&mut self) {
        self.note(IncidentReadGap::CaptureLimit);
    }
    /// Once is enough for each gap.
    fn note(&mut self, gap: IncidentReadGap) {
        if !self.gaps.contains(&gap) {
            self.gaps.push(gap);
        }
    }
    async fn collect(&mut self, request: &IncidentRequest) -> Result<()> {
        // Its own incidents come first. Those of its servers get the room that is left.
        let mut episodes = self.episodes_of(&request.database, request).await?;
        self.find_servers(request).await?;
        for server in self.servers.clone() {
            match self.episodes_of(&server, request).await {
                Ok(mut more) => episodes.append(&mut more),
                Err(error) if self.stops_at(&error) => {
                    self.note(IncidentReadGap::CandidateLimit);
                    break;
                }
                Err(error) => return Err(error),
            }
        }
        self.complete_episodes(request, episodes).await
    }
    async fn episodes_of(
        &mut self,
        database: &IncidentDatabaseSelector,
        request: &IncidentRequest,
    ) -> Result<BTreeSet<EpisodeOf>> {
        let window = request.discovery(database, None, None);
        let around = self.discover(window.clone()).await?;
        let mut episodes = BTreeSet::new();
        for hint in &around.candidates {
            if let Some(incident) = self.candidate(hint, &window).await? {
                episodes.insert(EpisodeOf::new(&incident)?);
            }
        }
        if around.next.is_some() {
            self.note(IncidentReadGap::CandidateLimit);
        }
        Ok(episodes)
    }
    async fn complete_episodes(&mut self, request: &IncidentRequest, mut episodes: BTreeSet<EpisodeOf>) -> Result<()> {
        if episodes.len() > MAX_INCIDENT_EPISODES {
            self.note(IncidentReadGap::EpisodeLimit);
            episodes = episodes.into_iter().take(MAX_INCIDENT_EPISODES).collect();
        }
        for EpisodeOf { episode_id, controller_version, database } in episodes {
            let mut after = None;
            loop {
                if self.candidate_rows as usize + MAX_INCIDENT_CANDIDATE_PAGE_ROWS as usize + 1
                    > MAX_INCIDENT_CANDIDATES
                {
                    self.note(IncidentReadGap::CandidateLimit);
                    break;
                }
                let selection = request.discovery(&database, Some((&episode_id, controller_version)), after);
                let page = match self.discover(selection.clone()).await {
                    Ok(page) => page,
                    Err(error) if self.stops_at(&error) => {
                        self.note(IncidentReadGap::CandidateLimit);
                        return Ok(());
                    }
                    Err(error) => return Err(error),
                };
                for hint in &page.candidates {
                    // What is left proves the evidence of the revisions that are there already.
                    if self.session.is_nearly_spent() || self.revisions.len() >= MAX_INCIDENT_HISTORY_REVISIONS {
                        self.note(IncidentReadGap::CandidateLimit);
                        return Ok(());
                    }
                    self.candidate(hint, &selection).await?;
                }
                let Some(next) = page.next else {
                    break;
                };
                after = Some(next);
            }
        }
        Ok(())
    }
    async fn finish(&mut self, request: &IncidentRequest) -> Result<IncidentReport<D>> {
        let relationships = self.authenticate_ancestry().await?;
        self.admit_retained()?;
        culprit_evidence::original_projection::admit_captures_in(
            self.captures.values().map(Arc::as_ref),
            self.session.roster(),
        )?;
        self.render_incidents()?;
        self.report(request, relationships)
    }

    // Discovery and duplicate checks compare the saved wording. Translate only
    // the reader-owned copies after that comparison and the ancestry read.
    fn render_incidents(&mut self) -> Result<()> {
        for incident in self.incidents.values_mut() {
            self.session.check()?;
            incident.refresh_for_reader()?;
        }
        self.choose_analyses()
    }

    fn admit_retained(&self) -> Result<()> {
        let mut owners = culprit_evidence::original_projection::OriginalOwners::default();
        for metadata in self.metadata.values() {
            self.session.check()?;
            owners.inspect(metadata.source())?;
        }
        for incident in self.incidents.values() {
            self.session.check()?;
            owners.inspect(incident)?;
        }
        for revision in self.revisions.values() {
            self.session.check()?;
            owners.inspect(&revision.copy)?;
        }
        for analysis in self.analyses.values() {
            self.session.check()?;
            owners.inspect(analysis)?;
        }
        self.session.check()?;
        owners.admit(self.session.roster())
    }

    async fn authenticate_ancestry(&mut self) -> Result<Vec<EvidenceRelationship>> {
        let mut ancestry = Ancestry::default();
        for revision in self.revisions.values() {
            ancestry.observe(D::ancestry(&revision.copy)?, &revision.reference)?;
        }
        for (revision, input) in self.input_captures.values() {
            ancestry.input_capture(revision, input)?;
        }
        let relationships = self.authenticate(ancestry).await?;
        self.predecessor_gaps();
        Ok(relationships)
    }

    fn report(
        &mut self,
        request: &IncidentRequest,
        relationships: Vec<EvidenceRelationship>,
    ) -> Result<IncidentReport<D>> {
        if let Some(damaged) = self.damaged_rows() {
            self.gaps.push(IncidentReadGap::DamagedRows { damaged });
        }
        // Choosing the analyses left one of each revision.
        let provenance = match self.revisions.values().all(|revision| revision.is_authenticated) {
            true => IncidentHistoryProvenance::AuthenticatedCapture,
            false => IncidentHistoryProvenance::PublishedRow,
        };
        let entries = self.incidents.values().map(ArchivedIncident::entry);
        let history = D::history(entries, provenance, self.gaps.is_empty())?;
        Ok(culprit_protocol::IncidentReadReport {
            database: request.database.clone(),
            from: request.from.clone(),
            until: request.until.clone(),
            recorded_before: request.recorded_before.clone(),
            discovery_complete: self.gaps.is_empty(),
            incidents: std::mem::take(&mut self.incidents).into_values().collect(),
            interpretations: std::mem::take(&mut self.interpretations),
            analyses: std::mem::take(&mut self.analyses).into_values().collect(),
            history,
            relationships,
            gaps: std::mem::take(&mut self.gaps),
            archive_work: self.session.completed_metrics().clone(),
            candidate_rows: self.candidate_rows,
        })
    }
    async fn discover(&mut self, request: IncidentDiscoveryRequest) -> Result<IncidentDiscoveryPage> {
        let mut page = self.session.incident_candidates(&request).await?;
        self.damaged.append(&mut page.damaged);
        self.candidate_rows = self.candidate_rows.checked_add(page.charged_candidate_rows).ok_or_else(capacity)?;
        if self.candidate_rows as usize > MAX_INCIDENT_CANDIDATES {
            return Err(capacity());
        }
        Ok(page)
    }
    /// Every damaged row that this answer met and couldn't replace by its original.
    fn damaged_rows(&self) -> Option<DamagedRows> {
        let mut damaged = self.damaged.clone();
        for capture in self.captures.values() {
            damaged.insert_gaps(capture.range_id(), capture.collected_until(), capture.gaps());
        }
        for metadata in self.metadata.values() {
            damaged.insert_gaps(metadata.range_id(), metadata.collected_until(), metadata.gaps());
        }
        for selected in self.selected_records.all() {
            let metadata = selected.metadata();
            damaged.insert_gaps(metadata.range_id(), metadata.collected_until(), selected.gaps());
        }
        damaged.told()
    }
    fn has_room(&self) -> bool {
        let known = [self.captures.len(), self.metadata.len(), self.missing_originals.len(), self.unreadable.len()];
        known.iter().sum::<usize>() < self.capture_limit
    }
    async fn capture(&mut self, range: &str, families: &[EvidenceFamily]) -> Result<Captured<D>> {
        if let Some(reason) = self.unreadable.get(range) {
            return Ok(Captured::Unavailable(*reason));
        }
        let mut families = families.to_vec();
        if let Some(cached) = self.captures.get(range) {
            if families.iter().all(|family| cached.families().contains(family)) {
                return Ok(Captured::Read(cached.clone()));
            }
            for family in cached.families() {
                if !families.contains(family) {
                    families.push(*family);
                }
            }
        } else if !self.metadata.contains_key(range) && !self.has_room() {
            self.note_capture_limit();
            return Ok(Captured::NoRoom);
        }
        let capture = match self.session.read_named(range, |_| Ok(families)).await {
            Ok(NamedCapture::Read(capture)) => *capture,
            Ok(NamedCapture::Missing(reason)) => {
                self.unreadable.insert(range.into(), reason);
                return Ok(Captured::Unavailable(reason));
            }
            Ok(NamedCapture::NotWanted) => return Err(invalid()),
            Err(error) if self.stops_at(&error) => {
                self.note_capture_limit();
                return Ok(Captured::NoRoom);
            }
            Err(error) => return Err(error),
        };
        if let Some(cached) = self.captures.get(range)
            && (cached.capture() != capture.capture()
                || cached.capture_manifest_sha256() != capture.capture_manifest_sha256()
                || cached.source() != capture.source())
        {
            return Err(invalid());
        }
        if let Some(metadata) = self.metadata.remove(range)
            && (metadata.capture() != capture.capture()
                || metadata.capture_manifest_sha256() != capture.capture_manifest_sha256()
                || metadata.source() != capture.source()
                || metadata.collected_from() != capture.collected_from()
                || metadata.collected_until() != capture.collected_until())
        {
            return Err(invalid());
        }
        let capture = Arc::new(capture);
        self.captures.insert(range.into(), capture.clone());
        Ok(Captured::Read(capture))
    }
    /// The archive only points to a row. What the row says comes from its proven copy.
    async fn candidate(
        &mut self,
        hint: &IncidentCandidateHint,
        selection: &IncidentDiscoveryRequest,
    ) -> Result<Option<D::Incident>> {
        let unavailable = |gaps| IncidentReadGap::CandidateUnavailable {
            range_id: hint.position.range_id.clone(),
            batch_id: hint.position.batch_id.clone(),
            row_ordinal: hint.position.row_ordinal,
            gaps,
        };
        let capture = match self.capture(&hint.position.range_id, &[EvidenceFamily::DerivedIncidents]).await? {
            Captured::Read(capture) => capture,
            Captured::NoRoom => return Ok(None),
            Captured::Unavailable(reason) => {
                if reason == EvidenceGapReason::Damaged {
                    self.leave_out(hint);
                }
                self.gaps.push(unavailable(vec![ancestry::whole_capture(reason)]));
                return Ok(None);
            }
        };
        if capture
            .captured_rows(TelemetryStream::DerivedIncidents)
            .is_none_or(|count| hint.position.row_ordinal > count)
            || hint.position.batch_id != batch_id(&capture.capture().observation_id, TelemetryStream::DerivedIncidents)?
        {
            self.leave_out(hint);
            return Ok(None);
        }
        let Some(record) = capture
            .records()
            .iter()
            .find(|row| row.batch_id() == hint.position.batch_id && row.row_ordinal() == hint.position.row_ordinal)
        else {
            self.gaps.push(unavailable(capture.gaps().to_vec()));
            return Ok(None);
        };
        let Some(ArchivedRow::Incident(incident)) = D::published(&record.row().record) else {
            return Err(invalid());
        };
        let description = capture.source().observation_envelope().diagnosis().ok_or_else(invalid)?;
        let entry = incident.entry();
        let is_asked_for = incident.database() == selection.selection.database()
            && match &selection.selection {
                IncidentCandidateSelection::Around { .. } => true,
                IncidentCandidateSelection::Episode { episode_id, controller_version, .. } => {
                    entry.episode_id == *episode_id && entry.controller_version == *controller_version
                }
                IncidentCandidateSelection::Open { .. } => false,
            };
        if !is_asked_for || !description.contains_capture_for(incident.revision_reference()) {
            self.leave_out(hint);
            return Ok(None);
        }
        if !selection.accepts_original_clocks(
            incident.entry().first_seen_at.as_str(),
            incident.entry().last_seen_at.as_str(),
            &description.recorded_at,
            incident.original_interval(),
        )? {
            self.gaps.push(IncidentReadGap::CandidateClockBoundary {
                range_id: hint.position.range_id.clone(),
                batch_id: hint.position.batch_id.clone(),
                row_ordinal: hint.position.row_ordinal,
            });
            return Ok(None);
        }
        Ok(self.observe_incident(incident, description, &capture).await?.ok())
    }
    fn leave_out(&mut self, hint: &IncidentCandidateHint) {
        let position = &hint.position;
        self.damaged.insert_row(&position.range_id, &position.batch_id, position.row_ordinal, Some(&hint.recorded_at));
    }
    /// An incident whose saved rows contradict each other costs only itself.
    async fn observe_incident(
        &mut self,
        incident: &D::Incident,
        description: &DerivedDiagnosisDescription,
        analysis: &EvidenceCapture<D>,
    ) -> Result<Proven<D::Incident>> {
        match intact(self.prove_incident(incident, description, analysis).await)? {
            Some(proven) => Ok(proven),
            None if !self.session.can_go_on() => Err(invalid()),
            None => {
                let original = incident.revision_reference();
                let range = range_id_for(self.contract, &original.capture)?;
                let ordinal = original.row_ordinal.saturating_add(1);
                self.damaged.insert_row(&range, &original.batch_id, ordinal, Some(&description.recorded_at));
                Ok(Err(UnreadReason::Damaged))
            }
        }
    }
    /// Both row discovery and whole-window publication reads arrive here after the same canonical decoder/proof.
    /// The revision and all its ancestry are still looked up independently through this one session.
    async fn prove_incident(
        &mut self,
        incident: &D::Incident,
        description: &DerivedDiagnosisDescription,
        analysis: &EvidenceCapture<D>,
    ) -> Result<Proven<D::Incident>> {
        if !incident.fits_description(description) {
            return Err(invalid());
        }
        let original = incident.revision_reference().clone();
        let analysis_capture = references::from_capture(analysis)?;
        let analysis_key = analysis_capture.key()?;
        let context = AnalysisContext { capture: analysis_capture, description: description.clone() };
        if let Some(previous) = self.analyses.get(&analysis_key) {
            if previous.capture != context.capture || previous.description != context.description {
                return Err(DeliveryProblem::Conflict.error());
            }
        } else {
            self.analyses.insert(analysis_key, context);
        }
        let selected = self.record_lookup(std::slice::from_ref(&original)).await?;
        let availability = selected.availability(&original)?;
        if let IncidentEvidenceAvailability::Unavailable { gaps } = &availability {
            let (reference, gaps) = (Box::new(original.clone()), gaps.clone());
            self.note(IncidentReadGap::OriginalUnavailable { reference, gaps });
        }
        let Some(copy) = selected.copy(&original)? else {
            return Ok(Err(match availability {
                IncidentEvidenceAvailability::LimitReached => UnreadReason::NoRoom,
                IncidentEvidenceAvailability::Unavailable { gaps } => UnreadReason::of(&gaps),
                // The row isn't the revision that the incident says it explains.
                IncidentEvidenceAvailability::Authenticated | IncidentEvidenceAvailability::Published => {
                    return Err(invalid());
                }
            }));
        };
        let source = selected.source(&original)?.ok_or_else(invalid)?;
        let entry = incident.entry();
        D::bind_revision(source, &original, copy, entry, description)?;
        let opened = selected.original(&original)?.map(|row| D::public_copy(&row.row().record)).transpose()?;
        let is_authenticated = opened.as_ref().is_some_and(|opened| opened.as_ref() == Some(copy));
        if opened.is_some() && !is_authenticated {
            self.note(IncidentReadGap::OriginalDiffers {
                episode_id: entry.episode_id.clone(),
                revision: entry.revision,
                reference: Box::new(original.clone()),
            });
        }
        for input in &description.inputs {
            let key = culprit_protocol::capture_digest(&(&original, input))?;
            if self.input_captures.len() < MAX_DIAGNOSTIC_ANCESTRY_LINKS || self.input_captures.contains_key(&key) {
                self.input_captures.entry(key).or_insert_with(|| (original.clone(), input.clone()));
            } else {
                self.note_capture_limit();
            }
        }
        let key = (entry.controller_version, entry.episode_id.clone(), entry.revision);
        if let Some(prior) = self.revisions.get(&key) {
            if prior.copy != *copy || prior.reference != original {
                return Err(DeliveryProblem::Conflict.error());
            }
        } else {
            let (copy, previous) = (copy.clone(), entry.previous_revision);
            self.revisions.insert(key, SelectedRevision { copy, previous, reference: original, is_authenticated });
        }
        let analysis_key = (incident.analysis_id().to_owned(), entry.revision_id.clone());
        if let Some(prior) = self.incidents.get(&analysis_key) {
            if prior != incident {
                return Err(DeliveryProblem::Conflict.error());
            }
        } else {
            self.incidents.insert(analysis_key, incident.clone());
        }
        Ok(Ok(incident.clone()))
    }
    fn predecessor_gaps(&mut self) {
        for ((controller, episode, _), revision) in &self.revisions {
            if let Some(previous) = revision.previous {
                let key = (*controller, episode.clone(), previous);
                if !self.revisions.contains_key(&key) {
                    self.gaps.push(IncidentReadGap::PredecessorNotSelected {
                        episode_id: episode.clone(),
                        controller_version: *controller,
                        revision: previous,
                    });
                }
            }
        }
    }
}

impl<D: ArchiveDomain> WarehouseIncidentReader<D::Replies> for EvidenceService<D> {
    fn resources<'a>(
        &'a self,
        request: &'a PublishedResourceRequest,
        cancellation: &'a CancellationToken,
    ) -> WarehouseResourcesTask<'a, D::Collection> {
        Box::pin(self.resources(request, EvidenceReadBudget::default(), cancellation))
    }
    fn window<'a>(
        &'a self,
        request: &'a WarehouseWindowQuery,
        cancellation: &'a CancellationToken,
    ) -> WarehouseWindowTask<'a, WindowReport<D>> {
        Box::pin(self.window(request, IncidentRequest::default_budget(), cancellation))
    }
    fn artifacts<'a>(
        &'a self,
        request: &'a WarehouseArtifactQuery,
        cancellation: &'a CancellationToken,
    ) -> WarehouseArtifactsTask<'a, D::Plan> {
        Box::pin(self.artifacts(request, Self::artifact_budget(request), cancellation))
    }
    fn incident<'a>(
        &'a self,
        resource: &'a PublishedResourceSelector,
        time: IncidentTime<'a>,
        cancellation: &'a CancellationToken,
    ) -> WarehouseIncidentTask<'a, IncidentReport<D>> {
        Box::pin(self.resource_incident(resource, time, IncidentRequest::default_budget(), cancellation))
    }
}
