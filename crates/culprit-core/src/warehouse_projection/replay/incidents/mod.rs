//! Database/time is candidate discovery only. Every relationship comes from an authenticated immutable receipt.
use super::{EvidenceService, EvidenceSession};
use crate::evidence::{EvidenceCapture, EvidenceCaptureMetadata, SelectedEvidenceRecords, VerifiedEvidenceRecord};
use crate::retained_synthesis::collected_resources::references;
use crate::{telemetry::*, *};
use culprit_core::analysis::incident_history::{HistoryRevision, explain};
use culprit_evidence::analytical::evidence::*;
use culprit_evidence::delivery::contract::Contract;
use culprit_evidence::delivery::evidence::range_id_for;
use culprit_read::cancellation::CollectionCancellation;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
mod ancestry;
mod named;
mod records;
pub(in crate::warehouse_projection) mod window;
use ancestry::Ancestry;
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
        Self::around_selector(IncidentDatabaseSelector::from_route(database)?, at, budget)
    }
    fn around_selector(database: IncidentDatabaseSelector, at: &str, budget: EvidenceReadBudget) -> Result<Self> {
        let at = around_clock(at)?;
        let radius = chrono::Duration::seconds(INCIDENT_AROUND_SECONDS);
        let request = Self {
            database,
            from: at.checked_sub_signed(radius).ok_or_else(invalid)?.to_rfc3339(),
            until: at.checked_add_signed(radius).ok_or_else(invalid)?.to_rfc3339(),
            recorded_before: chrono::Utc::now().to_rfc3339(),
            budget,
        };
        request.discovery(None, None).within_budget(budget)?;
        Ok(request)
    }
    fn discovery(
        &self,
        episode: Option<(&str, u32)>,
        after: Option<IncidentCandidateCursor>,
    ) -> IncidentDiscoveryRequest {
        let selection = match episode {
            Some((episode_id, controller_version)) => IncidentCandidateSelection::Episode {
                database: self.database.clone(),
                episode_id: episode_id.into(),
                controller_version,
            },
            None => IncidentCandidateSelection::Around {
                database: self.database.clone(),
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
impl EvidenceService {
    /// The selector comes from resource discovery; the same action authenticates its actual namespace before
    /// candidate queries, then keeps the remaining budget/deadline for the existing ancestry assembler.
    pub async fn resource_incident(
        &self,
        selector: &PublishedResourceSelector,
        around: &str,
        budget: EvidenceReadBudget,
        cancellation: &CollectionCancellation,
    ) -> Result<IncidentReadReport> {
        selector.validate()?;
        let request = IncidentRequest::around_selector(selector.database.clone(), around, budget)?;
        complete_resource(self.session(budget, cancellation)?, &self.contract, selector, request).await
    }

    pub async fn incident(
        &self,
        request: &IncidentRequest,
        cancellation: &CollectionCancellation,
    ) -> Result<IncidentReadReport> {
        request.discovery(None, None).within_budget(request.budget)?;
        Assembly::new(self.session(request.budget, cancellation)?, &self.contract).read(request).await
    }
}

fn around_clock(at: &str) -> Result<chrono::DateTime<chrono::Utc>> {
    if at.len() > 64 || ObservationBounds::new(at, at).is_none() {
        return Err(invalid());
    }
    chrono::DateTime::parse_from_rfc3339(at).map(|at| at.with_timezone(&chrono::Utc)).map_err(|_| invalid())
}

async fn complete_resource<'a>(
    mut session: EvidenceSession<'a>,
    contract: &'a Contract,
    selector: &PublishedResourceSelector,
    request: IncidentRequest,
) -> Result<IncidentReadReport> {
    session.validate_resource_selector(selector).await?;
    Box::pin(Assembly::new(session, contract).read(&request)).await
}

struct SelectedRevision {
    row: DiagnosticRevision,
    reference: DiagnosticEvidenceRef,
}
struct Assembly<'a> {
    session: EvidenceSession<'a>,
    contract: &'a Contract,
    captures: BTreeMap<String, Arc<EvidenceCapture>>,
    metadata: BTreeMap<String, EvidenceCaptureMetadata>,
    missing_originals: BTreeSet<String>,
    selected_records: records::RecordSelections,
    revisions: BTreeMap<(u32, String, String), SelectedRevision>,
    incidents: BTreeMap<(String, String), DerivedIncident>,
    input_captures: BTreeMap<String, (DiagnosticEvidenceRef, DerivedInputReference)>,
    analyses: BTreeMap<String, IncidentAnalysisContext>,
    gaps: Vec<IncidentReadGap>,
    candidate_rows: u32,
    capture_limit: usize,
}
impl<'a> Assembly<'a> {
    fn new(session: EvidenceSession<'a>, contract: &'a Contract) -> Self {
        Self {
            session,
            contract,
            captures: BTreeMap::new(),
            metadata: BTreeMap::new(),
            missing_originals: BTreeSet::new(),
            selected_records: records::RecordSelections::default(),
            revisions: BTreeMap::new(),
            incidents: BTreeMap::new(),
            input_captures: BTreeMap::new(),
            analyses: BTreeMap::new(),
            gaps: vec![],
            candidate_rows: 0,
            capture_limit: MAX_INCIDENT_CAPTURES,
        }
    }
    async fn read(mut self, request: &IncidentRequest) -> Result<IncidentReadReport> {
        self.collect(request).await?;
        self.finish(request).await
    }
    async fn collect(&mut self, request: &IncidentRequest) -> Result<()> {
        let window = request.discovery(None, None);
        let around = self.discover(window.clone()).await?;
        let mut episodes = BTreeSet::new();
        for hint in &around.candidates {
            if let Some(incident) = self.candidate(hint, &window).await? {
                episodes.insert((incident.entry.episode_id.clone(), incident.entry.controller_version));
            }
        }
        if around.next.is_some() {
            self.gaps.push(IncidentReadGap::CandidateLimit);
        }
        self.complete_episodes(request, episodes).await
    }
    async fn complete_episodes(
        &mut self,
        request: &IncidentRequest,
        mut episodes: BTreeSet<(String, u32)>,
    ) -> Result<()> {
        if episodes.len() > MAX_INCIDENT_EPISODES {
            self.gaps.push(IncidentReadGap::EpisodeLimit);
            episodes = episodes.into_iter().take(MAX_INCIDENT_EPISODES).collect();
        }
        for (episode, controller) in episodes {
            let mut after = None;
            loop {
                if self.candidate_rows as usize + MAX_INCIDENT_CANDIDATE_PAGE_ROWS as usize + 1
                    > MAX_INCIDENT_CANDIDATES
                {
                    self.gaps.push(IncidentReadGap::CandidateLimit);
                    break;
                }
                let selection = request.discovery(Some((&episode, controller)), after);
                let page = self.discover(selection.clone()).await?;
                for hint in &page.candidates {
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
    async fn finish(&mut self, request: &IncidentRequest) -> Result<IncidentReadReport> {
        let relationships = self.authenticate_ancestry().await?;
        self.admit_retained()?;
        for capture in self.captures.values() {
            admit_capture(capture, self.session.roster())?;
        }
        self.report(request, relationships)
    }

    fn admit_retained(&self) -> Result<()> {
        self.session.check()?;
        let roster = self.session.roster();
        for metadata in self.metadata.values() {
            roster.admit_value(metadata.source())?;
        }
        for incident in self.incidents.values() {
            roster.admit_value(incident)?;
        }
        for revision in self.revisions.values() {
            roster.admit_value(&revision.row)?;
        }
        for analysis in self.analyses.values() {
            roster.admit_value(analysis)?;
        }
        Ok(())
    }

    async fn authenticate_ancestry(&mut self) -> Result<Vec<IncidentEvidenceRelationship>> {
        let mut ancestry = Ancestry::default();
        for revision in self.revisions.values() {
            ancestry.observe(&revision.row, &revision.reference)?;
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
        relationships: Vec<IncidentEvidenceRelationship>,
    ) -> Result<IncidentReadReport> {
        let selected = self
            .revisions
            .values()
            .map(|row| HistoryRevision { revision: &row.row, original: Some(&row.reference) })
            .collect::<Vec<_>>();
        let history = explain(&selected, IncidentHistoryProvenance::AuthenticatedCapture, self.gaps.is_empty())?;
        Ok(IncidentReadReport {
            database: request.database.clone(),
            from: request.from.clone(),
            until: request.until.clone(),
            recorded_before: request.recorded_before.clone(),
            discovery_complete: self.gaps.is_empty(),
            incidents: std::mem::take(&mut self.incidents).into_values().collect(),
            analyses: std::mem::take(&mut self.analyses).into_values().collect(),
            history,
            relationships,
            gaps: std::mem::take(&mut self.gaps),
            archive_work: crate::retained_synthesis::collected_context::read_metrics(self.session.completed_metrics()),
            candidate_rows: self.candidate_rows,
        })
    }
    async fn discover(&mut self, request: IncidentDiscoveryRequest) -> Result<IncidentDiscoveryPage> {
        let page = self.session.incident_candidates(&request).await?;
        self.candidate_rows = self.candidate_rows.checked_add(page.charged_candidate_rows).ok_or_else(capacity)?;
        if self.candidate_rows as usize > MAX_INCIDENT_CANDIDATES {
            return Err(capacity());
        }
        Ok(page)
    }
    async fn capture(&mut self, range: &str, families: &[EvidenceFamily]) -> Result<Option<Arc<EvidenceCapture>>> {
        let mut families = families.to_vec();
        if let Some(cached) = self.captures.get(range) {
            if families.iter().all(|family| cached.families().contains(family)) {
                return Ok(Some(cached.clone()));
            }
            for family in cached.families() {
                if !families.contains(family) {
                    families.push(*family);
                }
            }
        } else if !self.metadata.contains_key(range)
            && self.captures.len() + self.metadata.len() + self.missing_originals.len() >= self.capture_limit
        {
            self.gaps.push(IncidentReadGap::CaptureLimit);
            return Ok(None);
        }
        let capture = self.session.read(range, &families).await?;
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
        Ok(Some(capture))
    }
    async fn candidate(
        &mut self,
        hint: &IncidentCandidateHint,
        selection: &IncidentDiscoveryRequest,
    ) -> Result<Option<DerivedIncident>> {
        let Some(capture) = self.capture(&hint.position.range_id, &[EvidenceFamily::DerivedIncidents]).await? else {
            return Ok(None);
        };
        if capture
            .captured_rows(TelemetryStream::DerivedIncidents)
            .is_none_or(|count| hint.position.row_ordinal > count)
            || hint.position.batch_id != batch_id(&capture.capture().observation_id, TelemetryStream::DerivedIncidents)?
        {
            return Err(invalid());
        }
        let Some(record) = capture
            .records()
            .iter()
            .find(|row| row.batch_id() == hint.position.batch_id && row.row_ordinal() == hint.position.row_ordinal)
        else {
            self.gaps.push(IncidentReadGap::CandidateUnavailable {
                range_id: hint.position.range_id.clone(),
                batch_id: hint.position.batch_id.clone(),
                row_ordinal: hint.position.row_ordinal,
                gaps: capture.gaps().to_vec(),
            });
            return Ok(None);
        };
        let TelemetryRecord::DerivedIncident(incident) = &record.row().record else {
            return Err(invalid());
        };
        let SourceObservation::DerivedDiagnosis(description) = &capture.source().observation else {
            return Err(invalid());
        };
        if incident.database.as_ref() != Some(&hint.database)
            || incident.revision_reference != hint.original
            || incident.entry.revision_id != hint.revision_id
            || incident.entry.episode_id != hint.position.episode_id
            || incident.entry.controller_version != hint.position.controller_version
            || incident.entry.revision != hint.position.revision
            || !description.contains_capture_for(&incident.revision_reference)
        {
            return Err(invalid());
        }
        if !selection.accepts_original_clocks(
            &description.observed_from,
            &description.observed_until,
            &description.recorded_at,
            incident.original_interval.as_ref(),
        )? {
            self.gaps.push(IncidentReadGap::CandidateClockBoundary {
                range_id: hint.position.range_id.clone(),
                batch_id: hint.position.batch_id.clone(),
                row_ordinal: hint.position.row_ordinal,
            });
            return Ok(None);
        }
        self.observe_incident(incident, description, &capture).await
    }
    /// Both row discovery and whole-window publication reads arrive here after the same canonical decoder/proof.
    /// The original revision and all its ancestry are still independently reopened through this one session.
    async fn observe_incident(
        &mut self,
        incident: &DerivedIncident,
        description: &DerivedDiagnosisDescription,
        analysis: &EvidenceCapture,
    ) -> Result<Option<DerivedIncident>> {
        if !incident.fits_description(description) {
            return Err(invalid());
        }
        let original = incident.revision_reference.clone();
        let analysis_capture = DiagnosticCaptureRef {
            capture: analysis.capture().clone(),
            manifest_sha256: analysis.capture_manifest_sha256().into(),
            source_scope_id: analysis.source().captured_range()?.scope_id,
        };
        let analysis_key = analysis_capture.key()?;
        let context = IncidentAnalysisContext { capture: analysis_capture, description: description.clone() };
        if let Some(previous) = self.analyses.get(&analysis_key) {
            if previous.description != context.description {
                return Err(DeliveryProblem::Conflict.error());
            }
        } else {
            self.analyses.insert(analysis_key, context);
        }
        let selected = self.record_lookup(std::slice::from_ref(&original)).await?;
        let Some(row) = selected.selected(&original)? else {
            self.gaps.push(IncidentReadGap::OriginalUnavailable {
                reference: Box::new(original.clone()),
                gaps: selected.gaps(&original)?,
            });
            return Ok(None);
        };
        let source = selected.source(&original)?.ok_or_else(invalid)?;
        // Only this exact row is selected. The existing source/row validator retains partial-roster semantics;
        // it does not fabricate a complete diagnostic capture from one authenticated revision.
        let canonical = crate::retained_synthesis::incident_history::bind_original(
            source,
            &original.capture_ref(),
            &[(row.row(), original.row_ordinal)],
            false,
        )?;
        let [(revision, reference)] = canonical.as_slice() else { return Err(invalid()) };
        if reference != &original || !same_revision(revision, reference, &incident.entry)? {
            return Err(invalid());
        }
        for input in &description.inputs {
            let key = digest(&serde_json::to_vec(&(&original, input)).map_err(|_| invalid())?);
            self.input_captures.entry(key).or_insert_with(|| (original.clone(), input.clone()));
            if self.input_captures.len() > MAX_DIAGNOSTIC_ANCESTRY_LINKS {
                return Err(capacity());
            }
        }
        let key = (revision.controller_version, revision.episode.id.clone(), revision.episode.revision.clone());
        if let Some(prior) = self.revisions.get(&key) {
            if prior.row != **revision || prior.reference != original {
                return Err(DeliveryProblem::Conflict.error());
            }
        } else {
            self.revisions.insert(key.clone(), SelectedRevision { row: (**revision).clone(), reference: original });
        }
        let analysis_key = (incident.analysis_id.clone(), incident.entry.revision_id.clone());
        if let Some(prior) = self.incidents.get(&analysis_key) {
            if prior != incident {
                return Err(DeliveryProblem::Conflict.error());
            }
        } else {
            self.incidents.insert(analysis_key, incident.clone());
        }
        Ok(Some(incident.clone()))
    }
    fn predecessor_gaps(&mut self) {
        for revision in self.revisions.values() {
            if let Some(previous) = &revision.row.previous_revision {
                let key = (revision.row.controller_version, revision.row.episode.id.clone(), previous.clone());
                if !self.revisions.contains_key(&key) {
                    self.gaps.push(IncidentReadGap::PredecessorNotSelected {
                        episode_id: revision.row.episode.id.clone(),
                        controller_version: revision.row.controller_version,
                        revision: previous.clone(),
                    });
                }
            }
        }
    }
}

fn admit_capture(capture: &EvidenceCapture, roster: &Roster) -> Result<()> {
    culprit_evidence::original_projection::admit_records_in(
        capture.source(),
        capture.records().iter().map(|row| row.row()),
        roster,
    )
}
fn same_revision(
    revision: &DiagnosticRevision,
    reference: &DiagnosticEvidenceRef,
    entry: &IncidentHistoryEntry,
) -> Result<bool> {
    let episode = &revision.episode;
    Ok(revision.controller_version == entry.controller_version
        && revision.id == entry.revision_id
        && episode.id == entry.episode_id
        && episode.scope.target.telemetry_id()? == entry.target_id
        && episode.scope.target.measurement_scope() == entry.target_scope
        && episode.scope.key()? == entry.scope_id
        && episode.revision == entry.revision
        && revision.previous_revision == entry.previous_revision
        && episode.lifecycle == entry.lifecycle
        && episode.analysis == entry.analysis
        && episode.issue == entry.issue
        && episode.first_seen_at == entry.first_seen_at
        && episode.last_seen_at == entry.last_seen_at
        && revision.analyzed_at == entry.recorded_at
        && entry.original.as_ref() == Some(reference))
}
fn invalid() -> Error {
    DeliveryProblem::Integrity.error()
}
fn capacity() -> Error {
    DeliveryProblem::Capacity.error()
}

impl
    crate::warehouse_projection::replay::WarehouseIncidentReader<
        crate::warehouse_projection::replay::BuiltinWarehouseReplies,
    > for EvidenceService
{
    fn resources<'a>(
        &'a self,
        request: &'a PublishedResourceRequest,
        cancellation: &'a CollectionCancellation,
    ) -> crate::warehouse_projection::replay::WarehouseResourcesTask<'a> {
        Box::pin(self.resources(request, EvidenceReadBudget::default(), cancellation))
    }
    fn window<'a>(
        &'a self,
        request: &'a WarehouseWindowQuery,
        cancellation: &'a CollectionCancellation,
    ) -> crate::warehouse_projection::replay::WarehouseWindowTask<'a> {
        Box::pin(self.window(request, IncidentRequest::default_budget(), cancellation))
    }
    fn artifacts<'a>(
        &'a self,
        request: &'a WarehouseArtifactQuery,
        cancellation: &'a CollectionCancellation,
    ) -> crate::warehouse_projection::replay::WarehouseArtifactsTask<'a> {
        Box::pin(self.artifacts(request, EvidenceService::artifact_budget(request), cancellation))
    }
    fn incident<'a>(
        &'a self,
        resource: &'a PublishedResourceSelector,
        around: &'a str,
        cancellation: &'a CollectionCancellation,
    ) -> crate::warehouse_projection::replay::WarehouseIncidentTask<'a> {
        Box::pin(self.resource_incident(resource, around, IncidentRequest::default_budget(), cancellation))
    }
}
