//! One namespace-bound database/window action shares publication, original, ancestry and CPU ownership.
use super::{
    Arc, Assembly, CollectionCancellation, CollectionDescription, DeliveryProblem, DerivedIncident,
    DiagnosticCaptureRef, EvidenceCapture, EvidenceCaptureMetadata, EvidenceFamily, EvidenceReadBudget,
    EvidenceService, EvidenceSession, IncidentEvidenceRelationship, IncidentRequest, MAX_COLLECTED_WINDOW_INPUTS,
    MAX_DERIVED_OUTPUT_BYTES, MAX_INCIDENT_HISTORY_REVISIONS, MAX_PUBLISHED_RESOURCE_PAGE_ROWS,
    PublishedResourceCursor, PublishedResourceRequest, PublishedResourceWindow, Result, WarehouseWindowGap,
    WarehouseWindowQuery, WarehouseWindowReport, WarehouseWindowView, WindowOriginal, WindowPublishedAnalysis,
    WindowWorkload, admit_capture, capacity, invalid, named, prepare_window_report_for_reader, references,
    retained_synthesis,
};
use crate::warehouse_projection::replay::resources::SelectedPublications;
use culprit_evidence::analytical::evidence::PublishedResourceClock;
use culprit_model::plan::JsonSizeError;
use culprit_protocol::WarehouseProjection;
pub(in crate::warehouse_projection) mod operational;
mod published;
mod selection;
pub(in crate::warehouse_projection::replay) mod telemetry;

impl EvidenceService {
    pub async fn window(
        &self,
        request: &WarehouseWindowQuery,
        budget: EvidenceReadBudget,
        cancellation: &CollectionCancellation,
    ) -> Result<WarehouseWindowReport> {
        self.read_window(request, budget, cancellation, None).await
    }
    pub async fn window_with_permit(
        &self,
        request: &WarehouseWindowQuery,
        budget: EvidenceReadBudget,
        cancellation: &CollectionCancellation,
        permit: crate::warehouse_projection::replay::EvidenceReadPermit,
    ) -> Result<WarehouseWindowReport> {
        self.read_window(request, budget, cancellation, Some(permit)).await
    }
    async fn read_window(
        &self,
        request: &WarehouseWindowQuery,
        budget: EvidenceReadBudget,
        cancellation: &CollectionCancellation,
        permit: Option<crate::warehouse_projection::replay::EvidenceReadPermit>,
    ) -> Result<WarehouseWindowReport> {
        request.validate()?;
        let session = self.session(budget, cancellation)?.retaining(permit);
        Box::pin(read(self, request, budget, session)).await
    }
}

/// A friendly CLI name is resolved by the SAME authenticated session as the selected window.
/// This borrowed request has no serialized authority or source connection data.
pub struct NamedWindowQuery<'a> {
    pub resource_name: &'a str,
    pub window: &'a PublishedResourceWindow,
    pub as_of: &'a str,
    pub view: WarehouseWindowView,
    pub page_rows: u32,
    pub after: Option<&'a PublishedResourceCursor>,
}
impl EvidenceService {
    pub async fn window_named(
        &self,
        request: &NamedWindowQuery<'_>,
        budget: EvidenceReadBudget,
        cancellation: &CollectionCancellation,
    ) -> Result<WarehouseWindowReport> {
        let mut session = self.session(budget, cancellation)?;
        let query = resolve_named(&mut session, request).await?;
        Box::pin(read(self, &query, budget, session)).await
    }
}

pub(in crate::warehouse_projection::replay) async fn resolve_named(
    session: &mut EvidenceSession<'_>,
    request: &NamedWindowQuery<'_>,
) -> Result<WarehouseWindowQuery> {
    let mut selection = PublishedResourceRequest {
        as_of: request.as_of.into(),
        window: None,
        after: None,
        page_rows: MAX_PUBLISHED_RESOURCE_PAGE_ROWS,
    };
    selection.validate()?;
    if !request.window.is_valid() {
        return Err(DeliveryProblem::InvalidContract.error());
    }
    let resource = named::resolve(session, request.resource_name, &mut selection).await?;
    let query = WarehouseWindowQuery {
        resource,
        window: request.window.clone(),
        as_of: request.as_of.into(),
        view: request.view,
        page_rows: request.page_rows,
        after: request.after.cloned(),
    };
    query.validate()?;
    Ok(query)
}
async fn read<'a>(
    service: &'a EvidenceService,
    request: &WarehouseWindowQuery,
    budget: EvidenceReadBudget,
    session: EvidenceSession<'a>,
) -> Result<WarehouseWindowReport> {
    select(service, request, budget, session).await?.read(service).await
}

pub(in crate::warehouse_projection::replay) struct SelectedWindow<'a> {
    assembly: Assembly<'a>,
    request: WarehouseWindowQuery,
    incident_request: IncidentRequest,
    discovery_complete: bool,
    next: Option<PublishedResourceCursor>,
    originals: Vec<WindowOriginal>,
    published: Vec<WindowPublishedAnalysis>,
    relationships: Vec<IncidentEvidenceRelationship>,
    gaps: Vec<WarehouseWindowGap>,
}

pub(in crate::warehouse_projection::replay) async fn select<'a>(
    service: &'a EvidenceService,
    request: &WarehouseWindowQuery,
    budget: EvidenceReadBudget,
    session: EvidenceSession<'a>,
) -> Result<SelectedWindow<'a>> {
    let mut assembly = Assembly::new(session, &service.contract);
    // This is a local selected-input ceiling. Every actual read still intersects the original action budget.
    assembly.capture_limit = MAX_COLLECTED_WINDOW_INPUTS;
    assembly.session.validate_resource_selector(&request.resource).await?;
    let mut gaps = Vec::new();
    let (discovery_complete, next) = selection::discover(&mut assembly, request, &mut gaps).await?;
    let originals = selection::read_originals(&mut assembly, request, &mut gaps).await?;
    let published = published::read(&mut assembly, request, &mut gaps).await?;
    let incident_request = IncidentRequest {
        database: request.resource.database.clone(),
        from: request.window.from.clone(),
        until: request.window.until.clone(),
        recorded_before: request.as_of.clone(),
        budget,
    };
    let episodes = assembly
        .revisions
        .values()
        .map(|revision| (revision.row.episode.id.clone(), revision.row.controller_version))
        .collect();
    assembly.complete_episodes(&incident_request, episodes).await?;
    let relationships = assembly.authenticate_ancestry().await?;
    if assembly.revisions.len() > crate::MAX_INCIDENT_HISTORY_REVISIONS {
        return Err(capacity());
    }
    check_size(&(&originals, &published, assembly.incidents.values().collect::<Vec<_>>(), &relationships, &gaps))?;
    assembly.session.check()?;
    Ok(SelectedWindow {
        assembly,
        request: request.clone(),
        incident_request,
        discovery_complete,
        next,
        originals,
        published,
        relationships,
        gaps,
    })
}

impl<'a> SelectedWindow<'a> {
    pub(in crate::warehouse_projection::replay) fn incidents(&self) -> impl Iterator<Item = &DerivedIncident> {
        self.assembly.incidents.values()
    }

    pub(in crate::warehouse_projection::replay) fn published(&self) -> &[WindowPublishedAnalysis] {
        &self.published
    }

    pub(in crate::warehouse_projection::replay) fn into_session(self) -> EvidenceSession<'a> {
        self.assembly.session
    }

    async fn read(mut self, service: &EvidenceService) -> Result<WarehouseWindowReport> {
        let captures = self.assembly.captures.values().cloned().collect::<Vec<_>>();
        let operational = if self.request.view == WarehouseWindowView::CompatibleWorkload {
            let captures = captures.clone();
            // Qualification can inspect native populations, but may neither consult a roster nor publish.
            self.assembly
                .session
                .analyze(move |fence| {
                    let captures = captures.iter().map(Arc::as_ref).collect::<Vec<_>>();
                    telemetry::qualify_operational_windows(&captures, &|| fence.check())
                })
                .await?
        } else {
            telemetry::OperationalWindows::new()
        };
        self.assembly.admit_retained()?;
        service.roster.admit_value(&self.published)?;
        let (workload, telemetry) = match self.request.view {
            WarehouseWindowView::CompatibleWorkload => {
                let window = self.request.window.clone();
                let roster = service.roster.clone();
                let pipeline = service.pipeline.clone();
                let projection = service.projection.clone();
                let (analysis, telemetry) = self
                    .assembly
                    .session
                    .analyze(move |fence| {
                        let captures = captures.iter().map(Arc::as_ref).collect::<Vec<_>>();
                        let analysis = crate::retained_synthesis::collected_evidence::analyze_window_with_in(
                            &captures,
                            &window,
                            &pipeline,
                            &roster,
                            &|| fence.check(),
                        )?;
                        let telemetry =
                            telemetry::project(&captures, operational, &roster, projection.as_ref(), &|| {
                                fence.check()
                            })?;
                        Ok((analysis, telemetry))
                    })
                    .await?;
                (WindowWorkload::Evaluated { analysis: Box::new(analysis) }, telemetry)
            }
            WarehouseWindowView::PublishedAnswers => {
                for capture in captures {
                    super::admit_capture(&capture, service.roster())?;
                }
                (WindowWorkload::NotRequested, None)
            }
        };
        published::place(&self.assembly, &mut self.published, &mut self.gaps, &self.request.window)?;
        let incidents = self.assembly.report(&self.incident_request, self.relationships)?;
        let mut report = WarehouseWindowReport {
            request: self.request,
            discovery_complete: self.discovery_complete,
            next: self.next,
            originals: self.originals,
            workload,
            incidents,
            incident_limitations: vec![],
            published: self.published,
            gaps: self.gaps,
            archive_work: crate::retained_synthesis::collected_context::read_metrics(
                self.assembly.session.completed_metrics(),
            ),
            qualifications: vec![],
            telemetry,
        };
        crate::prepare_window_report_for_reader(&mut report);
        check_size(&report)?;
        self.assembly.session.check()?;
        Ok(report)
    }
}

fn check_size(value: &impl serde::Serialize) -> Result<()> {
    culprit_model::plan::json_size(value, MAX_DERIVED_OUTPUT_BYTES).map_err(|error| match error {
        JsonSizeError::LimitExceeded => capacity(),
        JsonSizeError::Serialization => invalid(),
    })?;
    Ok(())
}

fn reference(capture: &EvidenceCapture) -> Result<DiagnosticCaptureRef> {
    references::validate_capture(capture)?;
    Ok(DiagnosticCaptureRef {
        capture: capture.capture().clone(),
        manifest_sha256: capture.capture_manifest_sha256().into(),
        source_scope_id: capture.source().captured_range()?.scope_id,
    })
}
fn metadata_reference(metadata: &EvidenceCaptureMetadata) -> Result<DiagnosticCaptureRef> {
    Ok(DiagnosticCaptureRef {
        capture: metadata.capture().clone(),
        manifest_sha256: metadata.capture_manifest_sha256().into(),
        source_scope_id: metadata.source().captured_range()?.scope_id,
    })
}

fn families(source: &CollectionDescription) -> Vec<EvidenceFamily> {
    source
        .observation
        .collection()
        .streams()
        .iter()
        .filter_map(|stream| EvidenceFamily::ALL.iter().find(|family| family.stream() == *stream).copied())
        .collect()
}
