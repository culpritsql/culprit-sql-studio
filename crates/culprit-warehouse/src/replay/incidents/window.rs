//! One namespace-bound database/window action shares publication, original, ancestry and CPU ownership.
use super::{
    Arc, ArchiveDomain, Assembly, CancellationToken, DeliveryProblem, EvidenceCapture, EvidenceCaptureMetadata,
    EvidenceFamily, EvidenceReadBudget, EvidenceRelationship, EvidenceService, EvidenceSession, IncidentRequest,
    MAX_COLLECTED_WINDOW_INPUTS, MAX_DERIVED_OUTPUT_BYTES, MAX_PUBLISHED_RESOURCE_PAGE_ROWS, PublishedResourceCursor,
    PublishedResourceRequest, PublishedResourceWindow, Result, WarehouseWindowGap, WarehouseWindowQuery,
    WarehouseWindowView, WindowOriginal, WindowReport, WindowWorkload, capacity, invalid, named,
};
use crate::replay::{resources::SelectedPublications, session::metadata_reference};
use culprit_evidence::analytical::evidence::{CountedWindow, PublishedResourceClock, PublishedResourceContent};
use culprit_evidence::analytical::ranked_answers::{CountedCase, of_the_window};
use culprit_evidence::{original_projection::references::from_capture as reference, reader_contract};
use culprit_model::serialization::JsonSizeError;
use culprit_protocol::{WarehouseWindowReport, reports::incident_history_report::MAX_INCIDENT_HISTORY_REVISIONS};
mod published;
mod selection;
use published::ReadPage;

impl<D: ArchiveDomain> EvidenceService<D> {
    pub async fn window(
        &self,
        request: &WarehouseWindowQuery,
        budget: EvidenceReadBudget,
        cancellation: &CancellationToken,
    ) -> Result<WindowReport<D>> {
        self.read_window(request, budget, cancellation, None).await
    }
    pub async fn window_with_permit(
        &self,
        request: &WarehouseWindowQuery,
        budget: EvidenceReadBudget,
        cancellation: &CancellationToken,
        permit: crate::replay::EvidenceReadPermit,
    ) -> Result<WindowReport<D>> {
        self.read_window(request, budget, cancellation, Some(permit)).await
    }
    async fn read_window(
        &self,
        request: &WarehouseWindowQuery,
        budget: EvidenceReadBudget,
        cancellation: &CancellationToken,
        permit: Option<crate::replay::EvidenceReadPermit>,
    ) -> Result<WindowReport<D>> {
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
impl<D: ArchiveDomain> EvidenceService<D> {
    pub async fn window_named(
        &self,
        request: &NamedWindowQuery<'_>,
        budget: EvidenceReadBudget,
        cancellation: &CancellationToken,
    ) -> Result<WindowReport<D>> {
        let mut session = self.session(budget, cancellation)?;
        let query = resolve_named(&mut session, request).await?;
        Box::pin(read(self, &query, budget, session)).await
    }
}

pub(in crate::replay) async fn resolve_named<D: ArchiveDomain>(
    session: &mut EvidenceSession<'_, D>,
    request: &NamedWindowQuery<'_>,
) -> Result<WarehouseWindowQuery> {
    if !request.window.is_valid() || culprit_model::parse_utc_instant(request.as_of).is_err() {
        return Err(DeliveryProblem::InvalidContract.error());
    }
    let resource = named::resolve(session, request.resource_name, request.as_of).await?;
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
async fn read<'a, D: ArchiveDomain>(
    service: &'a EvidenceService<D>,
    request: &WarehouseWindowQuery,
    budget: EvidenceReadBudget,
    session: EvidenceSession<'a, D>,
) -> Result<WindowReport<D>> {
    select(service, request, budget, session).await?.read(service).await
}

pub(in crate::replay) struct SelectedWindow<'a, D: ArchiveDomain> {
    assembly: Assembly<'a, D>,
    request: WarehouseWindowQuery,
    incident_request: IncidentRequest,
    discovery_complete: bool,
    next: Option<PublishedResourceCursor>,
    /// The cases of the whole window as the warehouse counts them, if the view lists them.
    counted: Option<CountedWindow>,
    /// Those that this page answers, and how many the pages before it have.
    cases: Vec<CountedCase>,
    cases_before: u32,
    originals: Vec<WindowOriginal<D::Collection>>,
    superseded: Vec<culprit_protocol::CollectedWindowSupersession>,
    published: Vec<D::Publication>,
    relationships: Vec<EvidenceRelationship>,
    gaps: Vec<WarehouseWindowGap>,
}

pub(in crate::replay) async fn select<'a, D: ArchiveDomain>(
    service: &'a EvidenceService<D>,
    request: &WarehouseWindowQuery,
    budget: EvidenceReadBudget,
    session: EvidenceSession<'a, D>,
) -> Result<SelectedWindow<'a, D>> {
    let mut assembly = Assembly::new(session, &service.contract);
    // This is a local selected-input ceiling. Every actual read still intersects the original action budget.
    assembly.capture_limit = MAX_COLLECTED_WINDOW_INPUTS;
    assembly.session.validate_resource_selector(&request.resource).await?;
    let mut gaps = Vec::new();
    let workload = match request.view {
        WarehouseWindowView::PublishedAnswers | WarehouseWindowView::EarlyWarnings => None,
        WarehouseWindowView::CompatibleWorkload => Some(PublishedResourceContent::All),
        WarehouseWindowView::QueryHistory => Some(PublishedResourceContent::QueryHistory),
    };
    let (mut superseded, mut counted, mut cases, mut cases_before) = (Vec::new(), None, Vec::new(), 0);
    let page = if let Some(content) = workload {
        let complete = selection::discover(&mut assembly, request, content, &mut gaps).await?;
        superseded = selection::select_history_revisions(&mut assembly, request)?;
        let originals = selection::read_originals(&mut assembly, request, &mut gaps).await?;
        let published = published::read_all(&mut assembly, request, &mut gaps).await?;
        ReadPage { published, originals, included: 0, next: None, complete }
    } else {
        let listing = match request.view {
            WarehouseWindowView::EarlyWarnings => selection::warnings(&mut assembly, request, &mut gaps).await?,
            _ => selection::answers(&mut assembly, request, &mut gaps).await?,
        };
        let page = published::read_page(&mut assembly, request, &listing, &mut gaps).await?;
        counted = listing.counted;
        cases_before = listing.analyses.first().map_or(0, |first| first.cases_before);
        cases = listing.analyses.into_iter().take(page.included).flat_map(|listed| listed.cases).collect();
        page
    };
    let ReadPage { published, originals, next, complete, .. } = page;
    let incident_request = IncidentRequest {
        database: request.resource.database.clone(),
        from: request.window.from.clone(),
        until: request.window.until.clone(),
        recorded_before: request.as_of.clone(),
        budget,
    };
    let episodes = assembly.revisions.keys().map(|(controller, episode, _)| (episode.clone(), *controller)).collect();
    assembly.complete_episodes(&incident_request, episodes).await?;
    let relationships = assembly.authenticate_ancestry().await?;
    // A part of the originals isn't the workload of the window.
    if assembly.revisions.len() > MAX_INCIDENT_HISTORY_REVISIONS || assembly.is_limited && workload.is_some() {
        return Err(capacity());
    }
    assembly.render_incidents()?;
    let incidents = (assembly.incidents.values().collect::<Vec<_>>(), &assembly.interpretations);
    check_size(&(&originals, &published, incidents, &relationships, &gaps))?;
    assembly.session.check()?;
    Ok(SelectedWindow {
        assembly,
        request: request.clone(),
        incident_request,
        discovery_complete: complete && next.is_none(),
        next,
        counted,
        cases,
        cases_before,
        originals,
        superseded,
        published,
        relationships,
        gaps,
    })
}

impl<'a, D: ArchiveDomain> SelectedWindow<'a, D> {
    pub(in crate::replay) fn incidents(&self) -> impl Iterator<Item = &D::Incident> {
        self.assembly.incidents.values()
    }

    pub(in crate::replay) fn published(&self) -> &[D::Publication] {
        &self.published
    }

    pub(in crate::replay) fn into_session(self) -> EvidenceSession<'a, D> {
        self.assembly.session
    }

    async fn read(mut self, service: &EvidenceService<D>) -> Result<WindowReport<D>> {
        let captures = self.assembly.captures.values().cloned().collect::<Vec<_>>();
        let operational = if self.request.view == WarehouseWindowView::CompatibleWorkload {
            let captures = captures.clone();
            // Qualification can inspect native populations, but may neither consult a roster nor publish.
            self.assembly
                .session
                .analyze(move |fence| {
                    let captures = captures.iter().map(Arc::as_ref).collect::<Vec<_>>();
                    D::qualify(&captures, &|| fence.check())
                })
                .await?
        } else {
            D::Qualified::default()
        };
        self.assembly.admit_retained()?;
        service.roster.admit_value(&self.published)?;
        let (workload, telemetry) = match self.request.view {
            WarehouseWindowView::CompatibleWorkload | WarehouseWindowView::QueryHistory => {
                let include_telemetry = self.request.view == WarehouseWindowView::CompatibleWorkload;
                let window = self.request.window.clone();
                let roster = service.roster.clone();
                let pipeline = service.pipeline.clone();
                let (analysis, telemetry, unexplained) = self
                    .assembly
                    .session
                    .analyze(move |fence| {
                        let captures = captures.iter().map(Arc::as_ref).collect::<Vec<_>>();
                        let analysis =
                            D::workload(&captures, &window, self.superseded, &pipeline, &roster, &|| fence.check())?;
                        let mut unexplained = Vec::new();
                        let telemetry = if include_telemetry {
                            D::telemetry(&captures, operational, &roster, &mut unexplained, &|| fence.check())?
                        } else {
                            None
                        };
                        Ok((analysis, telemetry, unexplained))
                    })
                    .await?;
                self.gaps.extend(unexplained);
                (WindowWorkload::Evaluated { analysis: Box::new(analysis) }, telemetry)
            }
            WarehouseWindowView::PublishedAnswers | WarehouseWindowView::EarlyWarnings => {
                culprit_evidence::original_projection::admit_captures_in(
                    captures.iter().map(Arc::as_ref),
                    service.roster(),
                )?;
                (WindowWorkload::NotRequested, None)
            }
        };
        published::place(&self.assembly, &mut self.published, &mut self.gaps, &self.request.window)?;
        let incidents = self.assembly.report(&self.incident_request, self.relationships)?;
        let window = &self.request.window;
        let mut answers = reader_contract::archive::answers(incidents.incidents.iter(), &self.published, window)?;
        if let Some(counted) = self.counted {
            answers = of_the_window(answers, counted.cases, &self.cases);
            let told = self.cases_before.saturating_add(u32::try_from(answers.worst.len()).unwrap_or(u32::MAX));
            match counted.cases.checked_sub(told).filter(|cases| *cases > 0) {
                Some(cases) => self.gaps.push(WarehouseWindowGap::MoreCases { cases }),
                None if self.next.is_some() => self.gaps.push(WarehouseWindowGap::MorePublishedAnalyses),
                None => {}
            }
        } else if self.next.is_some() {
            self.gaps.push(WarehouseWindowGap::MorePublishedAnalyses);
        }
        let mut report = WarehouseWindowReport {
            request: self.request,
            discovery_complete: self.discovery_complete,
            next: self.next,
            originals: self.originals,
            workload,
            incidents,
            incident_limitations: vec![],
            answers,
            published: self.published,
            gaps: self.gaps,
            archive_work: self.assembly.session.completed_metrics().clone(),
            qualifications: vec![],
            telemetry,
        };
        D::prepare_window(&mut report);
        culprit_evidence::original_projection::analysis::fit_output(
            &mut report,
            MAX_DERIVED_OUTPUT_BYTES,
            D::defer_window_plans,
        )?;
        self.assembly.session.check()?;
        Ok(report)
    }
}

fn check_size(value: &impl serde::Serialize) -> Result<()> {
    culprit_model::serialization::json_size(value, MAX_DERIVED_OUTPUT_BYTES).map_err(|error| match error {
        JsonSizeError::LimitExceeded => capacity(),
        JsonSizeError::Serialization => invalid(),
    })?;
    Ok(())
}

fn families<D: ArchiveDomain>(source: &D::Source) -> Vec<EvidenceFamily> {
    D::streams(source).iter().copied().filter_map(EvidenceFamily::from_stream).collect()
}
