//! One namespace-bound database/window action shares publication, original, ancestry and CPU ownership.
use super::{
    Arc, ArchiveDomain, Assembly, CancellationToken, Captured, DeliveryProblem, EpisodeOf, EvidenceCapture,
    EvidenceCaptureMetadata, EvidenceFamily, EvidenceReadBudget, EvidenceRelationship, EvidenceService,
    EvidenceSession, IncidentDatabaseSelector, IncidentRequest, MAX_COLLECTED_WINDOW_INPUTS, MAX_DERIVED_OUTPUT_BYTES,
    MAX_PUBLISHED_RESOURCE_PAGE_ROWS, Originals, PublishedResourceCursor, PublishedResourceRequest,
    PublishedResourceWindow, Result, WarehouseWindowGap, WarehouseWindowQuery, WarehouseWindowView, WindowOriginal,
    WindowReport, WindowWorkload,
    ancestry::whole_capture,
    capacity, invalid,
    named::{self, NamedResource},
};
use crate::replay::{resources::SelectedPublications, session::metadata_reference};
use culprit_evidence::analytical::evidence::{CountedWindow, PublishedResourceClock};
use culprit_evidence::analytical::ranked_answers::{CountedCase, CountedPage};
use culprit_evidence::{original_projection::references::from_capture as reference, reader_contract};
use culprit_model::serialization::JsonSizeError;
use culprit_protocol::{
    UnreadCase, WarehouseWindowReport, reports::incident_history_report::MAX_INCIDENT_HISTORY_REVISIONS,
};
use std::collections::BTreeSet;
mod published;
mod selection;
mod workload;
use published::{PageAnswers, ReadPage};
use workload::Workload;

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
        Box::pin(read(self, request, BTreeSet::new(), budget, session)).await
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
        let (query, servers) = resolve_named(&mut session, request).await?;
        Box::pin(read(self, &query, servers, budget, session)).await
    }
}

pub(in crate::replay) async fn resolve_named<D: ArchiveDomain>(
    session: &mut EvidenceSession<'_, D>,
    request: &NamedWindowQuery<'_>,
) -> Result<(WarehouseWindowQuery, BTreeSet<IncidentDatabaseSelector>)> {
    if !request.window.is_valid() || culprit_model::parse_utc_instant(request.as_of).is_err() {
        return Err(DeliveryProblem::InvalidContract.error());
    }
    let NamedResource { selector, servers } = named::resolve(session, request.resource_name, request.as_of).await?;
    let query = WarehouseWindowQuery {
        resource: selector,
        window: request.window.clone(),
        as_of: request.as_of.into(),
        view: request.view,
        page_rows: request.page_rows,
        after: request.after.cloned(),
    };
    query.validate()?;
    Ok((query, servers))
}
async fn read<'a, D: ArchiveDomain>(
    service: &'a EvidenceService<D>,
    request: &WarehouseWindowQuery,
    servers: BTreeSet<IncidentDatabaseSelector>,
    budget: EvidenceReadBudget,
    session: EvidenceSession<'a, D>,
) -> Result<WindowReport<D>> {
    select(service, request, servers, budget, session).await?.read(service).await
}

pub(in crate::replay) struct SelectedWindow<'a, D: ArchiveDomain> {
    assembly: Assembly<'a, D>,
    request: WarehouseWindowQuery,
    incident_request: IncidentRequest,
    discovery_complete: bool,
    next: Option<PublishedResourceCursor>,
    /// The cases of the whole window as the warehouse counts them, if the view lists them.
    counted: Option<CountedWindow>,
    /// Those that this page answers, each with its analysis, and how many the pages before it have.
    answered: Vec<(String, CountedCase)>,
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
    servers: BTreeSet<IncidentDatabaseSelector>,
    budget: EvidenceReadBudget,
    session: EvidenceSession<'a, D>,
) -> Result<SelectedWindow<'a, D>> {
    let mut assembly = Assembly::new(session, &service.contract, Originals::ForUnshownRows);
    // This is a local selected-input ceiling. Every actual read still intersects the original action budget.
    assembly.capture_limit = MAX_COLLECTED_WINDOW_INPUTS;
    assembly.session.validate_resource_selector(&request.resource).await?;
    assembly.session.admit_cursor(request).await?;
    assembly.servers = servers;
    let incident_request =
        IncidentRequest::in_window(request.resource.database.clone(), &request.window, &request.as_of, budget);
    // A query history is of one database, so nothing that happened to its server belongs there.
    let mut gaps = Vec::new();
    if request.view != WarehouseWindowView::QueryHistory {
        let servers = assembly.find_servers(&incident_request).await?;
        // The first page has said it for all of them.
        if request.view != WarehouseWindowView::EarlyWarnings && request.after.is_none() {
            assembly.name_unread_logs(servers, &incident_request, &mut gaps).await?;
        }
    }
    let (page, listing, superseded) = match request.view {
        WarehouseWindowView::CompatibleWorkload => {
            let Workload { page, listing, superseded } = workload::read(&mut assembly, request, &mut gaps).await?;
            (page, Some(listing), superseded)
        }
        WarehouseWindowView::QueryHistory => {
            let histories = selection::histories(&mut assembly, request, &mut gaps).await?;
            selection::note_arrival(&mut assembly, request, None, &mut gaps).await?;
            (ReadPage::begin(histories.originals, histories.complete), None, histories.superseded)
        }
        WarehouseWindowView::PublishedAnswers | WarehouseWindowView::EarlyWarnings => {
            let listing = match request.view {
                WarehouseWindowView::EarlyWarnings => selection::warnings(&mut assembly, request, &mut gaps).await?,
                _ => selection::answers(&mut assembly, request, &mut gaps).await?,
            };
            let mut page = ReadPage::begin(vec![], listing.complete);
            page.read(&mut assembly, request, &listing, listing.analyses.len(), &mut gaps).await?;
            (page, Some(listing), vec![])
        }
    };
    if page.is_cut {
        gaps.push(WarehouseWindowGap::ReadLimitReached);
    }
    let follows = listing.as_ref().and_then(|listing| listing.next(page.included));
    let complete = page.complete && !page.is_cut && follows.is_none();
    let next = follows.filter(|_| request.view.is_paged());
    let (mut counted, mut cases_before) = (None, 0);
    if let Some(listing) = listing {
        counted = listing.counted;
        cases_before = listing.analyses.first().map_or(0, |first| first.cases_before);
    }
    let PageAnswers { published, originals, answered } = page.into_answers();
    if originals.is_empty() && !request.view.is_paged() {
        gaps.push(WarehouseWindowGap::NoPublishedOriginals);
    }
    let episodes = assembly.incidents.values().map(EpisodeOf::new).collect::<Result<_>>()?;
    assembly.complete_episodes(&incident_request, episodes).await?;
    let relationships = assembly.authenticate_ancestry().await?;
    if assembly.revisions.len() > MAX_INCIDENT_HISTORY_REVISIONS {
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
        discovery_complete: complete,
        next,
        counted,
        answered,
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
        let damaged = self.assembly.damaged_rows();
        let discovery_complete = self.discovery_complete && damaged.is_none();
        self.gaps.extend(damaged.map(|damaged| WarehouseWindowGap::DamagedRows { damaged }));
        let incidents = self.assembly.report(&self.incident_request, self.relationships)?;
        let window = &self.request.window;
        let page = self.counted.map(|counted| CountedPage { cases: counted.cases, answered: &self.answered });
        let answers = reader_contract::archive::answers::<D>(&incidents, &self.published, window, page)?;
        if let Some(counted) = self.counted {
            let is_told = |case: &UnreadCase| {
                answers.worst.iter().any(|told| told.kind == case.kind && told.case_id == case.case_id)
            };
            let named =
                self.gaps.iter().filter(|gap| matches!(gap, WarehouseWindowGap::UnreadCase { case } if !is_told(case)));
            let told = u32::try_from(answers.worst.len() + named.count()).unwrap_or(u32::MAX);
            let told = self.cases_before.saturating_add(told);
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
            discovery_complete,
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
