//! List authenticated published observations without a source database, native factory or current identity.
use super::{
    ArchiveDomain, EvidenceService, EvidenceSession,
    session::{KnownArchive, ReadFence, SessionUsage},
    target,
};
use culprit_evidence::analytical::evidence::EvidenceReadBudget;
use culprit_evidence::analytical::evidence::PublishedResourceClock;
use culprit_evidence::analytical::evidence::PublishedResourceContent;
use culprit_evidence::analytical::evidence::PublishedResourceHint;
use culprit_evidence::analytical::evidence::PublishedResourceQuery;
use culprit_evidence::analytical::evidence::WindowAnalyses;
use culprit_evidence::analytical::evidence::WindowArrival;
use culprit_evidence::analytical::evidence::resource_namespace_id;
use culprit_evidence::analytical::evidence::{CollectedEvidenceMetrics, DamagedRowSet, intact};
use culprit_evidence::analytical::evidence::{WindowParts, WindowPartsQuery};
use culprit_evidence::delivery::recovery::RecoveryRead;
use culprit_evidence::delivery::recovery::reopen;
use culprit_evidence::{
    analytical::{evidence::EvidenceCaptureMetadata, publication::PublishedSource},
    reader_contract::archive::ArchiveSource,
};
use culprit_model::{ErrorDetail, ObservationBounds, Result, UtcInstant, error_detail::DeliveryProblem};
use culprit_protocol::{
    IncidentDatabaseSelector, PublishedDatabaseResource, PublishedResourceGap, PublishedResourceRequest,
    PublishedResourceSelector, PublishedResourceTime, PublishedResources, TelemetryRange, WarehouseWindowQuery,
    WarehouseWindowView,
};
use std::future::Future;
use tokio_util::sync::CancellationToken;

impl<D: ArchiveDomain> EvidenceService<D> {
    pub async fn resources(
        &self,
        request: &PublishedResourceRequest,
        budget: EvidenceReadBudget,
        cancellation: &CancellationToken,
    ) -> Result<PublishedResources<D::Collection>> {
        self.session(budget, cancellation)?.resources(request).await
    }
}
impl<'a, D: ArchiveDomain> EvidenceSession<'a, D> {
    pub(super) async fn validate_resource_selector(&mut self, selector: &PublishedResourceSelector) -> Result<()> {
        let archive = self.archive();
        self.perform(
            |_| selector.validate(),
            |service, budget, fence| async move {
                let (recovery, accounting) = archive.open(budget, &fence).await?;
                if resource_namespace_id(&service.contract, recovery.id())? != selector.namespace_id {
                    return Err(DeliveryProblem::DestinationChanged.error());
                }
                let metrics = CollectedEvidenceMetrics { proof_bytes: accounting.work()?.bytes, ..Default::default() };
                Ok(((), SessionUsage { metrics, candidate_rows: 0 }))
            },
        )
        .await
    }
    /// Pagination can share this same cumulative action with incident or selected-capture reads.
    pub async fn resources(&mut self, request: &PublishedResourceRequest) -> Result<PublishedResources<D::Collection>> {
        Ok(self
            .selected_resources(request, vec![], PublishedResourceClock::Acquisition, PublishedResourceContent::All)
            .await?
            .report)
    }

    /// Window selection uses the same publication proof and metadata accounting as ordinary resource discovery.
    /// The caller can retain these exact headers for subsequent body/ancestry selection in this same session.
    /// `databases` are the one that is asked for and its servers. Without any, all databases are listed.
    pub(super) async fn selected_resources(
        &mut self,
        request: &PublishedResourceRequest,
        databases: Vec<IncidentDatabaseSelector>,
        clock: PublishedResourceClock,
        content: PublishedResourceContent,
    ) -> Result<SelectedPublications<D>> {
        let archive = self.archive();
        self.perform(
            |budget| {
                request.validate()?;
                budget.validate()
            },
            |_, budget, fence| async move {
                discover(&archive, request, databases, clock, content, budget, fence).await
            },
        )
        .await
    }

    /// How much of the window has arrived. One warehouse query, whatever the size of the archive.
    pub(super) async fn window_arrival(&mut self, request: &WarehouseWindowQuery) -> Result<WindowArrival> {
        let selection = PublishedResourceRequest { page_rows: 1, after: None, ..selection_of(request) };
        self.ask(request, &[], selection, PublishedResourceContent::QueryHistory, |service, query, budget| async move {
            let (arrival, metrics) = service.reader.window_arrival(&service.contract, &query, budget).await?;
            Ok((arrival, SessionUsage { metrics, candidate_rows: 0 }))
        })
        .await
    }

    /// What was read about the window besides its query history, the most useful captures first.
    pub(super) async fn window_parts(
        &mut self,
        request: &WarehouseWindowQuery,
        catalogs_as_of: Vec<UtcInstant>,
    ) -> Result<WindowParts> {
        let selection = PublishedResourceRequest { page_rows: 1, after: None, ..selection_of(request) };
        self.ask(request, &[], selection, PublishedResourceContent::All, |service, window, budget| async move {
            let query = WindowPartsQuery { window, catalogs_as_of };
            let parts = service.reader.window_parts(&service.contract, &query, budget).await?;
            let usage = SessionUsage { metrics: parts.metrics.clone(), candidate_rows: parts.charged_candidate_rows };
            Ok((parts, usage))
        })
        .await
    }

    /// Which analyses of the database and of its servers answer this window, the worst case first, and the key of a cursor
    /// into their list.
    pub(super) async fn window_analyses(
        &mut self,
        request: &WarehouseWindowQuery,
        servers: &[IncidentDatabaseSelector],
    ) -> Result<(WindowAnalyses, String)> {
        let selection = selection_of(request);
        self.ask(
            request,
            servers,
            selection,
            PublishedResourceContent::DerivedDiagnosis,
            |service, query, budget| async move {
                let page = service.reader.window_analyses(&service.contract, &query, budget).await?;
                let usage = SessionUsage { metrics: page.metrics.clone(), candidate_rows: page.charged_candidate_rows };
                Ok(((page, query.key(&service.contract)?), usage))
            },
        )
        .await
    }

    /// Refuses the next page of another list before anything is looked up for it.
    pub(super) async fn admit_cursor(&mut self, request: &WarehouseWindowQuery) -> Result<()> {
        if request.after.is_none() {
            return Ok(());
        }
        let content = match request.view {
            WarehouseWindowView::EarlyWarnings => PublishedResourceContent::EarlyWarnings,
            _ => PublishedResourceContent::DerivedDiagnosis,
        };
        self.ask(request, &[], selection_of(request), content, |service, query, _| async move {
            query.validate(&service.contract)?;
            Ok(((), SessionUsage { metrics: CollectedEvidenceMetrics::default(), candidate_rows: 0 }))
        })
        .await
    }

    /// A question about the window itself. The recovery store is opened for its name, which every publication carries.
    async fn ask<T, Asking>(
        &mut self,
        request: &WarehouseWindowQuery,
        servers: &[IncidentDatabaseSelector],
        selection: PublishedResourceRequest,
        content: PublishedResourceContent,
        ask: impl FnOnce(&'a EvidenceService<D>, PublishedResourceQuery, EvidenceReadBudget) -> Asking,
    ) -> Result<T>
    where
        Asking: Future<Output = Result<(T, SessionUsage)>>,
    {
        let archive = self.archive();
        self.perform(
            |budget| budget.validate(),
            |service, budget, fence| async move {
                let (recovery, accounting) = archive.open(budget, &fence).await?;
                let query = PublishedResourceQuery {
                    selection,
                    recovery_store_id: recovery.id().into(),
                    database: Some(request.resource.database.clone()),
                    servers: servers.to_vec(),
                    clock: PublishedResourceClock::NativeWindowCandidates,
                    content,
                    rules: D::current_rules(),
                };
                fence.check()?;
                let (answer, mut usage) = ask(service, query, budget).await?;
                usage.include_metadata(accounting.work()?.bytes)?;
                Ok((answer, usage))
            },
        )
        .await
    }
}

pub(super) fn selection_of(request: &WarehouseWindowQuery) -> PublishedResourceRequest {
    PublishedResourceRequest {
        as_of: request.as_of.clone(),
        window: Some(request.window.clone()),
        after: request.after.clone(),
        page_rows: request.page_rows,
    }
}

pub(super) struct SelectedPublications<D: ArchiveDomain> {
    /// Of a cursor into this selection.
    pub(super) selection_key: String,
    pub(super) report: PublishedResources<D::Collection>,
    pub(super) metadata: Vec<EvidenceCaptureMetadata<D>>,
    /// The report names them too. Whoever reads on adds its own.
    pub(super) damaged: DamagedRowSet,
}
async fn discover<D: ArchiveDomain>(
    archive: &KnownArchive<'_, D>,
    selection: &PublishedResourceRequest,
    databases: Vec<IncidentDatabaseSelector>,
    clock: PublishedResourceClock,
    content: PublishedResourceContent,
    budget: EvidenceReadBudget,
    fence: ReadFence,
) -> Result<(SelectedPublications<D>, SessionUsage)> {
    let service = archive.service;
    // The actual namespace is learned from its bounded authoritative root, never a config label or candidate row.
    let (recovery, accounting) = archive.open(budget, &fence).await?;
    let mut databases = databases.into_iter();
    let request = PublishedResourceQuery {
        selection: selection.clone(),
        recovery_store_id: recovery.id().into(),
        database: databases.next(),
        servers: databases.collect(),
        clock,
        content,
        rules: D::current_rules(),
    };
    fence.check()?;
    let page = service.reader.resource_candidates(&service.contract, &request, budget).await?;
    let mut usage = SessionUsage { metrics: page.metrics, candidate_rows: page.charged_candidate_rows };
    let mut resources = Vec::new();
    let mut selected_metadata = Vec::new();
    let mut gaps = Vec::new();
    let mut damaged = page.damaged;
    for hint in page.candidates {
        fence.check()?;
        let range = match intact(reopen(&recovery, &hint.position.range_id).await) {
            Ok(Some(range)) => range,
            Ok(None) => {
                damaged.insert_capture(&hint.position.range_id, Some(&hint.collected_until));
                continue;
            }
            Err(error) if error.detail == Some(ErrorDetail::Delivery(DeliveryProblem::NotReady)) => {
                gaps.push(PublishedResourceGap::OriginalUnavailable);
                continue;
            }
            Err(error) => return Err(error),
        };
        if !culprit_evidence::analytical::evidence::matches_resource_hint(&hint, &range)?
            || !content.accepts_source(&range.manifest().source)
        {
            damaged.insert_capture(&hint.position.range_id, Some(&hint.collected_until));
            continue;
        }
        let mut acquisition = request.selection.clone();
        if clock == PublishedResourceClock::NativeWindowCandidates {
            acquisition.window = None;
        }
        if !acquisition.accepts_acquisition(&range.manifest().collected_from, &range.manifest().collected_until) {
            gaps.push(PublishedResourceGap::AcquisitionClockBoundary);
            continue;
        }
        let metadata_budget = usage.next_read(budget, &accounting)?;
        fence.check()?;
        let metadata = service.reader.read_metadata(&range, metadata_budget).await?;
        usage.record(metadata.metrics())?;
        if !metadata.is_published() {
            gaps.push(PublishedResourceGap::NotPublished);
            continue;
        }
        damaged.insert_gaps(metadata.range_id(), metadata.collected_until(), metadata.gaps());
        resources.push(project(&hint, &metadata, &resource_namespace_id(&service.contract, recovery.id())?)?);
        selected_metadata.push(metadata);
    }
    if page.next.is_some() {
        gaps.push(PublishedResourceGap::MoreCandidates);
    }
    gaps.extend(damaged.told().map(|damaged| PublishedResourceGap::DamagedRows { damaged }));
    let metadata_work = accounting.work()?;
    usage.include_metadata(metadata_work.bytes)?;
    let report = PublishedResources {
        as_of: selection.as_of.clone(),
        window: selection.window.clone(),
        resources,
        next: page.next,
        discovery_complete: gaps.is_empty(),
        gaps,
        candidate_rows: usage.candidate_rows,
        archive_work: CollectedEvidenceMetrics { root: archive.root(), ..usage.metrics.clone() },
        recovery_metadata_reads: metadata_work.reads,
    };
    let selection_key = request.key(&service.contract)?;
    Ok((SelectedPublications { selection_key, report, metadata: selected_metadata, damaged }, usage))
}
fn project<D: ArchiveDomain>(
    hint: &PublishedResourceHint,
    metadata: &EvidenceCaptureMetadata<D>,
    namespace_id: &str,
) -> Result<PublishedDatabaseResource<D::Collection>> {
    let source = metadata.source();
    let database = target::<D>(source)?.database().ok_or_else(|| DeliveryProblem::Integrity.error())?;
    Ok(PublishedDatabaseResource {
        position: hint.position.clone(),
        logical_source_id: hint.logical_source_id.clone(),
        selector: PublishedResourceSelector {
            namespace_id: namespace_id.into(),
            database: IncidentDatabaseSelector::from_route(database)?,
        },
        engine: database.engine.clone(),
        database_name: database.database.clone(),
        connection_alias: None,
        source_name: source.source_name().into(),
        collection: source.collection(),
        continuity: source.continuity().clone(),
        collected_from: metadata.collected_from().into(),
        collected_until: metadata.collected_until().into(),
        native_time: native_time::<D>(source),
        coverage: source.observation_envelope().resource_coverage(),
    })
}

pub(super) fn native_bounds<D: ArchiveDomain>(source: &D::Source) -> Option<(String, String)> {
    if let Some((from, until)) = source.observation_envelope().snapshot_or_activity_bounds() {
        return Some((from.into(), until.into()));
    }
    match D::captured_range(source).ok()?.range {
        TelemetryRange::NativeInterval { interval } => Some((interval.from, interval.until)),
        TelemetryRange::TimeWindow { from, until } => Some((from, until)),
        _ => None,
    }
}

fn native_time<D: ArchiveDomain>(source: &D::Source) -> PublishedResourceTime {
    match native_bounds::<D>(source) {
        Some((from, until)) if utc_bounds(&from, &until) => PublishedResourceTime::Utc { from, until },
        _ => PublishedResourceTime::Unknown,
    }
}
fn utc_bounds(from: &str, until: &str) -> bool {
    ObservationBounds::new(from, until).is_some()
        && [from, until].into_iter().all(|value| culprit_model::parse_zero_offset(value).is_ok())
}
