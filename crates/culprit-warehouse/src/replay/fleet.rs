//! Source-free estate triage over authenticated archive publications and verified derived diagnoses.
use super::{
    ArchiveDomain, EvidenceReadPermit, EvidenceService, EvidenceSession, capacity, integrity as invalid,
    resources::native_bounds,
    session::{KnownArchive, ReadFence, SessionUsage},
    target,
};
use culprit_evidence::analytical::evidence::CollectedEvidenceMetrics;
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_evidence::analytical::evidence::EvidenceReadBudget;
use culprit_evidence::analytical::evidence::FleetResourceQuery;
use culprit_evidence::analytical::evidence::{PublishedResourceContent, PublishedResourceHint};
use culprit_evidence::analytical::evidence::{intact, resource_namespace_id};
use culprit_evidence::analytical::publication::PublishedSource;
use culprit_evidence::delivery::recovery::RecoveryRead;
use culprit_evidence::delivery::recovery::reopen;
use culprit_evidence::reader_contract::{FleetReadFailure, FleetRequestTask};
use culprit_evidence::{
    analytical::evidence::{EvidenceCapture, EvidenceCaptureMetadata},
    original_projection::OriginalOwners,
    reader_contract::{
        WarehouseFleetReader, WarehouseFleetTask,
        archive::{ArchivedChange, ArchivedFinding, ArchivedIncident, ArchivedRow},
    },
};
use culprit_model::{
    ErrorDetail, Result, SharedResourceKind, derived_diagnosis::DerivedOutputCoverage, error_detail::DeliveryProblem,
    serialization::JsonSizeError, t,
};
use culprit_protocol::{
    DiagnosticLifecycle, EvidenceGapReason, IncidentDatabaseSelector, MAX_DERIVED_OUTPUT_BYTES,
    PublishedResourceSelector, SourcePartition, WarehouseFleetFilter, WarehouseFleetFreshness, WarehouseFleetGap,
    WarehouseFleetReport, WarehouseFleetRequest, WarehouseFleetRow, WarehouseFleetRowFacts, WarehouseFleetSharedGroup,
    WarehouseFleetSort, WarehouseFleetSummary, derived_diagnosis::DerivedDiagnosisDescription,
    reports::incident_history_report::IncidentHistoryEntry,
};
use futures_util::future::join_all;
use std::collections::BTreeMap;
use tokio_util::sync::CancellationToken;

mod open_incidents;

const MAX_PARALLEL_MANIFESTS: usize = 4;

enum FleetOriginal<D: ArchiveDomain> {
    Derived(EvidenceCapture<D>),
    Raw(EvidenceCaptureMetadata<D>),
}

impl<D: ArchiveDomain> FleetOriginal<D> {
    fn source(&self) -> &D::Source {
        match self {
            Self::Derived(capture) => capture.source(),
            Self::Raw(metadata) => metadata.source(),
        }
    }

    fn inspect(&self, owners: &mut OriginalOwners) -> Result<()> {
        match self {
            Self::Derived(capture) => {
                owners.include(capture.source(), capture.records().iter().map(|record| record.row()))
            }
            Self::Raw(metadata) => owners.inspect(metadata.source()),
        }
    }
}

impl<D: ArchiveDomain> EvidenceService<D> {
    pub fn fleet_budget() -> EvidenceReadBudget {
        EvidenceReadBudget { max_queries: 256, max_rows: 50_000, ..EvidenceReadBudget::default() }
    }

    pub async fn fleet(
        &self,
        request: &WarehouseFleetRequest,
        budget: EvidenceReadBudget,
        cancellation: &CancellationToken,
    ) -> Result<WarehouseFleetReport> {
        self.read_fleet(request, budget, cancellation, None).await
    }

    pub async fn fleet_with_permit(
        &self,
        request: &WarehouseFleetRequest,
        budget: EvidenceReadBudget,
        cancellation: &CancellationToken,
        permit: EvidenceReadPermit,
    ) -> Result<WarehouseFleetReport> {
        self.read_fleet(request, budget, cancellation, Some(permit)).await
    }

    async fn read_fleet(
        &self,
        request: &WarehouseFleetRequest,
        budget: EvidenceReadBudget,
        cancellation: &CancellationToken,
        permit: Option<EvidenceReadPermit>,
    ) -> Result<WarehouseFleetReport> {
        let mut session = self.session(budget, cancellation)?.retaining(permit);
        session.fleet(request).await
    }
}

impl<D: ArchiveDomain> EvidenceSession<'_, D> {
    pub async fn fleet(&mut self, request: &WarehouseFleetRequest) -> Result<WarehouseFleetReport> {
        self.read_fleet_request(request).await.map_err(FleetReadFailure::into_error)
    }

    async fn read_fleet_request(
        &mut self,
        request: &WarehouseFleetRequest,
    ) -> std::result::Result<WarehouseFleetReport, FleetReadFailure> {
        let archive = self.archive();
        self.perform(
            |budget| {
                request.validate().map_err(FleetReadFailure::Request)?;
                budget.validate().map_err(FleetReadFailure::Reader)
            },
            |_, budget, fence| async move { evaluate_fleet(&archive, request, budget, fence).await },
        )
        .await
    }
}

impl<D: ArchiveDomain> WarehouseFleetReader for EvidenceService<D> {
    fn fleet<'a>(
        &'a self,
        request: &'a WarehouseFleetRequest,
        cancellation: &'a CancellationToken,
    ) -> WarehouseFleetTask<'a> {
        Box::pin(self.fleet(request, Self::fleet_budget(), cancellation))
    }

    fn fleet_for_request<'a>(
        &'a self,
        request: &'a WarehouseFleetRequest,
        cancellation: &'a CancellationToken,
    ) -> FleetRequestTask<'a> {
        Box::pin(async move { self.session(Self::fleet_budget(), cancellation)?.read_fleet_request(request).await })
    }
}

async fn evaluate_fleet<D: ArchiveDomain>(
    archive: &KnownArchive<'_, D>,
    selection: &WarehouseFleetRequest,
    budget: EvidenceReadBudget,
    fence: ReadFence,
) -> std::result::Result<(WarehouseFleetReport, SessionUsage), FleetReadFailure> {
    let service = archive.service;
    let (recovery, accounting) = archive.open(budget, &fence).await?;
    let namespace_id = resource_namespace_id(&service.contract, recovery.id())?;
    let query = FleetResourceQuery {
        selection: selection.clone(),
        recovery_store_id: recovery.id().into(),
        content: PublishedResourceContent::All,
        name: None,
        rules: D::current_rules(),
    };
    if !query.cursor_matches(&service.contract)? {
        return Err(FleetReadFailure::Request(DeliveryProblem::InvalidContract.error()));
    }
    fence.check()?;
    let page = service.reader.fleet_candidates(&service.contract, &query, budget).await?;
    let mut usage = SessionUsage { metrics: page.metrics, candidate_rows: page.charged_candidate_rows };
    let mut originals = Vec::new();
    let mut gaps = Vec::new();

    let mut damaged = page.damaged;

    // Reopen only immutable manifests together, through the same metered transport. Finish each
    // group before the serial warehouse reads so no pending download can hold a needed permit.
    for group in page.candidates.chunks(MAX_PARALLEL_MANIFESTS) {
        fence.check()?;
        let manifests = join_all(group.iter().map(|hint| reopen(&recovery, &hint.position.range_id))).await;
        for (hint, manifest) in group.iter().zip(manifests) {
            fence.check()?;
            let range = match intact(manifest) {
                Ok(Some(range)) => range,
                Ok(None) => {
                    damaged.insert_capture(&hint.position.range_id, Some(&hint.collected_until));
                    continue;
                }
                Err(error) if error.detail == Some(ErrorDetail::Delivery(DeliveryProblem::NotReady)) => {
                    gaps.push(WarehouseFleetGap::OriginalUnavailable);
                    continue;
                }
                Err(error) => return Err(error.into()),
            };
            if !culprit_evidence::analytical::evidence::matches_resource_hint(hint, &range)? {
                damaged.insert_capture(&hint.position.range_id, Some(&hint.collected_until));
                continue;
            }
            if !selection.accepts_acquisition(&range.manifest().collected_from, &range.manifest().collected_until) {
                gaps.push(WarehouseFleetGap::AcquisitionClockBoundary);
                continue;
            }
            let step_budget = usage.next_read(budget, &accounting)?;
            fence.check()?;
            let original = if range.manifest().source.observation_envelope().diagnosis().is_some() {
                let families =
                    [EvidenceFamily::DerivedIncidents, EvidenceFamily::DerivedFindings, EvidenceFamily::DerivedChanges];
                let capture = service.reader.read_capture(&range, &families, step_budget, None).await?;
                usage.record(capture.metrics())?;
                if capture.gaps().iter().any(|gap| gap.reason == EvidenceGapReason::NotPublished) {
                    gaps.push(WarehouseFleetGap::NotPublished);
                    continue;
                }
                damaged.insert_gaps(capture.range_id(), capture.collected_until(), capture.gaps());
                if !capture.is_read_complete() {
                    gaps.push(WarehouseFleetGap::IncompleteDerivedAnalysis);
                }
                if capture.source().observation_envelope().diagnosis().is_none() {
                    return Err(FleetReadFailure::Reader(invalid()));
                }
                FleetOriginal::Derived(capture)
            } else {
                let metadata = service.reader.read_metadata(&range, step_budget).await?;
                usage.record(metadata.metrics())?;
                if !metadata.is_published() {
                    gaps.push(WarehouseFleetGap::NotPublished);
                    continue;
                }
                damaged.insert_gaps(metadata.range_id(), metadata.collected_until(), metadata.gaps());
                FleetOriginal::Raw(metadata)
            };
            let source = original.source();
            if range.manifest().source != *source {
                return Err(FleetReadFailure::Reader(invalid()));
            }
            let database = target::<D>(source)?.database().ok_or_else(invalid)?;
            let selector = PublishedResourceSelector {
                namespace_id: namespace_id.clone(),
                database: IncidentDatabaseSelector::from_route(database)?,
            };
            originals.push((hint, selector, original));
        }
    }

    if page.next.is_some() {
        gaps.push(WarehouseFleetGap::MoreCandidates);
    }
    let listed = originals.iter().map(|(hint, selector, _)| open_incidents::Listed {
        resource_id: &hint.position.resource_id,
        database: &selector.database,
        range_id: &hint.position.range_id,
    });
    let lookup = open_incidents::Lookup {
        archive,
        recovery: &recovery,
        accounting: &accounting,
        query: &query,
        budget,
        fence: &fence,
    };
    let mut open = lookup.read(&listed.collect::<Vec<_>>(), &mut usage).await?;
    damaged.append(&mut open.damaged);
    if !open.is_complete {
        gaps.push(WarehouseFleetGap::OpenIncidentsNotRead);
    }
    let damaged = damaged.told();
    usage.include_metadata(accounting.work()?.bytes)?;

    let mut owners = OriginalOwners::default();
    for capture in &open.captures {
        owners.include(capture.source(), capture.records().iter().map(|record| record.row()))?;
    }
    for (_, _, original) in &originals {
        fence.check()?;
        original.inspect(&mut owners)?;
    }
    owners.admit(service.roster())?;
    let verified_rows = originals
        .iter()
        .map(|(hint, selector, original)| {
            fence.check()?;
            let resource_id = &hint.position.resource_id;
            let elsewhere = open.of(resource_id);
            let facts = match original {
                FleetOriginal::Derived(capture) => {
                    project_derived(hint, capture, elsewhere, selector.clone(), selection)
                }
                FleetOriginal::Raw(metadata) => project_raw(hint, metadata, elsewhere, selector.clone(), selection),
            }?;
            Ok(WarehouseFleetRowFacts { at_the_server: open.at_the_server_of(resource_id), ..facts }.into_row())
        })
        .collect::<Result<Vec<_>>>()?;
    let summary = summarize(&verified_rows);
    let mut rows = verified_rows.into_iter().filter(|row| matches_filter(row, &selection.filter)).collect::<Vec<_>>();
    sort_rows(&mut rows, selection.sort);

    let mut qualifications = vec![t!("fleet.reader.scope")];
    if gaps.iter().any(|gap| *gap != WarehouseFleetGap::OpenIncidentsNotRead) {
        qualifications.push(t!("fleet.reader.partial"));
    }
    if !open.is_complete {
        qualifications.push(t!("fleet.reader.open_left_out"));
    }
    gaps.extend(damaged.map(|damaged| WarehouseFleetGap::DamagedRows { damaged }));
    let report = WarehouseFleetReport {
        request: selection.clone(),
        summary,
        rows,
        next: page.next,
        discovery_complete: gaps.is_empty(),
        gaps,
        candidate_rows: usage.candidate_rows,
        archive_work: CollectedEvidenceMetrics { root: archive.root(), ..usage.metrics.clone() },
        qualifications,
        collector_targets: None,
    };
    culprit_model::serialization::json_size(&report, MAX_DERIVED_OUTPUT_BYTES).map_err(|error| match error {
        JsonSizeError::LimitExceeded => capacity(),
        JsonSizeError::Serialization => DeliveryProblem::Integrity.error(),
    })?;
    fence.check()?;
    Ok((report, usage))
}

/// The newest state of each incident.
#[derive(Default)]
struct Incidents<'a>(BTreeMap<(&'a str, u32), &'a IncidentHistoryEntry>);

impl<'a> Incidents<'a> {
    fn add(&mut self, entry: &'a IncidentHistoryEntry) {
        let newest = self.0.entry((entry.episode_id.as_str(), entry.controller_version)).or_insert(entry);
        if newest.revision < entry.revision {
            *newest = entry;
        }
    }

    /// How many are active, and how many are open without anybody knowing whether they go on.
    fn open(&self) -> (u32, u32) {
        let count = |lifecycle| self.0.values().filter(|entry| entry.lifecycle == lifecycle).count() as u32;
        (count(DiagnosticLifecycle::Active), count(DiagnosticLifecycle::Uncertain))
    }
}

fn project_derived<D: ArchiveDomain>(
    hint: &PublishedResourceHint,
    capture: &EvidenceCapture<D>,
    elsewhere: &[IncidentHistoryEntry],
    selector: PublishedResourceSelector,
    selection: &WarehouseFleetRequest,
) -> Result<WarehouseFleetRowFacts> {
    let source = capture.source();
    let database = target::<D>(source)?.database().ok_or_else(invalid)?;
    let description = capture.source().observation_envelope().diagnosis().ok_or_else(invalid)?;

    let mut incidents = Incidents::default();
    elsewhere.iter().for_each(|entry| incidents.add(entry));
    let mut high_findings = 0u32;
    let mut actionable_findings = 0u32;
    let mut recent_changes = 0u32;
    let mut recent_regressions = 0u32;
    let mut shared_group = partition_shared_group(source.partition())?;
    for record in capture.records() {
        match D::published(&record.row().record).ok_or_else(invalid)? {
            ArchivedRow::Incident(incident) => {
                incidents.add(incident.entry());
                if shared_group.is_none()
                    && let Some((member_kind, member_id)) = incident.shared_member()
                {
                    shared_group = Some(WarehouseFleetSharedGroup {
                        member_id: member_id.to_owned(),
                        member_kind,
                        label: shared_group_label(member_kind, member_id.get(..12).unwrap_or(member_id)),
                    });
                }
            }
            ArchivedRow::Finding(finding) => {
                if finding.actionable() {
                    actionable_findings = actionable_findings.saturating_add(1);
                    if finding.high_severity() {
                        high_findings = high_findings.saturating_add(1);
                    }
                }
            }
            ArchivedRow::Change(change) => {
                recent_changes = recent_changes.saturating_add(1);
                if capture.is_read_complete() && change.reports_regression(description) {
                    recent_regressions = recent_regressions.saturating_add(1);
                }
            }
        }
    }
    let (active_incidents, uncertain_incidents) = incidents.open();

    let freshness = derived_freshness(
        &description.observed_until,
        &selection.as_of,
        selection.max_age_seconds,
        capture.is_read_complete(),
        description,
    );
    let mut limitations = description.limitations();
    if !capture.is_read_complete() {
        limitations.push(t!("fleet.reader.partial"));
    }

    Ok(WarehouseFleetRowFacts {
        resource_id: hint.position.resource_id.clone(),
        selector,
        engine: database.engine.clone(),
        database_name: description.display.database_name.clone().unwrap_or_else(|| database.database.clone()),
        connection_alias: Some(description.display.connection_alias.clone()),
        environment: description.display.environment.clone(),
        shared_group,
        freshness,
        latest_collected_from: capture.collected_from().into(),
        latest_collected_until: capture.collected_until().into(),
        latest_observed_from: Some(description.observed_from.clone()),
        latest_observed_until: Some(description.observed_until.clone()),
        active_incidents,
        uncertain_incidents,
        high_findings,
        actionable_findings,
        recent_regressions,
        recent_changes,
        input_read_complete: description.input_read_complete && capture.is_read_complete(),
        output_coverage: Some(description.output_coverage.clone()),
        left_out: description.left_out.clone(),
        limitations,
        at_the_server: None,
        telemetry: None,
    })
}

fn project_raw<D: ArchiveDomain>(
    hint: &PublishedResourceHint,
    metadata: &EvidenceCaptureMetadata<D>,
    elsewhere: &[IncidentHistoryEntry],
    selector: PublishedResourceSelector,
    selection: &WarehouseFleetRequest,
) -> Result<WarehouseFleetRowFacts> {
    let source = metadata.source();
    let database = target::<D>(source)?.database().ok_or_else(invalid)?;
    let (observed_from, observed_until) = native_bounds::<D>(source).unzip();
    let mut incidents = Incidents::default();
    elsewhere.iter().for_each(|entry| incidents.add(entry));
    let (active_incidents, uncertain_incidents) = incidents.open();
    let freshness = match (utc_time(&selection.as_of), utc_time(metadata.collected_until())) {
        (Some(as_of), Some(until)) if until > as_of => WarehouseFleetFreshness::ClockBoundary,
        (Some(as_of), Some(until))
            if until < as_of - chrono::Duration::seconds(i64::from(selection.max_age_seconds)) =>
        {
            WarehouseFleetFreshness::Stale
        }
        (Some(_), Some(_)) => WarehouseFleetFreshness::NoDerivedDiagnosis,
        _ => WarehouseFleetFreshness::UnknownClock,
    };
    Ok(WarehouseFleetRowFacts {
        resource_id: hint.position.resource_id.clone(),
        selector,
        engine: database.engine.clone(),
        database_name: database.database.clone(),
        connection_alias: None,
        environment: None,
        shared_group: partition_shared_group(source.partition())?,
        freshness,
        latest_collected_from: metadata.collected_from().into(),
        latest_collected_until: metadata.collected_until().into(),
        latest_observed_from: observed_from,
        latest_observed_until: observed_until,
        active_incidents,
        uncertain_incidents,
        high_findings: 0,
        actionable_findings: 0,
        recent_regressions: 0,
        recent_changes: 0,
        input_read_complete: metadata.is_read_complete(),
        output_coverage: None,
        left_out: None,
        limitations: vec![t!("fleet.reader.no_derived")],
        at_the_server: None,
        telemetry: None,
    })
}

fn partition_shared_group(partition: &SourcePartition) -> Result<Option<WarehouseFleetSharedGroup>> {
    let SourcePartition::InstanceLocal { member: Some(member), .. } = partition else {
        return Ok(None);
    };
    let member_id = member.telemetry_id()?;
    Ok(Some(WarehouseFleetSharedGroup {
        member_id,
        member_kind: member.kind,
        label: shared_group_label(member.kind, &member.native.id),
    }))
}

fn shared_group_label(kind: SharedResourceKind, member: &str) -> String {
    let kind_label = match kind {
        SharedResourceKind::Pool => "Elastic Pool",
        SharedResourceKind::Instance => "Instance",
        SharedResourceKind::Cluster => "Cluster",
        SharedResourceKind::Node => "Node",
    };
    t!("fleet.reader.shared_group", kind = kind_label, member = member)
}

fn derived_freshness(
    observed_until: &str,
    as_of: &str,
    max_age_seconds: u32,
    capture_complete: bool,
    description: &DerivedDiagnosisDescription,
) -> WarehouseFleetFreshness {
    let (Some(observed), Some(cutoff)) = (utc_time(observed_until), utc_time(as_of)) else {
        return WarehouseFleetFreshness::UnknownClock;
    };
    if observed > cutoff {
        WarehouseFleetFreshness::ClockBoundary
    } else if observed < cutoff - chrono::Duration::seconds(i64::from(max_age_seconds)) {
        WarehouseFleetFreshness::Stale
    } else if !capture_complete
        || !description.input_read_complete
        || description.left_out.is_some()
        || !description.context_issues.is_empty()
        || description.output_coverage.incidents != DerivedOutputCoverage::Evaluated
        || description.output_coverage.findings != DerivedOutputCoverage::Evaluated
        || description.output_coverage.changes != DerivedOutputCoverage::Evaluated
    {
        WarehouseFleetFreshness::Partial
    } else {
        WarehouseFleetFreshness::Observed
    }
}

fn summarize(rows: &[WarehouseFleetRow]) -> WarehouseFleetSummary {
    let mut summary = WarehouseFleetSummary { evaluated_resources: rows.len() as u32, ..Default::default() };
    for row in rows {
        if row.needs_attention() {
            summary.attention_resources = summary.attention_resources.saturating_add(1);
        }
        summary.active_incidents = summary.active_incidents.saturating_add(row.active_incidents);
        if row.high_findings > 0 {
            summary.high_finding_resources = summary.high_finding_resources.saturating_add(1);
        }
        if row.recent_regressions > 0 {
            summary.regression_resources = summary.regression_resources.saturating_add(1);
        }
        if !matches!(row.freshness, WarehouseFleetFreshness::Observed) {
            summary.stale_or_partial_resources = summary.stale_or_partial_resources.saturating_add(1);
        }
    }
    summary
}

fn matches_filter(row: &WarehouseFleetRow, filter: &WarehouseFleetFilter) -> bool {
    if filter.attention_only && !row.needs_attention() {
        return false;
    }
    if let Some(engine) = &filter.engine
        && row.engine != *engine
    {
        return false;
    }
    if let Some(environment) = &filter.environment
        && row.environment.as_deref() != Some(environment.as_str())
    {
        return false;
    }
    if let Some(group) = &filter.shared_group
        && row.shared_group.as_ref().is_none_or(|shared| shared.member_id != *group && shared.label != *group)
    {
        return false;
    }
    true
}

fn sort_rows(rows: &mut [WarehouseFleetRow], sort: WarehouseFleetSort) {
    match sort {
        WarehouseFleetSort::Resource => rows.sort_by(|left, right| {
            left.database_name.cmp(&right.database_name).then_with(|| left.resource_id.cmp(&right.resource_id))
        }),
        WarehouseFleetSort::Attention => rows.sort_by(|left, right| {
            right
                .needs_attention()
                .cmp(&left.needs_attention())
                .then_with(|| right.active_incidents.cmp(&left.active_incidents))
                .then_with(|| right.at_the_server.is_some().cmp(&left.at_the_server.is_some()))
                .then_with(|| right.high_findings.cmp(&left.high_findings))
                .then_with(|| right.uncertain_incidents.cmp(&left.uncertain_incidents))
                .then_with(|| right.recent_regressions.cmp(&left.recent_regressions))
                .then_with(|| freshness_rank(right.freshness).cmp(&freshness_rank(left.freshness)))
                .then_with(|| left.database_name.cmp(&right.database_name))
                .then_with(|| left.resource_id.cmp(&right.resource_id))
        }),
    }
}

fn freshness_rank(freshness: WarehouseFleetFreshness) -> u8 {
    match freshness {
        WarehouseFleetFreshness::ClockBoundary | WarehouseFleetFreshness::UnknownClock => 4,
        WarehouseFleetFreshness::Stale => 3,
        WarehouseFleetFreshness::Partial => 2,
        WarehouseFleetFreshness::NoDerivedDiagnosis => 1,
        WarehouseFleetFreshness::Observed => 0,
    }
}

fn utc_time(value: &str) -> Option<chrono::DateTime<chrono::Utc>> {
    culprit_model::parse_zero_offset(value).ok()
}
