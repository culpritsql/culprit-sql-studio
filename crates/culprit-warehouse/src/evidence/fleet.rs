//! Source-free estate triage over authenticated archive publications and verified derived diagnoses.
use super::{
    EvidenceReadPermit, EvidenceService, EvidenceSession,
    session::{MetadataAccounting, ReadFence, SessionUsage, add_metrics, deduct},
};
use culprit_core::evidence::EvidenceCapture;
use culprit_core::evidence::EvidenceCaptureMetadata;
use culprit_core::evidence::NativeCaptureRows;
use culprit_core::evidence::ObjectRecoveryReader;
use culprit_core::{collected_analysis::EvidenceGapReason, serialization::JsonSizeError, telemetry::*, *};
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_evidence::analytical::evidence::EvidenceReadBudget;
use culprit_evidence::analytical::evidence::FleetResourceQuery;
use culprit_evidence::analytical::evidence::PublishedResourceHint;
use culprit_evidence::analytical::evidence::resource_namespace_id;
use culprit_evidence::delivery::recovery::RecoveryRead;
use culprit_evidence::delivery::recovery::reopen;
use culprit_evidence::reader_contract::{FleetReadFailure, FleetRequestTask};
use culprit_read::cancellation::CollectionCancellation;
use std::collections::BTreeMap;

enum FleetOriginal {
    Derived(EvidenceCapture),
    Raw(EvidenceCaptureMetadata),
}

impl FleetOriginal {
    fn source(&self) -> &CollectionDescription {
        match self {
            Self::Derived(capture) => capture.source(),
            Self::Raw(metadata) => metadata.source(),
        }
    }

    fn admit(&self, roster: &Roster) -> Result<()> {
        roster.admit_value(self.source())?;
        if let Self::Derived(capture) = self {
            for row in capture.records() {
                roster.admit_value(&row.row().record)?;
            }
        }
        Ok(())
    }
}

impl EvidenceService {
    pub fn fleet_budget() -> EvidenceReadBudget {
        EvidenceReadBudget { max_queries: 256, max_rows: 50_000, ..EvidenceReadBudget::default() }
    }

    pub async fn fleet(
        &self,
        request: &WarehouseFleetRequest,
        budget: EvidenceReadBudget,
        cancellation: &CollectionCancellation,
    ) -> Result<WarehouseFleetReport> {
        self.read_fleet(request, budget, cancellation, None).await
    }

    pub async fn fleet_with_permit(
        &self,
        request: &WarehouseFleetRequest,
        budget: EvidenceReadBudget,
        cancellation: &CollectionCancellation,
        permit: EvidenceReadPermit,
    ) -> Result<WarehouseFleetReport> {
        self.read_fleet(request, budget, cancellation, Some(permit)).await
    }

    async fn read_fleet(
        &self,
        request: &WarehouseFleetRequest,
        budget: EvidenceReadBudget,
        cancellation: &CollectionCancellation,
        permit: Option<EvidenceReadPermit>,
    ) -> Result<WarehouseFleetReport> {
        let mut session = self.session(budget, cancellation)?.retaining(permit);
        session.fleet(request).await
    }
}

impl EvidenceSession<'_> {
    pub async fn fleet(&mut self, request: &WarehouseFleetRequest) -> Result<WarehouseFleetReport> {
        self.read_fleet_request(request).await.map_err(FleetReadFailure::into_error)
    }

    async fn read_fleet_request(
        &mut self,
        request: &WarehouseFleetRequest,
    ) -> std::result::Result<WarehouseFleetReport, FleetReadFailure> {
        self.perform(
            |budget| {
                request.validate().map_err(FleetReadFailure::Request)?;
                budget.validate().map_err(FleetReadFailure::Reader)
            },
            |service, budget, fence| async move { evaluate_fleet(service, request, budget, fence).await },
        )
        .await
    }
}

impl crate::WarehouseFleetReader for EvidenceService {
    fn fleet<'a>(
        &'a self,
        request: &'a WarehouseFleetRequest,
        cancellation: &'a CollectionCancellation,
    ) -> crate::WarehouseFleetTask<'a> {
        Box::pin(self.fleet(request, Self::fleet_budget(), cancellation))
    }

    fn fleet_for_request<'a>(
        &'a self,
        request: &'a WarehouseFleetRequest,
        cancellation: &'a CollectionCancellation,
    ) -> FleetRequestTask<'a> {
        Box::pin(async move { self.session(Self::fleet_budget(), cancellation)?.read_fleet_request(request).await })
    }
}

async fn evaluate_fleet(
    service: &EvidenceService,
    selection: &WarehouseFleetRequest,
    budget: EvidenceReadBudget,
    fence: ReadFence,
) -> std::result::Result<(WarehouseFleetReport, SessionUsage), FleetReadFailure> {
    let accounting =
        MetadataAccounting::new(service.recovery.clone(), budget.max_queries, budget.max_proof_bytes, fence.clone());
    let recovery = ObjectRecoveryReader::open(accounting.clone(), service.contract.clone()).await?;
    let namespace_id = resource_namespace_id(&service.contract, recovery.id())?;
    let query = FleetResourceQuery { selection: selection.clone(), recovery_store_id: recovery.id().into() };
    if !query.cursor_matches(&service.contract)? {
        return Err(FleetReadFailure::Request(DeliveryProblem::InvalidContract.error()));
    }
    fence.check()?;
    let page = service.reader.fleet_candidates(&service.contract, &query, budget).await?;
    let mut remaining = deduct(budget, &page.metrics)?;
    let mut metrics = page.metrics;
    let mut originals = Vec::new();
    let mut gaps = Vec::new();

    for hint in &page.candidates {
        fence.check()?;
        let range = match reopen(&recovery, &hint.position.range_id).await {
            Ok(range) => range,
            Err(error) if error.detail == Some(ErrorDetail::Delivery(DeliveryProblem::NotReady)) => {
                gaps.push(WarehouseFleetGap::OriginalUnavailable);
                continue;
            }
            Err(error) => return Err(error.into()),
        };
        if !hint.matches_original(&range)? {
            return Err(DeliveryProblem::Integrity.error().into());
        }
        if !selection.accepts_acquisition(&range.manifest().collected_from, &range.manifest().collected_until) {
            gaps.push(WarehouseFleetGap::AcquisitionClockBoundary);
            continue;
        }
        let mut step_budget = remaining;
        step_budget.max_proof_bytes = step_budget
            .max_proof_bytes
            .checked_sub(accounting.work()?.bytes)
            .filter(|bytes| *bytes > 0)
            .ok_or_else(capacity)?;
        fence.check()?;
        let original = if matches!(&range.manifest().source.observation, SourceObservation::DerivedDiagnosis(_)) {
            let families =
                [EvidenceFamily::DerivedIncidents, EvidenceFamily::DerivedFindings, EvidenceFamily::DerivedChanges];
            let capture = service.reader.read_capture(&range, &families, step_budget, None).await?;
            remaining = deduct(remaining, capture.metrics())?;
            add_metrics(&mut metrics, capture.metrics())?;
            if capture.gaps().iter().any(|gap| gap.reason == EvidenceGapReason::NotPublished) {
                gaps.push(WarehouseFleetGap::NotPublished);
                continue;
            }
            if !capture.is_read_complete() {
                gaps.push(WarehouseFleetGap::IncompleteDerivedAnalysis);
            }
            if capture.derived_description().is_none() {
                return Err(FleetReadFailure::Reader(invalid()));
            }
            FleetOriginal::Derived(capture)
        } else {
            let metadata = service.reader.read_metadata(&range, step_budget).await?;
            remaining = deduct(remaining, metadata.metrics())?;
            add_metrics(&mut metrics, metadata.metrics())?;
            if !metadata.is_read_complete() {
                gaps.push(WarehouseFleetGap::NotPublished);
                continue;
            }
            FleetOriginal::Raw(metadata)
        };
        let source = original.source();
        if range.manifest().source != *source {
            return Err(FleetReadFailure::Reader(invalid()));
        }
        let database = source.target.database().ok_or_else(invalid)?;
        let selector = PublishedResourceSelector {
            namespace_id: namespace_id.clone(),
            database: IncidentDatabaseSelector::from_route(database)?,
        };
        originals.push((hint, selector, original));
    }

    if page.next.is_some() {
        gaps.push(WarehouseFleetGap::MoreCandidates);
    }
    let metadata_work = accounting.work()?;
    metrics.proof_bytes = metrics.proof_bytes.checked_add(metadata_work.bytes).ok_or_else(capacity)?;

    for (_, _, original) in &originals {
        fence.check()?;
        original.admit(service.roster())?;
    }
    let verified_rows = originals
        .iter()
        .map(|(hint, selector, original)| {
            fence.check()?;
            match original {
                FleetOriginal::Derived(capture) => project_derived(hint, capture, selector.clone(), selection),
                FleetOriginal::Raw(metadata) => project_raw(hint, metadata, selector.clone(), selection),
            }
        })
        .collect::<Result<Vec<_>>>()?;
    let summary = summarize(&verified_rows);
    let mut rows = verified_rows.into_iter().filter(|row| matches_filter(row, &selection.filter)).collect::<Vec<_>>();
    sort_rows(&mut rows, selection.sort);

    let mut qualifications = vec![t!("fleet.reader.scope")];
    if !gaps.is_empty() {
        qualifications.push(t!("fleet.reader.partial"));
    }
    let report = WarehouseFleetReport {
        request: selection.clone(),
        summary,
        rows,
        next: page.next,
        discovery_complete: gaps.is_empty(),
        gaps,
        candidate_rows: page.charged_candidate_rows,
        archive_work: culprit_synthesis::collected_context::read_metrics(&metrics),
        qualifications,
        collector_targets: None,
    };
    culprit_core::serialization::json_size(&report, MAX_DERIVED_OUTPUT_BYTES).map_err(|error| match error {
        JsonSizeError::LimitExceeded => capacity(),
        JsonSizeError::Serialization => DeliveryProblem::Integrity.error(),
    })?;
    fence.check()?;
    Ok((report, SessionUsage { metrics, candidate_rows: page.charged_candidate_rows }))
}

fn project_derived(
    hint: &PublishedResourceHint,
    capture: &EvidenceCapture,
    selector: PublishedResourceSelector,
    selection: &WarehouseFleetRequest,
) -> Result<WarehouseFleetRow> {
    let source = capture.source();
    let database = source.target.database().ok_or_else(invalid)?;
    let description = capture.derived_description().ok_or_else(invalid)?;

    let mut episode_heads: BTreeMap<(&str, u32), (&IncidentHistoryEntry, u64)> = BTreeMap::new();
    for incident in capture.derived_incidents() {
        let ordinal = incident.entry.revision.parse::<u64>().unwrap_or(0);
        let key = (incident.entry.episode_id.as_str(), incident.entry.controller_version);
        match episode_heads.get(&key) {
            Some((_, prior)) if *prior >= ordinal => {}
            _ => {
                episode_heads.insert(key, (&incident.entry, ordinal));
            }
        }
    }
    let mut active_incidents = 0u32;
    let mut uncertain_incidents = 0u32;
    for (entry, _) in episode_heads.values() {
        match entry.lifecycle {
            DiagnosticLifecycle::Active => active_incidents = active_incidents.saturating_add(1),
            DiagnosticLifecycle::Uncertain => uncertain_incidents = uncertain_incidents.saturating_add(1),
            DiagnosticLifecycle::Resolved => {}
        }
    }

    let mut high_findings = 0u32;
    let mut actionable_findings = 0u32;
    for row in capture.derived_findings() {
        let finding = &row.finding;
        if !finding.inactive && finding.actionability.is_actionable() {
            actionable_findings = actionable_findings.saturating_add(1);
            if finding.severity == Severity::High {
                high_findings = high_findings.saturating_add(1);
            }
        }
    }

    let mut recent_changes = 0u32;
    let mut recent_regressions = 0u32;
    for row in capture.derived_changes() {
        recent_changes = recent_changes.saturating_add(1);
        if !row.change.minor {
            recent_regressions = recent_regressions.saturating_add(1);
        }
    }

    let shared_group = partition_shared_group(&source.partition)?.or_else(|| {
        capture.derived_incidents().find_map(|incident| {
            incident
                .culprit_queries
                .iter()
                .chain(incident.affected_queries.iter())
                .chain(incident.candidate_queries.iter())
                .find_map(|query| match &query.identity {
                    Some(DerivedQueryIdentity::SharedActivity { member_id, member_kind, .. }) => {
                        Some(WarehouseFleetSharedGroup {
                            member_id: member_id.clone(),
                            member_kind: *member_kind,
                            label: shared_group_label(*member_kind, &member_id[..member_id.len().min(12)]),
                        })
                    }
                    _ => None,
                })
        })
    });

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

    Ok(WarehouseFleetRow {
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
        limitations,
        telemetry: None,
    })
}

fn project_raw(
    hint: &PublishedResourceHint,
    metadata: &EvidenceCaptureMetadata,
    selector: PublishedResourceSelector,
    selection: &WarehouseFleetRequest,
) -> Result<WarehouseFleetRow> {
    let source = metadata.source();
    let database = source.target.database().ok_or_else(invalid)?;
    let (observed_from, observed_until) = native_bounds(source);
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
    Ok(WarehouseFleetRow {
        resource_id: hint.position.resource_id.clone(),
        selector,
        engine: database.engine.clone(),
        database_name: database.database.clone(),
        connection_alias: None,
        environment: None,
        shared_group: partition_shared_group(&source.partition)?,
        freshness,
        latest_collected_from: metadata.collected_from().into(),
        latest_collected_until: metadata.collected_until().into(),
        latest_observed_from: observed_from,
        latest_observed_until: observed_until,
        active_incidents: 0,
        uncertain_incidents: 0,
        high_findings: 0,
        actionable_findings: 0,
        recent_regressions: 0,
        recent_changes: 0,
        input_read_complete: metadata.is_read_complete(),
        limitations: vec![t!("fleet.reader.no_derived")],
        telemetry: None,
    })
}

fn partition_shared_group(partition: &SourcePartition) -> Result<Option<WarehouseFleetSharedGroup>> {
    let SourcePartition::InstanceLocal { member: Some(member), .. } = partition else {
        return Ok(None);
    };
    let member_id = member.telemetry_id()?;
    let short_name = serde_json::to_value(&member.native)
        .ok()
        .and_then(|value| value.get("id").and_then(serde_json::Value::as_str).map(str::to_owned))
        .unwrap_or_else(|| member_id[..member_id.len().min(12)].to_string());
    Ok(Some(WarehouseFleetSharedGroup {
        member_id,
        member_kind: member.kind,
        label: shared_group_label(member.kind, &short_name),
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

fn native_bounds(source: &CollectionDescription) -> (Option<String>, Option<String>) {
    if let Some(snapshot) = source.observation.snapshot() {
        return (Some(snapshot.observed_from.clone()), Some(snapshot.observed_until.clone()));
    }
    if let Some(activity) = source.observation.activity() {
        return (Some(activity.observed_from.clone()), Some(activity.observed_until.clone()));
    }
    if let Ok(range) = source.captured_range() {
        match range.range {
            TelemetryRange::NativeInterval { interval } => return (Some(interval.from), Some(interval.until)),
            TelemetryRange::TimeWindow { from, until } => return (Some(from), Some(until)),
            _ => {}
        }
    }
    (None, None)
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
    if value.len() > 64 {
        return None;
    }
    chrono::DateTime::parse_from_rfc3339(value)
        .ok()
        .filter(|at| at.offset().local_minus_utc() == 0)
        .map(|at| at.with_timezone(&chrono::Utc))
}

fn invalid() -> Error {
    DeliveryProblem::Integrity.error()
}

fn capacity() -> Error {
    DeliveryProblem::Capacity.error()
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_core::evidence::test_support::ReadOnlyFixture;
    use culprit_core::evidence::test_support::derived_diagnosis_evidence_cases;
    use culprit_core::evidence::test_support::waits;
    use culprit_evidence::analytical::evidence::EvidenceReader;
    use culprit_evidence::analytical::indexes::ProjectionIndexes;
    use std::sync::Arc;

    fn service(fixture: &ReadOnlyFixture, roster: Roster) -> EvidenceService {
        let transport = fixture.transport();
        EvidenceService {
            pipeline: Arc::new(culprit_checks::Pipeline::builtin()),
            roster: Arc::new(roster),
            recovery: transport.clone(),
            contract: fixture.contract.clone(),
            reader: EvidenceReader::new(fixture.store.clone(), Arc::new(ProjectionIndexes::new(transport))),
        }
    }

    #[tokio::test]
    async fn damaged_later_derived_receipt_precedes_admission_of_an_earlier_raw_resource() {
        let (source, records) = derived_diagnosis_evidence_cases().remove(0);
        let later_id = source.target.telemetry_id().unwrap();
        let mut earlier = waits("boundary:warehouse", &"a".repeat(64), 880_011, true, true).manifest.source;
        earlier.target = (0..256)
            .map(|index| {
                CollectionTarget::Database(DatabaseIdentity::server(
                    culprit_core::engine_ids::MSSQL,
                    &format!("orders-{index}"),
                    "orders.example.test",
                    1433,
                    None,
                ))
            })
            .find(|candidate| candidate.telemetry_id().unwrap() < later_id)
            .expect("an earlier resource cursor");
        let raw =
            ReadOnlyFixture::capture_at(earlier, vec![], 880_011, "2020-01-01T12:00:00Z", "2020-01-01T12:00:01Z").await;
        let both = raw.append(source, records, 880_012, "2020-01-01T12:05:00Z", "2020-01-01T12:05:05Z").await;
        let request = WarehouseFleetRequest { as_of: "2020-01-01T12:10:00Z".into(), ..Default::default() };
        let cancellation = CollectionCancellation::default();
        let budget = EvidenceService::fleet_budget();
        let full = culprit_portable_roster::builtin_roster();
        let narrow = culprit_portable_roster::builtin_subset(&[culprit_core::engine_ids::SQLITE]).unwrap();
        let owner_error = serde_json::to_vec(&narrow.require(&culprit_core::engine_ids::MSSQL).unwrap_err()).unwrap();

        assert_eq!(service(&both, full).fleet(&request, budget, &cancellation).await.unwrap().rows.len(), 2);
        for fixture in [&raw, &both] {
            let refusal =
                service(fixture, culprit_portable_roster::builtin_subset(&[culprit_core::engine_ids::SQLITE]).unwrap())
                    .fleet(&request, budget, &cancellation)
                    .await
                    .unwrap_err();
            assert_eq!(serde_json::to_vec(&refusal).unwrap(), owner_error);
        }
        let batch =
            both.manifest.batches.iter().find(|batch| batch.stream == TelemetryStream::DerivedIncidents).unwrap();
        let proof_path =
            format!("validation/{}/{}/{}/", both.contract.id().unwrap(), both.manifest.range_id, batch.batch_id);
        {
            let mut blobs = both.objects.objects.lock().unwrap();
            let (_, proof) = blobs.iter_mut().find(|(path, _)| path.starts_with(&proof_path)).unwrap();
            proof[0] ^= 1;
        }
        let full = service(&both, culprit_portable_roster::builtin_roster())
            .fleet(&request, budget, &cancellation)
            .await
            .unwrap_err();
        let narrow = service(&both, narrow).fleet(&request, budget, &cancellation).await.unwrap_err();
        assert_eq!(full.detail, Some(ErrorDetail::Delivery(DeliveryProblem::Integrity)));
        assert_eq!(serde_json::to_vec(&narrow).unwrap(), serde_json::to_vec(&full).unwrap());
    }

    #[tokio::test]
    async fn fleet_admits_the_typed_claims_of_an_admitted_derived_header() {
        let (source, mut records) = derived_diagnosis_evidence_cases().remove(0);
        assert_eq!(source.target.engine(), culprit_core::engine_ids::MSSQL);
        let incident = records
            .iter_mut()
            .find_map(|record| match record {
                TelemetryRecord::DerivedIncident(incident) => Some(incident),
                _ => None,
            })
            .unwrap();
        incident.caller = Some(DerivedCaller {
            client: None,
            evidence: incident.affected_queries[0].evidence[0].clone(),
            session_context: Some(Box::new(ActivitySessionContext {
                lifecycle: SessionLifecycle::Running,
                login_age_ms: None,
                last_request_end_age_ms: None,
                client_library: None,
                client_process_id: None,
                native: Some(Box::new(SessionNativeContext::Mysql(MysqlSessionContext {
                    default_database: Some("orders".into()),
                    request_schema: None,
                    thread_type: None,
                    thread_name: None,
                }))),
            })),
        });
        let fixture = ReadOnlyFixture::capture_for_foreign_owner_refusal_at(
            source,
            records,
            880_013,
            "2020-01-01T12:05:00Z",
            "2020-01-01T12:05:05Z",
        )
        .await;
        let request = WarehouseFleetRequest { as_of: "2020-01-01T12:10:00Z".into(), ..Default::default() };
        let cancellation = CollectionCancellation::default();
        let budget = EvidenceService::fleet_budget();
        let narrow = culprit_portable_roster::builtin_subset(&[culprit_core::engine_ids::MSSQL]).unwrap();
        let expected = narrow.require(&culprit_core::engine_ids::MYSQL).unwrap_err();
        let error = service(&fixture, narrow).fleet(&request, budget, &cancellation).await.unwrap_err();
        assert_eq!(serde_json::to_value(error).unwrap(), serde_json::to_value(expected).unwrap());
    }

    #[tokio::test]
    async fn fleet_authenticates_derived_diagnoses_and_detects_staleness() {
        let (source, records) = derived_diagnosis_evidence_cases().remove(0);
        let fixture =
            ReadOnlyFixture::capture_at(source, records, 880_001, "2020-01-01T12:05:00Z", "2020-01-01T12:05:05Z").await;
        let service = EvidenceService {
            pipeline: Arc::new(culprit_checks::Pipeline::builtin()),
            roster: Arc::new(culprit_portable_roster::builtin_roster()),
            recovery: fixture.transport(),
            contract: fixture.contract.clone(),
            reader: EvidenceReader::new(fixture.store.clone(), Arc::new(ProjectionIndexes::new(fixture.transport()))),
        };
        let cancellation = CollectionCancellation::default();

        let fresh = service
            .fleet(
                &WarehouseFleetRequest {
                    as_of: "2020-01-01T12:10:00Z".into(),
                    max_age_seconds: 3600,
                    ..Default::default()
                },
                EvidenceService::fleet_budget(),
                &cancellation,
            )
            .await
            .unwrap();
        assert!(fresh.discovery_complete);
        assert_eq!(fresh.rows.len(), 1);
        let row = &fresh.rows[0];
        assert!(row.active_incidents > 0 || row.actionable_findings > 0 || row.recent_changes > 0);
        assert!(fresh.summary.evaluated_resources == 1);

        let mut reply = fresh;
        let owner = &reply.rows[0].engine.clone();
        let excluded = if *owner == culprit_core::engine_ids::SQLITE {
            culprit_core::engine_ids::POSTGRES
        } else {
            culprit_core::engine_ids::SQLITE
        };
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(owner)).unwrap();
        reply.request.filter.engine = Some(excluded.clone());
        assert_eq!(roster.admit_value(&reply), Ok(()));
        reply.rows[0].engine = excluded.clone();
        assert_eq!(
            roster.admit_value(&reply),
            Err(culprit_core::engines::ValueAdmissionError::Refused(roster.resolve(&excluded).unwrap_err()))
        );

        let stale = service
            .fleet(
                &WarehouseFleetRequest {
                    as_of: "2020-01-02T12:10:00Z".into(),
                    max_age_seconds: 1800,
                    ..Default::default()
                },
                EvidenceService::fleet_budget(),
                &cancellation,
            )
            .await
            .unwrap();
        assert_eq!(stale.rows[0].freshness, WarehouseFleetFreshness::Stale);
        assert!(stale.rows[0].needs_attention());

        let roster = Arc::new(culprit_portable_roster::builtin_subset(std::slice::from_ref(&excluded)).unwrap());
        let expected = roster.require(owner).unwrap_err();
        let selection = WarehouseFleetRequest {
            filter: WarehouseFleetFilter { engine: Some(excluded.clone()), ..Default::default() },
            as_of: "2020-01-01T12:10:00Z".into(),
            ..Default::default()
        };
        let filtered = service.fleet(&selection, EvidenceService::fleet_budget(), &cancellation).await.unwrap();
        assert!(filtered.rows.is_empty());
        assert_eq!(filtered.summary.evaluated_resources, 1, "the display filter runs after the summary");
        let restricted = EvidenceService { roster, ..service };
        let error = restricted.fleet(&selection, EvidenceService::fleet_budget(), &cancellation).await.unwrap_err();
        assert_eq!(serde_json::to_vec(&error).unwrap(), serde_json::to_vec(&expected).unwrap());
    }

    #[tokio::test]
    async fn fleet_reports_raw_only_when_database_lacks_derived_diagnosis() {
        let raw = waits("boundary:warehouse", &"a".repeat(64), 880_002, true, true);
        let fixture = ReadOnlyFixture::capture_at(
            raw.manifest.source,
            vec![],
            880_002,
            "2020-01-01T12:00:00Z",
            "2020-01-01T12:00:01Z",
        )
        .await;
        let service = EvidenceService {
            pipeline: Arc::new(culprit_checks::Pipeline::builtin()),
            roster: Arc::new(culprit_portable_roster::builtin_roster()),
            recovery: fixture.transport(),
            contract: fixture.contract.clone(),
            reader: EvidenceReader::new(fixture.store.clone(), Arc::new(ProjectionIndexes::new(fixture.transport()))),
        };
        let report = service
            .fleet(
                &WarehouseFleetRequest {
                    as_of: "2020-01-01T12:05:00Z".into(),
                    max_age_seconds: 1800,
                    ..Default::default()
                },
                EvidenceService::fleet_budget(),
                &CollectionCancellation::default(),
            )
            .await
            .unwrap();
        assert_eq!(report.rows.len(), 1);
        assert_eq!(report.rows[0].freshness, WarehouseFleetFreshness::NoDerivedDiagnosis);
    }
}
