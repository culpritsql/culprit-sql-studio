//! Native binding of archive replay. No reader, transport or credentials enter these projections.
use super::telemetry::{self, OperationalWindows};
use super::{BuiltinWarehouseProjection, BuiltinWarehouseReplies};
use crate::{
    CollectedQueryWindowAnalysis, DerivedChange, DerivedFinding, DerivedIncident, WarehouseAnalysisLimitations,
    WindowPublishedAnalysis, WindowTelemetry,
    analysis::{
        Pipeline,
        incident_history::{HistoryRevision, explain},
    },
    evidence::EvidenceCapture,
    retained_synthesis::{collected_evidence::analyze_window_with_in, incident_history},
    telemetry::{
        CollectionDescription, DiagnosticRevision, ExportedRecord, NativeRange, SourceObservation, TelemetryCollection,
        TelemetryRecord,
    },
};
use culprit_evidence::reader_contract::archive::{
    ArchiveDomain, ArchiveSource, ArchivedRow, RetainedPlan, WindowReport,
};
use culprit_model::{ResolvedEngine, Result, Roster, error_detail::DeliveryProblem, t};
use culprit_plans::{PlanReadError, PlanScope, PlanSource};
use culprit_portable_roster::BuiltinPlan as Plan;
use culprit_protocol::{
    DefinitionReference, DiagnosticAncestryReference, DiagnosticEvidenceRef, PublishedResourceCoverage,
    PublishedResourceWindow, SourcePartition, WindowNativeClock,
    derived_diagnosis::DerivedDiagnosisDescription,
    reports::incident_history_report::{IncidentHistoryEntry, IncidentHistoryProvenance, IncidentHistoryReport},
};

impl ArchiveSource for CollectionDescription {
    type Collection = TelemetryCollection;
    fn collection(&self) -> TelemetryCollection {
        self.observation.collection()
    }
    fn partition(&self) -> &SourcePartition {
        &self.partition
    }
    fn snapshot_or_activity_bounds(&self) -> Option<(&str, &str)> {
        if let Some(snapshot) = self.observation.snapshot() {
            Some((&snapshot.observed_from, &snapshot.observed_until))
        } else {
            self.observation
                .activity()
                .map(|activity| (activity.observed_from.as_str(), activity.observed_until.as_str()))
        }
    }
    fn coverage(&self) -> PublishedResourceCoverage {
        if let Some(snapshot) = self.observation.snapshot() {
            PublishedResourceCoverage::Snapshot { sources: snapshot.sources.clone() }
        } else if let Some(activity) = self.observation.activity() {
            PublishedResourceCoverage::Activity { coverage: activity.coverage.clone() }
        } else {
            PublishedResourceCoverage::Unknown
        }
    }
    fn native_clock(&self) -> WindowNativeClock {
        crate::window_native_clock(self)
    }
    fn companion_primary(&self) -> Option<culprit_protocol::WarehousePrimary> {
        if self
            .observation
            .maintenance_progress_result()
            .is_some_and(|(header, _)| header.dataset == crate::telemetry::SnapshotDataset::MaintenanceProgress)
        {
            return Some(culprit_protocol::WarehousePrimary::MaintenanceProgress);
        }
        self.mssql_companion_primary()
    }
    fn is_query_history(&self) -> bool {
        self.query_history().is_some()
    }
    fn diagnosis(&self) -> Option<&DerivedDiagnosisDescription> {
        match &self.observation {
            SourceObservation::DerivedDiagnosis(description) => Some(description),
            _ => None,
        }
    }
}

impl ArchiveDomain for NativeRange {
    type Collection = TelemetryCollection;
    type Incident = DerivedIncident;
    type Finding = DerivedFinding;
    type Change = DerivedChange;
    type Revision = DiagnosticRevision;
    type Publication = WindowPublishedAnalysis;
    type Analysis = CollectedQueryWindowAnalysis;
    type Limitation = WarehouseAnalysisLimitations;
    type Telemetry = WindowTelemetry;
    type Plan = Plan;
    type Replies = BuiltinWarehouseReplies;
    type Pipeline = Pipeline;
    type Qualified = OperationalWindows;

    fn pipeline() -> Self::Pipeline {
        Pipeline::builtin()
    }

    fn published(row: &TelemetryRecord) -> Option<ArchivedRow<'_, Self>> {
        match row {
            TelemetryRecord::DerivedIncident(incident) => Some(ArchivedRow::Incident(incident.as_ref())),
            TelemetryRecord::DerivedFinding(finding) => Some(ArchivedRow::Finding(finding.as_ref())),
            TelemetryRecord::DerivedChange(change) => Some(ArchivedRow::Change(change.as_ref())),
            _ => None,
        }
    }

    fn bind_revision<'a>(
        source: &CollectionDescription,
        original: &DiagnosticEvidenceRef,
        row: &'a ExportedRecord,
        entry: &IncidentHistoryEntry,
    ) -> Result<&'a DiagnosticRevision> {
        let canonical =
            incident_history::bind_original(source, &original.capture_ref(), &[(row, original.row_ordinal)], false)?;
        let Ok([(revision, reference)]) = <[_; 1]>::try_from(canonical) else {
            return Err(DeliveryProblem::Integrity.error());
        };
        if &reference != original || !same_revision(revision, &reference, entry)? {
            return Err(DeliveryProblem::Integrity.error());
        }
        Ok(revision)
    }

    fn ancestry(revision: &DiagnosticRevision) -> Result<Vec<DiagnosticAncestryReference<'_>>> {
        revision.referenced_evidence()
    }

    fn history<'a>(
        revisions: impl Iterator<Item = (&'a DiagnosticRevision, &'a DiagnosticEvidenceRef)>,
        complete: bool,
    ) -> Result<IncidentHistoryReport> {
        let selected = revisions
            .map(|(revision, reference)| HistoryRevision { revision, original: Some(reference) })
            .collect::<Vec<_>>();
        explain(&selected, IncidentHistoryProvenance::AuthenticatedCapture, complete)
    }

    fn definitions(row: &TelemetryRecord) -> impl Iterator<Item = DefinitionReference<'_>> {
        row.definition_payloads()
    }

    fn retained_plan(text: &str, owner: ResolvedEngine, roster: &Roster) -> Result<RetainedPlan<Plan>> {
        Ok(
            match culprit_plans::read_plan_in(
                text,
                PlanSource::Retained(&owner.id()),
                false,
                PlanScope { registrations: culprit_portable_roster::PLAN_REGISTRATIONS, admission: Some(roster) },
                |_, _| {},
            ) {
                Ok(mut plan) => {
                    plan.edit_portable(|plan| {
                        plan.raw = None;
                        plan.facts.constants_redacted = true;
                        Ok(())
                    })?;
                    RetainedPlan::Parsed(Box::new(plan))
                }
                Err(PlanReadError::Invalid(_)) => RetainedPlan::Unavailable(t!("artifact.reader.plan_unavailable")),
                Err(refusal) => return Err(refusal.into_error()),
            },
        )
    }

    fn qualify(captures: &[&EvidenceCapture], check: &dyn Fn() -> Result<()>) -> Result<Self::Qualified> {
        telemetry::qualify_operational_windows(captures, check)
    }
    fn workload(
        captures: &[&EvidenceCapture],
        window: &PublishedResourceWindow,
        pipeline: &Pipeline,
        roster: &Roster,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<Self::Analysis> {
        analyze_window_with_in(captures, window, pipeline, roster, check)
    }
    fn telemetry(
        captures: &[&EvidenceCapture],
        qualified: Self::Qualified,
        roster: &Roster,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<Option<Self::Telemetry>> {
        telemetry::project(captures, qualified, roster, &BuiltinWarehouseProjection, check)
    }
    fn prepare_window(report: &mut WindowReport<Self>) {
        crate::prepare_window_report_for_reader(report);
    }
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
