//! Native binding of archive replay. No reader, transport or credentials enter these projections.
use super::telemetry::{self, RecordedWindows};
use super::{BuiltinWarehouseProjection, BuiltinWarehouseReplies};
use crate::{
    CollectedQueryWindowAnalysis, DerivedChange, DerivedFinding, DerivedIncident, WindowPublishedAnalysis,
    WindowTelemetry,
    analysis::{Pipeline, views::incident_history::published_links},
    evidence::EvidenceCapture,
    retained_synthesis::{ChecksSynthesizer, collected_evidence::analyze_window_with_in, incident_history},
    telemetry::{
        CollectionDescription, NativeRange, TelemetryCollection, TelemetryRecord, publication::PublishedRevision,
    },
};
use culprit_checks::views::incident_history::{matches_recorded_entry, recorded};
use culprit_evidence::{
    analytical::ranked_answers::AnalysisRules,
    reader_contract::archive::{ArchiveDomain, ArchiveSource, ArchivedRow, RetainedPlan, WindowReport},
};
use culprit_model::{Engine, EngineId, Result, Roster, error_detail::DeliveryProblem, i18n::Message, t};
use culprit_portable_roster::BuiltinPlan as Plan;
use culprit_protocol::WarehouseAnalysisLimitations;
use culprit_protocol::{
    DefinitionReference, DiagnosticAncestryReference, DiagnosticEvidenceRef, PublishedResourceWindow,
    derived_diagnosis::DerivedDiagnosisDescription,
    reports::incident_history_report::{IncidentHistoryEntry, IncidentHistoryProvenance, IncidentHistoryReport},
};

impl ArchiveSource for CollectionDescription {
    type Collection = TelemetryCollection;
    fn collection(&self) -> TelemetryCollection {
        self.observation.collection()
    }
    fn companion_primary(&self) -> Option<culprit_protocol::WarehousePrimary> {
        if self
            .observation
            .maintenance_progress_result()
            .is_some_and(|(header, _)| header.dataset == crate::telemetry::SnapshotDataset::MaintenanceProgress)
        {
            return Some(culprit_protocol::WarehousePrimary::MaintenanceProgress);
        }
        crate::retained_synthesis::collected_evidence::captures_of(&self.target.engine()).companion_primary(self)
    }
}

impl ArchiveDomain for NativeRange {
    type Collection = TelemetryCollection;
    type Incident = DerivedIncident;
    type Finding = DerivedFinding;
    type Change = DerivedChange;
    type Publication = WindowPublishedAnalysis;
    type Analysis = CollectedQueryWindowAnalysis;
    type Limitation = WarehouseAnalysisLimitations;
    type Telemetry = WindowTelemetry;
    type Plan = Plan;
    type Replies = BuiltinWarehouseReplies;
    type Pipeline = Pipeline;
    type Qualified = RecordedWindows;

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

    fn bind_revision(
        source: &CollectionDescription,
        original: &DiagnosticEvidenceRef,
        copy: &PublishedRevision,
        entry: &IncidentHistoryEntry,
        description: &DerivedDiagnosisDescription,
    ) -> Result<()> {
        let is_in_capture = original.row_ordinal < incident_history::qualified_header(source)?.records;
        let links = published_links(copy);
        if !is_in_capture || !matches_recorded_entry(copy, original, links, entry, description)? {
            return Err(DeliveryProblem::Integrity.error());
        }
        Ok(())
    }

    fn current_rules() -> AnalysisRules {
        ChecksSynthesizer::builtin_rules()
    }

    fn ancestry(copy: &PublishedRevision) -> Result<Vec<DiagnosticAncestryReference<'_>>> {
        copy.referenced_evidence()
    }

    fn only_in_its_log(engine: &EngineId) -> Option<Message> {
        crate::own_policies(engine).only_in_its_log.map(|says| says())
    }

    fn history<'a>(
        entries: impl ExactSizeIterator<Item = &'a IncidentHistoryEntry>,
        provenance: IncidentHistoryProvenance,
        complete: bool,
    ) -> Result<IncidentHistoryReport> {
        recorded(entries, provenance, complete)
    }

    fn definitions(row: &TelemetryRecord) -> impl Iterator<Item = DefinitionReference<'_>> {
        row.definition_payloads()
    }

    fn retained_plan(text: &str, owner: Engine, roster: &Roster) -> Result<RetainedPlan<Plan>> {
        let scope = crate::analysis::plan_presentation::scope(roster);
        let Some(mut plan) = scope.read_retained(text, &owner.id(), |_, _| {})? else {
            return Ok(RetainedPlan::Unavailable(t!("artifact.reader.plan_unavailable")));
        };
        plan.edit_portable(|plan| {
            plan.raw = None;
            plan.facts.constants_redacted = true;
            Ok(())
        })?;
        Ok(RetainedPlan::Parsed(Box::new(plan)))
    }

    fn tells_of(source: &CollectionDescription) -> bool {
        telemetry::tells_of(source, &BuiltinWarehouseProjection)
    }

    fn qualify(captures: &[&EvidenceCapture], check: &dyn Fn() -> Result<()>) -> Result<Self::Qualified> {
        telemetry::recorded_windows(captures, check)
    }
    fn workload(
        captures: &[&EvidenceCapture],
        window: &PublishedResourceWindow,
        superseded: Vec<culprit_protocol::CollectedWindowSupersession>,
        pipeline: &Pipeline,
        roster: &Roster,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<Self::Analysis> {
        let mut analysis = analyze_window_with_in(captures, window, pipeline, roster, check)?;
        analysis.superseded.extend(superseded);
        Ok(analysis)
    }
    fn telemetry(
        captures: &[&EvidenceCapture],
        qualified: Self::Qualified,
        roster: &Roster,
        gaps: &mut Vec<culprit_protocol::WarehouseWindowGap>,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<Option<Self::Telemetry>> {
        telemetry::project(captures, qualified, roster, &BuiltinWarehouseProjection, gaps, check)
    }
    fn prepare_window(report: &mut WindowReport<Self>) {
        crate::prepare_window_report_for_reader(report);
    }

    fn defer_window_plans(report: &mut WindowReport<Self>) {
        if let culprit_protocol::WindowWorkload::Evaluated { analysis } = &mut report.workload {
            analysis.defer_referenced_plans();
        }
    }
}
