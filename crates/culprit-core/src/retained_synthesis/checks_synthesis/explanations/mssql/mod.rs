use super::{
    DefinitionPayload, DerivedIncidentQuery, DiagnosticEpisode, DiagnosticReport, DiagnosticSignal, EngineFact,
    Explanation, IncidentHistoryEvidence, LocalSnapshotReport, ObservationBody, OriginalProjection, ResolvedEngine,
    Result, RetainedAccess, Roster, SnapshotDataset, TelemetryRecord, causal_actors, invalid, native_rows, push_unique,
    resolve, source,
};
use crate::LocalCaptureAnalysisKind as Kind;
use crate::evidence::NativeProjection;
use crate::local_capture_analysis::MssqlCaptureAnalysis;
use crate::local_capture_analysis::MssqlSnapshotReport;
use crate::retained_synthesis::checks_synthesis::{incidents, queries};
use crate::telemetry::MssqlDataset;
use crate::telemetry::{
    ActivityClient, CollectionDescription, CompilerAdmissionSnapshot, ExecutionGrantState, ExportedRecord,
    MappedPageTarget, PageTaskHolderRelation, PageWaitObservation, PageWaitRelation, PageWaitRequestState,
    PageWaitTargetKind, PageWriterRelation, SourceObservation, page_wait_fits_source,
};
use crate::{EngineAccess, Observation, TaskSpaceExplanation, TaskSpaceReport};
use crate::{key, t};
use culprit_model::locate_error;
use culprit_protocol::DiagnosticEvidenceRef;
pub(super) mod agent_steps;

pub fn request_memory(
    original: &dyn OriginalProjection<NativeProjection>,
    position: usize,
    owner: ResolvedEngine,
    roster: &Roster,
) -> Result<Explanation> {
    let read = native_rows(original)?;
    let TelemetryRecord::Operational(point) = &original.records()[position].row().record else {
        return Err(locate_error!(invalid()));
    };
    let LocalSnapshotReport::Mssql(MssqlSnapshotReport::RequestMemory(report)) =
        crate::retained_synthesis::operational_reports::explain_in(
            Kind::Mssql(MssqlCaptureAnalysis::RequestMemory),
            &read,
            owner,
            roster,
            &Default::default(),
        )?
    else {
        return Err(locate_error!(invalid()));
    };
    let mut explanation = report
        .entries
        .iter()
        .find(|entry| entry.observation_key == point.key)
        .map(|entry| Explanation::words(&entry.explanation, &entry.investigation, &entry.verify))
        .unwrap_or_default();
    explanation.limitations = report.limitations.clone();
    let peers = report
        .admission_resources
        .iter()
        .filter(|resource| resource.participants.iter().any(|entry| entry.observation_key == point.key))
        .flat_map(|resource| &resource.participants)
        .filter(|entry| entry.observation_key != point.key)
        .collect::<Vec<_>>();
    for (candidate_position, row) in original.records().iter().enumerate() {
        let TelemetryRecord::Operational(candidate) = &row.row().record else { continue };
        let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::ExecutionGrant(
            grant,
        ))) = &candidate.body
        else {
            continue;
        };
        if grant.state != ExecutionGrantState::Granted
            || !peers.iter().any(|peer| peer.observation_key == candidate.key)
        {
            continue;
        }
        let Some(entry) = report.entries.iter().find(|entry| entry.observation_key == candidate.key) else { continue };
        let Some(request) =
            grant.request.as_ref().filter(|request| entry.qualified_request.as_ref() == Some(&request.key))
        else {
            continue;
        };
        let evidence = original.reference(candidate_position)?;
        if let Some(contributor) =
            super::super::causal_actors::reservation(original, candidate_position, entry, request)?
        {
            explanation.culprits.push(contributor);
        }
        explanation.candidates.push(queries::from_qualified_request(request, evidence));
    }
    explanation.candidates = super::super::incidents::distinct(explanation.candidates)?;
    explanation.culprits = super::super::incidents::distinct(explanation.culprits)?;
    Ok(explanation)
}

pub fn compilation(original: &dyn OriginalProjection<NativeProjection>, position: usize) -> Result<Explanation> {
    let read = native_rows(original)?;
    let point = match &original.records()[position].row().record {
        TelemetryRecord::Operational(point) => point,
        _ => return Err(locate_error!(invalid())),
    };
    let context = read.context()?;
    let outcome = source(&read, &point.source)?;
    let report = culprit_core::analysis::compiler_admission::explain(
        &CompilerAdmissionSnapshot {
            source: point.source.to_string(),
            context: Some(context),
            observations: read.observations.clone(),
        },
        Some(&outcome),
    )?;
    let mut explanation = report
        .waiters
        .iter()
        .find(|entry| entry.observation_key == point.key)
        .map(|entry| Explanation::words(&entry.explanation, &entry.investigation, &entry.verify))
        .unwrap_or_default();
    explanation.limitations = report.limitations;
    Ok(explanation)
}

pub(super) fn page(
    original: &dyn OriginalProjection<NativeProjection>,
    position: usize,
    owner: ResolvedEngine,
) -> Result<Explanation> {
    let read = native_rows(original)?;
    let point = match &original.records()[position].row().record {
        TelemetryRecord::Operational(point) => point,
        _ => return Err(locate_error!(invalid())),
    };
    let rows = read
        .observations
        .iter()
        .map(|row| match &row.body {
            crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageWait(
                page,
            ))) => Ok(page.as_ref()),
            _ => Err(locate_error!(invalid())),
        })
        .collect::<Result<Vec<_>>>()?;
    let outcome = source(&read, &point.source)?;
    let report =
        culprit_core::analysis::page_waits::explain(&rows, Some(&outcome), None, EngineAccess::admitted(owner))?;
    let mut explanation = report
        .entries
        .iter()
        .find(|entry| entry.observation_key == point.key)
        .map(|entry| Explanation::words(&entry.explanation, &entry.investigation, &entry.verify))
        .unwrap_or_default();
    explanation.limitations = report.limitations;
    Ok(explanation)
}

pub fn writers(
    original: &dyn OriginalProjection<NativeProjection>,
    position: usize,
    owner: ResolvedEngine,
) -> Result<Explanation> {
    let SourceObservation::Snapshot {
        header: None,
        scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageWaitWritersScope { focus, .. })),
        ..
    } = &original.source().observation
    else {
        return Err(locate_error!(invalid()));
    };
    let read = native_rows(original)?;
    let context = read.context()?;
    let point = match &original.records()[position].row().record {
        TelemetryRecord::Operational(point) => point,
        _ => return Err(locate_error!(invalid())),
    };
    let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageWaitWriters(
        observation,
    ))) = &point.body
    else {
        return Err(locate_error!(invalid()));
    };
    let outcome = source(&read, &point.source)?;
    let report =
        culprit_core::analysis::page_waits::explain_writers(focus, &context, Some(observation), Some(&outcome), owner)?;
    let mut mechanisms = vec![report.summary.clone(), mapped_target_detail(&report.original_target)];
    for entry in report.entries.iter().take(8) {
        push_unique(&mut mechanisms, entry.explanation.clone());
    }
    let has_target_writer = report.entries.iter().any(|entry| entry.relation == PageWriterRelation::TargetObjectWrite);
    let mut actions = Vec::new();
    let mut verifies = Vec::new();
    for entry in report
        .entries
        .iter()
        .filter(|entry| !has_target_writer || entry.relation == PageWriterRelation::TargetObjectWrite)
        .take(8)
    {
        push_unique(&mut actions, entry.investigation.clone());
        push_unique(&mut verifies, entry.verify.clone());
    }
    let mut explanation = Explanation {
        mechanism: Some(mechanisms.join("\n\n")),
        action: (!actions.is_empty()).then(|| actions.join("\n\n")),
        verify: (!verifies.is_empty()).then(|| verifies.join("\n\n")),
        limitations: report.limitations.clone(),
        ..Default::default()
    };
    for entry in &report.entries {
        if let Some(sql) = &entry.sql {
            let request = observation
                .candidates
                .iter()
                .find(|candidate| candidate.parent == entry.parent)
                .and_then(|candidate| candidate.request.as_ref())
                .filter(|request| {
                    request.key == entry.request && request.statement_identity.as_ref() == Some(&entry.statement)
                })
                .ok_or_else(|| locate_error!(invalid()))?;
            let mut candidate = queries::from_qualified_request(request, original.reference(position)?);
            candidate.sql = sql.clone();
            explanation.candidates.push(candidate);
        }
    }
    explanation.candidates = super::super::incidents::distinct(explanation.candidates)?;
    Ok(explanation)
}

pub fn holders(original: &dyn OriginalProjection<NativeProjection>, position: usize) -> Result<Explanation> {
    let SourceObservation::Snapshot {
        header: None,
        scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageTaskHoldersScope { focus, .. })),
        ..
    } = &original.source().observation
    else {
        return Err(locate_error!(invalid()));
    };
    let read = native_rows(original)?;
    let context = read.context()?;
    let point = match &original.records()[position].row().record {
        TelemetryRecord::Operational(point) => point,
        _ => return Err(locate_error!(invalid())),
    };
    let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageTaskHolders(
        observation,
    ))) = &point.body
    else {
        return Err(locate_error!(invalid()));
    };
    let outcome = source(&read, &point.source)?;
    let report =
        culprit_core::analysis::page_waits::explain_task_holders(focus, &context, Some(observation), Some(&outcome))?;
    let mut mechanisms = vec![report.summary.clone(), mapped_target_detail(&focus.target)];
    for entry in &report.entries {
        push_unique(&mut mechanisms, entry.explanation.clone());
    }
    let is_qualified = |entry: &crate::page_wait_report::PageTaskHolderExplanation| {
        entry.request_state == PageWaitRequestState::SameStatement
            && entry.wait_state == PageWaitRelation::OriginalObserved
            && entry.relation == PageTaskHolderRelation::QualifiedRequest
    };
    let has_qualified = report.entries.iter().any(&is_qualified);
    let mut actions = Vec::new();
    let mut verifies = Vec::new();
    for entry in report.entries.iter().filter(|entry| !has_qualified || is_qualified(entry)) {
        push_unique(&mut actions, entry.investigation.clone());
        push_unique(&mut verifies, entry.verify.clone());
    }
    let mut explanation = Explanation {
        mechanism: Some(mechanisms.join("\n\n")),
        action: (!actions.is_empty()).then(|| actions.join("\n\n")),
        verify: (!verifies.is_empty()).then(|| verifies.join("\n\n")),
        limitations: report.limitations.clone(),
        ..Default::default()
    };
    for entry in &report.entries {
        if let Some(holder) = super::super::causal_actors::holder(original, position, &report, entry)? {
            explanation.culprits.push(holder);
        }
        if let (Some(actor), Some(statement), Some(sql)) = (&entry.request, &entry.statement_identity, &entry.statement)
        {
            let point = match entry.bound {
                crate::page_wait_report::PageTaskHolderBound::Before => &observation.before,
                crate::page_wait_report::PageTaskHolderBound::After => &observation.after,
            };
            let request = point
                .holder
                .request
                .as_ref()
                .filter(|request| &request.key == actor && request.statement_identity.as_ref() == Some(statement))
                .ok_or_else(|| locate_error!(invalid()))?;
            let mut candidate = queries::from_qualified_request(request, original.reference(position)?);
            candidate.sql = sql.clone();
            explanation.candidates.push(candidate);
        }
    }
    explanation.candidates = super::super::incidents::distinct(explanation.candidates)?;
    explanation.culprits = super::super::incidents::distinct(explanation.culprits)?;
    Ok(explanation)
}

fn mapped_target_detail(target: &MappedPageTarget) -> String {
    let kind = match target.kind {
        PageWaitTargetKind::IndexLeaf => key!("view.page_waits.kind.leaf"),
        PageWaitTargetKind::IndexBranch => key!("view.page_waits.kind.branch"),
        PageWaitTargetKind::HeapData => key!("view.page_waits.kind.heap"),
        PageWaitTargetKind::Pfs => key!("view.page_waits.kind.pfs"),
        PageWaitTargetKind::Gam => key!("view.page_waits.kind.gam"),
        PageWaitTargetKind::Sgam => key!("view.page_waits.kind.sgam"),
        PageWaitTargetKind::Iam => key!("view.page_waits.kind.iam"),
        PageWaitTargetKind::Unclassified => key!("view.page_waits.kind.unclassified"),
    };
    let kind_text = crate::i18n::t(kind, &[]);
    match &target.object {
        Some(object) => {
            let object_text = match &object.index_name {
                Some(index) => t!(
                    "view.page_waits.target.index",
                    schema = object.schema.as_str(),
                    object = object.name.as_str(),
                    index = index.as_str()
                ),
                None => {
                    t!("view.page_waits.target.object", schema = object.schema.as_str(), object = object.name.as_str())
                }
            };
            format!("{kind_text} {object_text}")
        }
        None => kind_text,
    }
}

pub(super) fn memory_failure_observation(
    original: &dyn OriginalProjection<NativeProjection>,
    position: usize,
) -> Result<Explanation> {
    let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlOutOfMemory(
        failure,
    ))) = &match &original.records().get(position).ok_or_else(|| locate_error!(invalid()))?.row().record {
        TelemetryRecord::Operational(point) => point,
        _ => return Err(locate_error!(invalid())),
    }
    .body
    else {
        return Err(locate_error!(invalid()));
    };
    let report = crate::retained_synthesis::collected_resources::memory_failures_from_original(original)?;
    let Some(entry) = report.entries.iter().find(|entry| entry.position == failure.position) else {
        return Ok(Explanation::default());
    };
    let mut explanation = Explanation::words(&entry.explanation, &entry.investigation, &entry.verify);
    explanation.victim_summary = Some(entry.title.clone());
    explanation.limitations = report.limitations;
    Ok(explanation)
}

pub(super) fn task_space_observation(
    original: &dyn OriginalProjection<NativeProjection>,
    position: usize,
    access: RetainedAccess<'_>,
) -> Result<Explanation> {
    let report = task_space_report(original, access)?;
    let point = match &original.records().get(position).ok_or_else(|| locate_error!(invalid()))?.row().record {
        TelemetryRecord::Operational(point) => point,
        _ => return Err(locate_error!(invalid())),
    };
    let Some(entry) = report.entries.iter().find(|entry| entry.observation_key == point.key) else {
        return Ok(Explanation::default());
    };
    let mut explanation = Explanation::words(&entry.explanation, &entry.investigation, &entry.verify);
    explanation.limitations = report.limitations.clone();
    if let Some(request) = task_space_request(original, position, entry)? {
        explanation.candidates.push(request);
    }
    Ok(explanation)
}

pub(super) fn task_space_report(
    original: &dyn OriginalProjection<NativeProjection>,
    access: RetainedAccess<'_>,
) -> Result<Box<TaskSpaceReport>> {
    let read = native_rows(original)?;
    let LocalSnapshotReport::Mssql(MssqlSnapshotReport::TaskSpace(report)) =
        crate::retained_synthesis::operational_reports::explain_in(
            Kind::Mssql(MssqlCaptureAnalysis::TaskSpace),
            &read,
            access.owner(),
            access.roster(),
            &Default::default(),
        )?
    else {
        return Err(locate_error!(invalid()));
    };
    Ok(report)
}

pub(super) fn task_space_request(
    original: &dyn OriginalProjection<NativeProjection>,
    position: usize,
    entry: &TaskSpaceExplanation,
) -> Result<Option<DerivedIncidentQuery>> {
    let Some(qualified) = &entry.current_request else { return Ok(None) };
    let Some(TelemetryRecord::Operational(crate::Observation {
        body: crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::TaskSpace(task))),
        ..
    })) = original.records().get(position).map(|row| &row.row().record)
    else {
        return Err(locate_error!(invalid()));
    };
    let request = task
        .request
        .as_ref()
        .filter(|request| request.key == qualified.request)
        .ok_or_else(|| locate_error!(invalid()))?;
    let mut candidate = queries::from_qualified_request(request, original.reference(position)?);
    candidate.sql = qualified.statement.clone();
    Ok(Some(candidate))
}

struct DatasetObserver {
    accepts: fn(&crate::facts::MssqlFact) -> bool,
    explain: fn(&dyn OriginalProjection<NativeProjection>, usize, RetainedAccess<'_>) -> Result<Explanation>,
}

fn dataset_observer(dataset: MssqlDataset) -> Option<DatasetObserver> {
    match dataset {
        MssqlDataset::TaskSpace => Some(DatasetObserver {
            accepts: |value| matches!(value, crate::facts::MssqlFact::TaskSpace(_)),
            explain: task_space_observation,
        }),
        MssqlDataset::MemoryFailures => Some(DatasetObserver {
            accepts: |value| matches!(value, crate::facts::MssqlFact::MssqlOutOfMemory(_)),
            explain: |original, position, _| memory_failure_observation(original, position),
        }),
        _ => None,
    }
}

// The selected page is independently authenticated and remains distinct from the focused report body.

fn page_observation(row: &ExportedRecord) -> Option<&PageWaitObservation> {
    use crate::facts::{EngineFact, MssqlFact};
    match &row.record {
        TelemetryRecord::Operational(crate::Observation {
            body: crate::ObservationBody::Engine(EngineFact::Mssql(MssqlFact::PageWait(point))),
            ..
        }) => Some(point),
        _ => None,
    }
}

pub(crate) trait MssqlRetainedExplanation {
    fn focused_report(
        &self,
        report: &DiagnosticReport,
        original: &dyn OriginalProjection<NativeProjection>,
        position: usize,
        owner: ResolvedEngine,
        roster: &Roster,
    ) -> Result<Explanation>;
    fn failure_context(&self) -> Option<(u32, DefinitionPayload, Option<ActivityClient>)>;
}

impl MssqlRetainedExplanation for crate::facts::MssqlFact {
    fn focused_report(
        &self,
        report: &DiagnosticReport,
        original: &dyn OriginalProjection<NativeProjection>,
        position: usize,
        owner: ResolvedEngine,
        roster: &Roster,
    ) -> Result<Explanation> {
        use crate::facts::MssqlFact;
        match (self, report) {
            (MssqlFact::FocusedRequestMemoryScope { .. }, DiagnosticReport::RequestMemory { .. }) => {
                request_memory(original, position, owner, roster)
            }
            (MssqlFact::FocusedCompilationAdmissionScope { .. }, DiagnosticReport::CompilationAdmission { .. }) => {
                compilation(original, position)
            }
            (MssqlFact::FocusedPageWaitScope { .. }, DiagnosticReport::PageWait { .. }) => {
                page(original, position, owner)
            }
            (MssqlFact::PageWaitWritersScope { .. }, DiagnosticReport::PageWaitWriters { .. }) => {
                writers(original, position, owner)
            }
            (MssqlFact::PageTaskHoldersScope { .. }, DiagnosticReport::PageTaskHolders { .. }) => {
                holders(original, position)
            }
            _ => Err(locate_error!(invalid())),
        }
    }

    fn failure_context(&self) -> Option<(u32, DefinitionPayload, Option<ActivityClient>)> {
        Some(match self {
            crate::facts::MssqlFact::MssqlExtendedEvent(row) => {
                (row.position, row.statement.clone(), row.client.clone())
            }
            _ => return None,
        })
    }
}

impl DiagnosticEpisode {
    pub(in crate::retained_synthesis::checks_synthesis) fn contributes_original_page(
        &self,
        reference: &DiagnosticEvidenceRef,
        source: &CollectionDescription,
        row: &ExportedRecord,
        originals: &[&dyn OriginalProjection<NativeProjection>],
    ) -> Result<Option<bool>> {
        let scope = &self.scope;
        if let DiagnosticSignal::PageTaskWait { page, key, statement_identity, task, .. } = &self.signal
            && page.as_ref() == reference
        {
            return Ok(Some(
                source.target == scope.target
                    && source.partition == scope.partition
                    && page_observation(row).is_some_and(|point| {
                        crate::telemetry::page_wait_fits_source(point, source)
                            && &point.request.key == key
                            && point.statement_identity.as_ref() == Some(statement_identity)
                            && point.task_wait.as_ref() == Some(task.as_ref())
                    }),
            ));
        }
        if let Some(report) = &self.report
            && let DiagnosticReport::PageWaitWriters { page, .. } | DiagnosticReport::PageTaskHolders { page, .. } =
                report
            && page.as_ref() == reference
        {
            let Some((original, position)) = super::super::incidents::resolve(originals, report.evidence())? else {
                return Ok(Some(false));
            };
            let report_source = original.source();
            if !report.matches_observation(self, report_source, original.records()[position].row()) {
                return Ok(Some(false));
            }
            let Some(point) = page_observation(row) else { return Ok(Some(false)) };
            use crate::facts::{EngineFact, MssqlFact};
            let SourceObservation::Snapshot { scope: Some(EngineFact::Mssql(fact)), .. } = &report_source.observation
            else {
                return Ok(Some(false));
            };
            return Ok(Some(match fact {
                MssqlFact::PageWaitWritersScope { focus, .. } => focus.matches_page(source, point, reference),
                MssqlFact::PageTaskHoldersScope { focus, .. } => focus.matches_page(source, point, reference),
                _ => false,
            }));
        }
        Ok(None)
    }
}

impl SnapshotDataset {
    pub(super) fn explain_retained_observation(
        self,
        original: &dyn OriginalProjection<NativeProjection>,
        position: usize,
        access: RetainedAccess<'_>,
    ) -> Result<Explanation> {
        let Self::Mssql(dataset) = self else { return Ok(Explanation::default()) };
        match dataset_observer(dataset) {
            Some(observer) => (observer.explain)(original, position, access),
            None => Ok(Explanation::default()),
        }
    }

    pub(super) fn accepts_retained_observation(self, fact: Option<&EngineFact>) -> bool {
        let Self::Mssql(dataset) = self else { return true };
        dataset_observer(dataset)
            .is_none_or(|observer| matches!(fact, Some(EngineFact::Mssql(fact)) if (observer.accepts)(fact)))
    }
}

impl TelemetryRecord {
    pub(super) fn retained_cleanup_point(&self) -> Option<&crate::Observation> {
        match self {
            TelemetryRecord::Operational(point)
                if matches!(
                    point.body,
                    crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                        crate::facts::MssqlFact::MssqlCleanupHorizon(_)
                    ))
                ) =>
            {
                Some(point)
            }
            _ => None,
        }
    }

    pub(super) fn explain_retained_cleanup(
        original: &dyn OriginalProjection<NativeProjection>,
        position: usize,
    ) -> Result<Explanation> {
        let point = original
            .records()
            .get(position)
            .and_then(|row| row.row().record.retained_cleanup_point())
            .ok_or_else(|| locate_error!(invalid()))?;
        let report = crate::retained_synthesis::collected_resources::cleanup::from_original(original)?;
        let Some(entry) = report
            .entries
            .iter()
            .find(|entry| entry.reference.source == point.source && entry.reference.observation_key == point.key)
        else {
            return Ok(Explanation::default());
        };
        let mut explanation = Explanation::words(&entry.explanation, &entry.investigation, &entry.verify);
        for sibling in report.entries.iter().filter(|sibling| sibling.reference != entry.reference) {
            let sibling_position = original
                .records()
                .iter()
                .position(|row| {
                    matches!(
                        &row.row().record,
                        TelemetryRecord::Operational(candidate)
                            if candidate.source == sibling.reference.source
                                && candidate.key == sibling.reference.observation_key
                    )
                })
                .ok_or_else(|| locate_error!(invalid()))?;
            let reference = original.reference(sibling_position)?;
            explanation.merge_followup(Explanation::words(
                &sibling.explanation,
                &sibling.investigation,
                &sibling.verify,
            ));
            if !explanation.context_evidence.iter().any(|evidence| evidence.reference.as_ref() == Some(&reference)) {
                explanation.context_evidence.push(IncidentHistoryEvidence {
                    label: sibling.title.clone(),
                    capture: reference.capture_ref(),
                    reference: Some(reference),
                    availability: t!("view.incident_history.evidence.referenced"),
                });
            }
        }
        explanation.limitations = report.limitations;
        Ok(explanation)
    }
}

#[cfg(test)]
mod dataset_tests {
    use super::{
        ActivityClient, CollectionDescription, CompilerAdmissionSnapshot, DatasetObserver, DefinitionPayload,
        DerivedIncidentQuery, DiagnosticEpisode, DiagnosticEvidenceRef, DiagnosticReport, DiagnosticSignal,
        EngineAccess, EngineFact, ExecutionGrantState, Explanation, ExportedRecord, IncidentHistoryEvidence,
        LocalSnapshotReport, MappedPageTarget, MssqlCaptureAnalysis, MssqlDataset, MssqlRetainedExplanation,
        MssqlSnapshotReport, NativeProjection, Observation, ObservationBody, OriginalProjection,
        PageTaskHolderRelation, PageWaitObservation, PageWaitRelation, PageWaitRequestState, PageWaitTargetKind,
        PageWriterRelation, ResolvedEngine, Result, RetainedAccess, Roster, SnapshotDataset, SourceObservation,
        TaskSpaceExplanation, TaskSpaceReport, TelemetryRecord, causal_actors, compilation, dataset_observer, holders,
        incidents, invalid, key, locate_error, mapped_target_detail, memory_failure_observation, native_rows, page,
        page_observation, page_wait_fits_source, push_unique, queries, request_memory, resolve, source, t,
        task_space_observation, task_space_report, task_space_request, writers,
    };
    use crate::evidence::test_support;
    use crate::retained_synthesis::checks_synthesis::explanations;

    #[test]
    fn a_native_dataset_requires_its_own_observation_before_interpretation() {
        let (_, task) = test_support::task_space_evidence_cases().remove(0);
        let (_, memory) = test_support::memory_failure_evidence();
        let task = task[0].operational().unwrap().body.engine_fact();
        let memory = memory[0].operational().unwrap().body.engine_fact();
        let task_dataset = MssqlDataset::TaskSpace;
        let memory_dataset = MssqlDataset::MemoryFailures;
        assert!(SnapshotDataset::Mssql(task_dataset).accepts_retained_observation(task));
        assert!(SnapshotDataset::Mssql(memory_dataset).accepts_retained_observation(memory));
        assert!(!SnapshotDataset::Mssql(task_dataset).accepts_retained_observation(memory));
        assert!(!SnapshotDataset::Mssql(memory_dataset).accepts_retained_observation(task));
        assert!(!SnapshotDataset::Mssql(task_dataset).accepts_retained_observation(None));
    }
}
