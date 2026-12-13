use super::{
    DefinitionPayload, DerivedIncidentQuery, DiagnosticEpisode, DiagnosticReport, DiagnosticSignal, EngineFact,
    Explanation, IncidentHistoryEvidence, LocalSnapshotReport, OriginalProjection, ResolvedEngine, Result,
    RetainedAccess, Roster, TelemetryRecord, invalid, native_rows, push_unique, source,
};
use crate::LocalCaptureAnalysisKind as Kind;
use crate::evidence::NativeProjection;
use crate::local_capture_analysis::MssqlCaptureAnalysis;
use crate::local_capture_analysis::MssqlSnapshotReport;
use crate::retained_synthesis::checks_synthesis::queries;
use crate::telemetry::NativeDataset;
use crate::telemetry::{
    CollectionDescription, CompilerAdmissionSnapshot, ExportedRecord, PageWaitObservation, SourceObservation,
};
use culprit_model::engine_access::EngineAccess;
use culprit_model::key;
use culprit_model::locate_error;
use culprit_model::plan::ActivityClient;
use culprit_model::{
    i18n::{Message, ReportText},
    message,
};
use culprit_mssql::dataset::{DatasetRules, IncidentFamily};
use culprit_mssql::request_work::page_waits::MappedPageTarget;
use culprit_mssql::request_work::{
    memory::ExecutionGrantState,
    page_waits::{PageWaitRelation, PageWaitRequestState, holders::PageTaskHolderRelation},
};
use culprit_mssql_portable::reports::page_waits::PageWaitTargetKind;
use culprit_mssql_portable::reports::page_writers::PageWriterRelation;
use culprit_mssql_portable::reports::task_space::{TaskSpaceExplanation, TaskSpaceReport};
use culprit_protocol::DiagnosticEvidenceRef;
use culprit_protocol::synthesis_output_budget::incident_queries::deduplicate;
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
    explanation.add_limits(report.limitations.clone());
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
    deduplicate(&mut explanation.candidates)?;
    deduplicate(&mut explanation.culprits)?;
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
    explanation.add_limits(report.limitations);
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
    explanation.add_limits(report.limitations);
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
    let report = culprit_mssql::request_work::page_waits::report::writers::explain_writers(
        focus,
        &context,
        Some(observation),
        Some(&outcome),
        owner,
    )?;
    let mut mechanisms = vec![report.summary.message(), mapped_target_detail(&report.original_target)];
    for entry in report.entries.iter().take(8) {
        push_unique(&mut mechanisms, entry.explanation.message());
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
        push_unique(&mut actions, entry.investigation.message());
        push_unique(&mut verifies, entry.verify.message());
    }
    let mut explanation = Explanation {
        mechanism: Some(Message::sequence(mechanisms, "\n\n")),
        action: (!actions.is_empty()).then(|| Message::sequence(actions, "\n\n")),
        verify: (!verifies.is_empty()).then(|| Message::sequence(verifies, "\n\n")),
        limitations: report.limitations.iter().map(ReportText::message).collect(),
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
    deduplicate(&mut explanation.candidates)?;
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
    let report = culprit_mssql::request_work::page_waits::report::holders::explain_task_holders(
        focus,
        &context,
        Some(observation),
        Some(&outcome),
    )?;
    let mut mechanisms = vec![report.summary.message(), mapped_target_detail(&focus.target)];
    for entry in &report.entries {
        push_unique(&mut mechanisms, entry.explanation.message());
    }
    let is_qualified = |entry: &culprit_mssql::request_work::page_waits::report::holders::PageTaskHolderExplanation| {
        entry.request_state == PageWaitRequestState::SameStatement
            && entry.wait_state == PageWaitRelation::OriginalObserved
            && entry.relation == PageTaskHolderRelation::QualifiedRequest
    };
    let has_qualified = report.entries.iter().any(&is_qualified);
    let mut actions = Vec::new();
    let mut verifies = Vec::new();
    for entry in report.entries.iter().filter(|entry| !has_qualified || is_qualified(entry)) {
        push_unique(&mut actions, entry.investigation.message());
        push_unique(&mut verifies, entry.verify.message());
    }
    let mut explanation = Explanation {
        mechanism: Some(Message::sequence(mechanisms, "\n\n")),
        action: (!actions.is_empty()).then(|| Message::sequence(actions, "\n\n")),
        verify: (!verifies.is_empty()).then(|| Message::sequence(verifies, "\n\n")),
        limitations: report.limitations.iter().map(ReportText::message).collect(),
        ..Default::default()
    };
    for entry in &report.entries {
        if let Some(holder) = super::super::causal_actors::holder(original, position, &report, entry)? {
            explanation.culprits.push(holder);
        }
        if let (Some(actor), Some(statement), Some(sql)) = (&entry.request, &entry.statement_identity, &entry.statement)
        {
            let point = match entry.bound {
                culprit_mssql::request_work::page_waits::report::holders::PageTaskHolderBound::Before => {
                    &observation.before
                }
                culprit_mssql::request_work::page_waits::report::holders::PageTaskHolderBound::After => {
                    &observation.after
                }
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
    deduplicate(&mut explanation.candidates)?;
    deduplicate(&mut explanation.culprits)?;
    Ok(explanation)
}

fn mapped_target_detail(target: &MappedPageTarget) -> Message {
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
    let kind_text = Message::catalog(kind, &[]);
    match &target.object {
        Some(object) => {
            let object_text = match &object.index_name {
                Some(index) => message!(
                    "view.page_waits.target.index",
                    schema = object.schema.as_str(),
                    object = object.name.as_str(),
                    index = index.as_str()
                ),
                None => {
                    message!(
                        "view.page_waits.target.object",
                        schema = object.schema.as_str(),
                        object = object.name.as_str()
                    )
                }
            };
            Message::paragraph(vec![kind_text, object_text])
        }
        None => kind_text,
    }
}

/// The source owner selects a family. Bind only the locator carried by that family's native row.
pub(super) enum IncidentSample<'a> {
    TaskSpace(&'a str),
    MemoryFailure(u32),
    NoExplanation,
}

impl NativeDataset {
    pub(super) fn incident_sample(self, point: Option<&crate::Observation>) -> Result<IncidentSample<'_>> {
        use crate::facts::MssqlFact;
        let Some(family) = self.mssql().and_then(DatasetRules::incident_family) else {
            return Ok(IncidentSample::NoExplanation);
        };
        let point = point.ok_or_else(|| locate_error!(invalid()))?;
        let Some(EngineFact::Mssql(fact)) = point.body.engine_fact() else {
            return Err(locate_error!(invalid()));
        };
        match (family, fact) {
            (IncidentFamily::TaskSpace, MssqlFact::TaskSpace(_)) => Ok(IncidentSample::TaskSpace(&point.key)),
            (IncidentFamily::MemoryFailures, MssqlFact::MssqlOutOfMemory(failure)) => {
                Ok(IncidentSample::MemoryFailure(failure.position))
            }
            _ => Err(locate_error!(invalid())),
        }
    }
}

impl IncidentSample<'_> {
    pub(super) fn explain(
        self,
        original: &dyn OriginalProjection<NativeProjection>,
        position: usize,
        access: RetainedAccess<'_>,
    ) -> Result<Explanation> {
        match self {
            Self::TaskSpace(key) => task_space_observation(original, position, key, access),
            Self::MemoryFailure(failure) => memory_failure_observation(original, failure),
            Self::NoExplanation => Ok(Explanation::default()),
        }
    }
}

fn memory_failure_observation(
    original: &dyn OriginalProjection<NativeProjection>,
    failure_position: u32,
) -> Result<Explanation> {
    let report = crate::retained_synthesis::collected_resources::memory_failures_from_original(original)?;
    let Some(entry) = report.entries.iter().find(|entry| entry.position == failure_position) else {
        return Ok(Explanation::default());
    };
    let mut explanation = Explanation::words(&entry.explanation, &entry.investigation, &entry.verify);
    explanation.victim_summary = Some(entry.title.message());
    explanation.add_limits(report.limitations);
    Ok(explanation)
}

fn task_space_observation(
    original: &dyn OriginalProjection<NativeProjection>,
    position: usize,
    key: &str,
    access: RetainedAccess<'_>,
) -> Result<Explanation> {
    let report = task_space_report(original, access)?;
    let Some(entry) = report.entries.iter().find(|entry| entry.observation_key == key) else {
        return Ok(Explanation::default());
    };
    let mut explanation = Explanation::words(&entry.explanation, &entry.investigation, &entry.verify);
    explanation.add_limits(report.limitations.clone());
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
        originals: &super::IncidentReferences<'_>,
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
            let Some((original, position)) = originals.resolve(report.evidence())? else {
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
                    availability: message!("view.incident_history.evidence.referenced").into(),
                });
            }
        }
        explanation.add_limits(report.limitations);
        Ok(explanation)
    }
}

#[cfg(test)]
mod dataset_tests {
    use super::{IncidentSample, NativeDataset};
    use crate::test_support::captures;
    use culprit_mssql_portable::capture::MssqlDataset;

    #[test]
    fn a_native_dataset_requires_its_own_observation_before_interpretation() {
        let task = captures::task_row();
        let memory = captures::memory_row();
        let task = task.operational().unwrap();
        let memory = memory.operational().unwrap();
        let task_dataset = NativeDataset::Mssql(MssqlDataset::TaskSpace);
        let memory_dataset = NativeDataset::Mssql(MssqlDataset::MemoryFailures);
        assert!(
            matches!(task_dataset.incident_sample(Some(task)), Ok(IncidentSample::TaskSpace(key)) if key == task.key)
        );
        assert!(matches!(memory_dataset.incident_sample(Some(memory)), Ok(IncidentSample::MemoryFailure(_))));
        assert!(task_dataset.incident_sample(Some(memory)).is_err());
        assert!(memory_dataset.incident_sample(Some(task)).is_err());
        assert!(task_dataset.incident_sample(None).is_err());
        assert!(memory_dataset.incident_sample(None).is_err());
        assert!(matches!(
            NativeDataset::Mssql(MssqlDataset::WaitCounters).incident_sample(None),
            Ok(IncidentSample::NoExplanation)
        ));
    }
}
