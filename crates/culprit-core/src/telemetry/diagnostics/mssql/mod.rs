//! SQL Server diagnostic state, recovery proof, and report input checks.
use super::*;
use culprit_protocol::{PageInvestigation, PagePrerequisite};
mod participants;
pub use participants::ReportActivityEvidence;

impl From<PageInvestigation> for RecipeSelector {
    fn from(investigation: PageInvestigation) -> Self {
        let recipe = match investigation {
            PageInvestigation::Wait => MssqlFocusedRecipeKind::PageWait,
            PageInvestigation::Tasks => MssqlFocusedRecipeKind::PageWaitTasks,
            PageInvestigation::Writers => MssqlFocusedRecipeKind::PageWaitWriters,
            PageInvestigation::Holders => MssqlFocusedRecipeKind::PageTaskHolders,
        };
        Self::Focused(FocusedRecipeKind::Mssql(recipe))
    }
}

impl DiagnosticEpisode {
    pub fn native_primary_questions(&self) -> [Option<RecipeSelector>; 2] {
        match &self.signal {
            DiagnosticSignal::PageTaskWait { .. } => [Some(PageInvestigation::Holders.into()), None],
            DiagnosticSignal::RequestMemory { .. } => {
                [Some(RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::RequestMemory))), None]
            }
            DiagnosticSignal::CompilationAdmission { .. } => [
                Some(RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::CompilationAdmission))),
                None,
            ],
            DiagnosticSignal::PageWait { .. } if matches!(self.report, Some(DiagnosticReport::PageWait { .. })) => {
                [Some(PageInvestigation::Writers.into()), Some(PageInvestigation::Wait.into())]
            }
            DiagnosticSignal::PageWait { .. } => [Some(PageInvestigation::Wait.into()), None],
            _ => [None, None],
        }
    }
}

impl CollectionSelection {
    pub fn page_prerequisite(&self) -> Option<super::PageSelectionPrerequisite<'_>> {
        use crate::facts::{EngineFact, MssqlFact};
        let Self::Snapshot { target: Some(target), .. } = self else { return None };
        Some(match target.as_ref() {
            EngineFact::Mssql(MssqlFact::PageWaitTasksSelection { activity, original_context, original_requests }) => {
                PagePrerequisite::Tasks { activity, context: original_context, requests: original_requests }
            }
            EngineFact::Mssql(MssqlFact::PageWaitWritersSelection(focus)) => PagePrerequisite::Writers(focus),
            EngineFact::Mssql(MssqlFact::PageTaskHoldersSelection(focus)) => PagePrerequisite::Holders(focus),
            _ => return None,
        })
    }
}

impl DiagnosticFocus {
    pub fn page_prerequisite(&self) -> Option<super::PageFocusPrerequisite<'_>> {
        let Self::Mssql(focus) = self else { return None };
        Some(match focus {
            MssqlDiagnosticFocus::PageWaitWriters { focus } => PagePrerequisite::Writers(focus),
            MssqlDiagnosticFocus::PageTaskHolders { focus } => PagePrerequisite::Holders(focus),
            MssqlDiagnosticFocus::PageWaitTasks { focus, original_context, original_requests } => {
                PagePrerequisite::Tasks { activity: focus, context: original_context, requests: original_requests }
            }
            _ => return None,
        })
    }
}

impl ActivityFrameEvidence<'_> {
    pub fn supports_page_task_population(&self, source: &CollectionDescription) -> bool {
        self.context().has_qualified_local_owner()
            && self.native().database_writable.is_some()
            && self.native().scope == culprit_model::MeasurementScope::Database
            && source.target.database().is_some()
            && source.target.engine() == crate::engine_ids::MSSQL
            && source.source == crate::source_id::SESSIONS
    }
}

impl ActivityRequestFocus {
    /// The recovered population must match the complete original activity frame and the admitted trigger.
    pub fn verify_page_population_frame(
        &self,
        source: &CollectionDescription,
        frame: &ActivityFrameEvidence<'_>,
        context: &NativeReadContext,
        requests: &[ActivityRequestSelector],
        intent: &DiagnosticInvestigationIntent,
    ) -> Result<()> {
        if !matches!(source.observation, SourceObservation::Activity { header: None, scope: None, .. })
            || frame.context() != *context
            || frame.page_wait_task_requests()?.as_slice() != requests
            || !frame.row(&self.original.key).is_some_and(|row| {
                row.reference.is_some_and(|reference| intent.focus.matches_parent(source, row.observation, reference))
            })
        {
            return Err(crate::locate_error!(
                DeliveryProblem::Integrity.error(),
                "delivery.diagnostic_mssql.population.original_frame_matches"
            ));
        }
        Ok(())
    }
}

pub(super) fn is_mssql_engine(engine: crate::EngineId) -> bool {
    engine == crate::engine_ids::MSSQL
}

pub(super) fn focused_participant_gone_matches_source(
    episode: &DiagnosticEpisode,
    source: &CollectionDescription,
    parent: &DiagnosticEvidenceRef,
) -> bool {
    match &source.observation {
        SourceObservation::Snapshot {
            header: None,
            scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::FocusedPageWaitScope { result, .. })),
            ..
        } => {
            result.is_valid()
                && ObservationBounds::new(&episode.last_seen_at, &result.observed_until).is_some()
                && result.source == FocusSourceState::Matched
                && result.request == PageWaitRequestState::Missing
                && result.wait == PageWaitRelation::Unqualified
                && &result.focus.participant().parent == parent
                && episode.matches_page_wait_focus(&result.focus)
        }
        _ => false,
    }
}

pub(super) fn focused_participant_gone_matches_intent(
    episode: &DiagnosticEpisode,
    source: &CollectionDescription,
    parent: &DiagnosticEvidenceRef,
) -> bool {
    matches!(
        &source.observation,
        SourceObservation::Snapshot {
            header: None,
            scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::FocusedPageWaitScope { result, .. })),
            ..
        } if result.source == FocusSourceState::Matched
            && result.request == PageWaitRequestState::Missing
            && result.wait == PageWaitRelation::Unqualified
            && ObservationBounds::new(&episode.last_seen_at, &result.observed_until).is_some()
            && result.focus.participant().parent == *parent
    )
}

pub(super) fn compilation_admission_matches_input<'a>(
    report: &CompilationAdmissionReport,
    source: &CollectionDescription,
    rows: impl IntoIterator<Item = (&'a DiagnosticEvidenceRef, &'a crate::Observation)>,
) -> bool {
    let SourceObservation::Snapshot {
        header: None,
        scope:
            Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::FocusedCompilationAdmissionScope {
                result, ..
            })),
        ..
    } = &source.observation
    else {
        return false;
    };
    let rows = rows.into_iter().take(MAX_FOCUSED_COMPILER_GATEWAYS + 2).collect::<Vec<_>>();
    let mut references = BTreeSet::new();
    report.is_valid()
        && rows.len() == report.gateways.len() + 1
        && result.matches_observations(rows.iter().map(|(_, row)| *row))
        && rows.iter().all(|(reference, row)| {
            reference.key().is_ok_and(|key| references.insert(key))
                && if matches!(
                    row.body,
                    crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                        crate::facts::MssqlFact::CompilerWaiter(_)
                    ))
                ) {
                    *reference == &report.observation
                } else {
                    report.gateways.contains(reference)
                }
        })
}

pub(super) fn report_matches_mssql_observation(
    report: &DiagnosticReport,
    episode: &DiagnosticEpisode,
    source: &CollectionDescription,
    row: &ExportedRecord,
) -> Option<bool> {
    match (report, &source.observation, &row.record) {
        (
            DiagnosticReport::PageWaitWriters { page, candidates, .. },
            SourceObservation::Snapshot {
                header: None,
                scope:
                    Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageWaitWritersScope { focus, .. })),
                ..
            },
            TelemetryRecord::Operational(crate::Observation {
                body:
                    crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                        crate::facts::MssqlFact::PageWaitWriters(point),
                    )),
                ..
            }),
        ) => Some(
            episode.matches_page_wait_writer_focus(focus)
                && page.as_ref() == &focus.page
                && candidates.iter().eq(focus.candidates.iter().map(|candidate| &candidate.parent))
                && NativeReadContext::from_snapshot(source)
                    .is_ok_and(|context| focus.accepts_observation(&context, point)),
        ),
        (
            DiagnosticReport::PageTaskHolders { page, parent, .. },
            SourceObservation::Snapshot {
                header: None,
                scope:
                    Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageTaskHoldersScope { focus, .. })),
                ..
            },
            TelemetryRecord::Operational(crate::Observation {
                body:
                    crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                        crate::facts::MssqlFact::PageTaskHolders(point),
                    )),
                ..
            }),
        ) => Some(
            episode.matches_page_task_holder_focus(focus)
                && page.as_ref() == &focus.page
                && parent.as_ref() == &focus.participant.parent
                && NativeReadContext::from_snapshot(source)
                    .is_ok_and(|context| focus.accepts_observation(&context, point)),
        ),
        (
            DiagnosticReport::CompilationAdmission { .. },
            SourceObservation::Snapshot {
                header: None,
                scope:
                    Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::FocusedCompilationAdmissionScope {
                        result,
                        ..
                    })),
                ..
            },
            TelemetryRecord::Operational(observation),
        ) => Some(
            matches!(
                observation.body,
                crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                    crate::facts::MssqlFact::CompilerWaiter(_)
                ))
            ) && episode.matches_compilation_admission_focus(&result.focus)
                && result.focus.matches_capture_scope(source)
                && result.accepts_observation(observation),
        ),
        (
            DiagnosticReport::PageWait { .. },
            SourceObservation::Snapshot {
                header: None,
                scope:
                    Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::FocusedPageWaitScope { result, .. })),
                ..
            },
            TelemetryRecord::Operational(crate::Observation {
                body:
                    crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageWait(page))),
                ..
            }),
        ) => Some(
            episode.matches_page_wait_focus(&result.focus)
                && result.focus.matches_capture_scope(source)
                && result.accepts_observation(page),
        ),
        (
            DiagnosticReport::RequestMemory { .. },
            SourceObservation::Snapshot {
                header: None,
                scope:
                    Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::FocusedRequestMemoryScope { result })),
                ..
            },
            TelemetryRecord::Operational(crate::Observation {
                body:
                    crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                        crate::facts::MssqlFact::ExecutionGrant(grant),
                    )),
                ..
            }),
        ) => Some(
            episode.matches_request_memory_focus(&result.focus)
                && result.focus.matches_capture_scope(source)
                && result.is_subject(grant),
        ),
        _ => None,
    }
}

pub(super) fn report_matches_writer_input<'a>(
    report: &DiagnosticReport,
    source: &CollectionDescription,
    rows: impl IntoIterator<Item = (&'a DiagnosticEvidenceRef, &'a crate::Observation)>,
) -> bool {
    let DiagnosticReport::PageWaitWriters { observation, page, candidates, .. } = report else { return false };
    let SourceObservation::Snapshot {
        snapshot,
        header: None,
        scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageWaitWritersScope { focus, .. })),
    } = &source.observation
    else {
        return false;
    };
    let Ok(context) = NativeReadContext::from_snapshot(source) else { return false };
    let mut rows = rows.into_iter();
    let Some((reference, row)) = rows.next() else { return false };
    report.is_valid()
        && source.observation.covers_request()
        && snapshot.records == 1
        && rows.next().is_none()
        && reference == observation
        && page.as_ref() == &focus.page
        && candidates.iter().eq(focus.candidates.iter().map(|candidate| &candidate.parent))
        && matches!(&row.body, crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageWaitWriters(point))) if focus.accepts_observation(&context, point))
}

pub(super) fn report_matches_task_holder_input<'a>(
    report: &DiagnosticReport,
    source: &CollectionDescription,
    rows: impl IntoIterator<Item = (&'a DiagnosticEvidenceRef, &'a crate::Observation)>,
) -> bool {
    let DiagnosticReport::PageTaskHolders { observation, page, parent } = report else { return false };
    let SourceObservation::Snapshot {
        snapshot,
        header: None,
        scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageTaskHoldersScope { focus, .. })),
    } = &source.observation
    else {
        return false;
    };
    let Ok(context) = NativeReadContext::from_snapshot(source) else { return false };
    let mut rows = rows.into_iter();
    let Some((reference, row)) = rows.next() else { return false };
    report.is_valid()
        && source.observation.covers_request()
        && snapshot.records == 1
        && rows.next().is_none()
        && reference == observation
        && page.as_ref() == &focus.page
        && parent.as_ref() == &focus.participant.parent
        && matches!(&row.body, crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageTaskHolders(point))) if focus.accepts_observation(&context, point))
}
