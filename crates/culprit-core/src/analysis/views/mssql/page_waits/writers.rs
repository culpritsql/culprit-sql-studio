//! A writer list is an observed original roster with selected native access proof, never a latch-owner list.
use std::collections::BTreeSet;

use crate::{
    MaintenanceClassification, MaintenanceClassificationIssue, PageWaitWriterExplanation, PageWaitWriterReport,
    SourceOutcome, SourceState, maintenance::classify_maintenance_for_grammar, telemetry::*,
};
use culprit_model::{Result, locate_error, t};
use culprit_mssql::request_work::page_waits::report::{
    insert_hotspot::EndOfLeafInsert,
    writers::{self as owner_words, WriterWords},
};

struct ObservedWriter<'a> {
    original: &'a PageWaitWriterRequest,
    current: &'a PageWaitWriterCandidate,
    request: Option<&'a ActivityObservation>,
    request_state: PageWaitRequestState,
    relation: PageWriterRelation,
    maintenance: MaintenanceClassification,
}

impl<'a> ObservedWriter<'a> {
    fn admit(
        original: &'a PageWaitWriterRequest,
        current: &'a PageWaitWriterCandidate,
        engine: crate::ResolvedEngine,
        disqualified: &BTreeSet<NativeActivityIdentity>,
    ) -> Self {
        let request = current.request.as_ref().filter(|request| {
            request.has_session_generation_authority() && !disqualified.contains(&request.key.session)
        });
        let request_state = if current.request.is_some() && request.is_none() {
            PageWaitRequestState::Unverified
        } else {
            current.request_state
        };
        let relation = if request_state == PageWaitRequestState::SameStatement {
            current.relation
        } else {
            PageWriterRelation::Unavailable
        };
        let maintenance = request.map_or(
            MaintenanceClassification::Unresolved { reason: MaintenanceClassificationIssue::NoCurrentRequest },
            |request| classify_maintenance_for_grammar(engine.grammar(), request),
        );
        Self { original, current, request, request_state, relation, maintenance }
    }

    fn has_insert_target(&self) -> bool {
        self.relation == PageWriterRelation::TargetObjectWrite
            && self.request.is_some_and(|request| request.command.as_deref() == Some("INSERT"))
            && !matches!(self.maintenance, MaintenanceClassification::Maintenance { .. })
            && self.current.binding.as_ref().is_some_and(|proof| {
                !proof.accesses.is_empty()
                    && proof.accesses.iter().all(|access| access.operation == PageWriteOperation::Insert)
            })
    }
}

pub fn explain_writers(
    focus: &PageWaitWriterFocus,
    context: &NativeReadContext,
    observation: Option<&PageWaitWriterObservation>,
    source: Option<&SourceOutcome>,
    owner: crate::ResolvedEngine,
) -> Result<PageWaitWriterReport> {
    if !focus.is_valid()
        || !context.has_qualified_local_owner()
        || context.target != focus.waiter.participant().target
        || context.partition != focus.waiter.participant().partition
        || context.database_writable != focus.waiter.participant().database_writable
        || source.is_some_and(|source| {
            !matches!(&focus.page.native_key,
            NativeRecordIdentity::Operational { source: expected, .. } if **expected == *source.source)
        })
        || observation.is_some_and(|row| !focus.accepts_observation(context, row))
        || observation.is_some()
            && source.is_some_and(|source| {
                matches!(source.state, SourceState::Empty | SourceState::Unavailable | SourceState::NotApplicable)
            })
    {
        return Err(locate_error!(crate::Error::invalid(t!("view.page_writers.invalid"))));
    }
    let limitations = owner_words::limitations(observation.is_some(), source);
    crate::EngineAccess::admitted(owner).require_owner(context.target.engine())?;
    let disqualified = ActivityEvidence::disqualified_session_generations(
        observation
            .into_iter()
            .flat_map(|row| row.candidates.iter().filter_map(|candidate| candidate.request.as_ref())),
    )?;
    let hotspot = observation.and_then(|row| EndOfLeafInsert::from_observation(row, source));
    let entries = observation
        .into_iter()
        .flat_map(|row| focus.candidates.iter().zip(&row.candidates))
        .map(|(original, current)| {
            let case = ObservedWriter::admit(original, current, owner, &disqualified);
            render(case, owner, hotspot)
        })
        .collect::<Vec<_>>();
    let writers = entries.iter().filter(|entry| entry.relation == PageWriterRelation::TargetObjectWrite).count();
    Ok(PageWaitWriterReport {
        source_state: source.map(|source| source.state).map(|state| {
            if observation.is_none() && matches!(state, SourceState::Collected | SourceState::Empty) {
                SourceState::Partial
            } else {
                state
            }
        }),
        source_reason: source.and_then(|source| source.reason_text().map(str::to_owned)),
        original_page: focus.page.clone(),
        original_target: focus.target.clone(),
        focus_key: focus.key()?,
        target_state: observation.map(|row| row.target_state),
        title: t!("view.page_writers.title"),
        summary: owner_words::summary(observation.map(|row| row.target_state), writers, entries.len()),
        limitations,
        entries,
    })
}

fn render(
    case: ObservedWriter<'_>,
    engine: crate::ResolvedEngine,
    hotspot: Option<EndOfLeafInsert>,
) -> PageWaitWriterExplanation {
    let hotspot = hotspot.filter(|_| case.has_insert_target());
    let ObservedWriter { original, current, request, request_state, relation, maintenance } = case;
    let WriterWords { title, explanation, investigation, verify } = owner_words::entry_words(
        &original.key,
        request_state,
        relation,
        matches!(maintenance, MaintenanceClassification::Maintenance { .. }),
        hotspot,
    );
    PageWaitWriterExplanation {
        parent: original.parent.clone(),
        request: original.key.clone(),
        statement: original.statement_identity.clone(),
        request_state,
        relation,
        sql: request.map(|request| match &request.statement {
            DefinitionPayload::Available { text, .. } => DefinitionPayload::sql_with_grammar(text, engine.grammar()),
            unavailable => unavailable.clone(),
        }),
        client: request.and_then(|request| request.client.clone()),
        plan_identity: request.and(current.plan_identity.as_ref()).cloned(),
        accesses: request.and(current.binding.as_ref()).map_or_else(Vec::new, |binding| binding.accesses.clone()),
        maintenance,
        title,
        explanation,
        investigation,
        verify,
    }
}
