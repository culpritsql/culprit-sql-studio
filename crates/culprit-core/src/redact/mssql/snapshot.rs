//! SQL Server snapshot observation withdrawal and sharing redaction.

use super::super::{SourceLabels, redact_activity_context_for_sharing, redact_native_qualifiers, redact_read_context};
use crate::facts::{EngineFact, MssqlFact};
use crate::telemetry::{
    CACHED_RUNTIME_READ_SOURCE, MSSQL_AGENT_JOBS_SOURCE, PageIndexOperationRelation, PageIndexOperations,
    PageWaitResolution,
};
use crate::{ObservationBody, SourceId, dialect::GrammarProfile};
use culprit_protocol::redact::FactShareDisposition;

pub(crate) fn redact_for_sharing(
    fact: &mut MssqlFact,
    grammar: &GrammarProfile,
    obs_source: &mut SourceId,
    sources: &mut SourceLabels<'_, '_>,
    lookup: &culprit_model::StampLookup<'_>,
) -> FactShareDisposition {
    match fact {
        MssqlFact::MemoryFailures(evidence) => {
            culprit_mssql::redact::redact_memory_failures(evidence, lookup);
            FactShareDisposition::Keep
        }
        MssqlFact::CachedRuntime(read) => {
            match sources.try_read(|labels| super::cached_runtime::redact(labels, read, lookup)) {
                Ok(()) => {
                    *obs_source = CACHED_RUNTIME_READ_SOURCE.into();
                    FactShareDisposition::Keep
                }
                Err(_) => FactShareDisposition::DropAndRecordUnavailable {
                    order: 0,
                    source: CACHED_RUNTIME_READ_SOURCE,
                    message: crate::message!("view.completed_spills.invalid"),
                },
            }
        }
        MssqlFact::AgentJobs { snapshot, read_complete } => {
            let message = if snapshot.is_valid_read(*read_complete) {
                crate::message!("view.mssql_agent_jobs.sharing_withheld")
            } else {
                crate::message!("view.jobs.invalid")
            };
            FactShareDisposition::DropAndRecordUnavailable { order: 1, source: MSSQL_AGENT_JOBS_SOURCE, message }
        }
        MssqlFact::ExtendedEvents(evidence) => {
            culprit_mssql::redact::redact_extended_events(evidence, lookup);
            FactShareDisposition::Keep
        }
        MssqlFact::CompilerAdmission(evidence) => {
            if let Some(context) = &mut evidence.context {
                redact_read_context(context, lookup);
            }
            for row in &mut evidence.observations {
                if let ObservationBody::Engine(EngineFact::Mssql(MssqlFact::CompilerWaiter(waiter))) = &mut row.body {
                    waiter.request.redact_for_grammar(grammar);
                    redact_activity_context_for_sharing(&mut waiter.request);
                }
            }
            FactShareDisposition::Keep
        }
        MssqlFact::QueryCompilation(read) => {
            if let Some(context) = &mut read.context {
                redact_read_context(context, lookup);
            }
            FactShareDisposition::Keep
        }
        MssqlFact::PageWaits(evidence) => {
            for observation in &mut evidence.observations {
                observation.request.redact_for_grammar(grammar);
                redact_activity_context_for_sharing(&mut observation.request);
                if let Some(target) = &mut observation.target
                    && !culprit_mssql::redact::redact_page_target(target, lookup)
                {
                    observation.target = None;
                    observation.resolution = PageWaitResolution::UnverifiedSource;
                    observation.statement_identity = None;
                    observation.plan_identity = None;
                    if let Some(PageIndexOperations::Observed { relation, .. }) = &mut observation.index_operations {
                        *relation = PageIndexOperationRelation::UnverifiedTarget;
                    }
                }
                if let Some(PageIndexOperations::Observed { object: Some(object), .. }) =
                    &mut observation.index_operations
                {
                    redact_native_qualifiers(object, lookup);
                }
            }
            FactShareDisposition::Keep
        }
        MssqlFact::TaskSpaceRead(evidence) => {
            for observation in &mut evidence.observations {
                if let Some(request) = &mut observation.request {
                    request.redact_for_grammar(grammar);
                    redact_activity_context_for_sharing(request);
                }
            }
            FactShareDisposition::Keep
        }
        _ => FactShareDisposition::Keep,
    }
}
