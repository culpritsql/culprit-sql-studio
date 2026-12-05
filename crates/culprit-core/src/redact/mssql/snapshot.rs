//! SQL Server snapshot observation withdrawal and sharing redaction.

use super::super::{
    FactShareDisposition, redact_activity_context_for_sharing, redact_native_qualifiers, redact_page_target,
    redact_read_context, redact_resource_identity,
};
use crate::facts::{EngineFact, MssqlFact};
use crate::telemetry::{
    CACHED_RUNTIME_READ_SOURCE, DATABASE_PROPERTIES_SOURCE, HYPERSCALE_LOG_COMPONENTS_SOURCE, MSSQL_AGENT_JOBS_SOURCE,
    PageIndexOperationRelation, PageIndexOperations, PageWaitResolution, RecordedManagedInstanceResourceRead,
    RecordedOperationalRead, RecordedPerformanceCounters, RecordedPoolSettingsRead, RecordedQueryHistoryRead,
};
use crate::{ObservationBody, SourceId, SourceOutcome, dialect::GrammarProfile, source_id};

pub(crate) fn withdraw_for_sharing(fact: &mut MssqlFact) -> FactShareDisposition {
    match fact {
        MssqlFact::ManagedInstanceResources(recorded) => {
            **recorded = RecordedManagedInstanceResourceRead::Unavailable {
                reason: crate::message!("view.mi_resources.sharing_withheld"),
            };
            FactShareDisposition::Keep
        }
        MssqlFact::PoolSettings(recorded) => {
            **recorded = RecordedPoolSettingsRead::Unavailable {
                reason: crate::message!("view.pool_settings.sharing_withheld"),
            };
            FactShareDisposition::Keep
        }
        MssqlFact::RuntimeFragments(recorded) => {
            **recorded = RecordedQueryHistoryRead::Unavailable {
                reason: crate::message!("view.runtime_fragments.sharing_withheld"),
            };
            FactShareDisposition::Keep
        }
        MssqlFact::QueryWaitFragments(recorded) => {
            **recorded = RecordedQueryHistoryRead::Unavailable {
                reason: crate::message!("view.query_wait_fragments.sharing_withheld"),
            };
            FactShareDisposition::Keep
        }
        MssqlFact::IndexedViewOriginal(recorded) => {
            *recorded =
                RecordedOperationalRead::Unavailable { reason: crate::message!("view.indexed_views.sharing_withheld") };
            FactShareDisposition::Keep
        }
        MssqlFact::IndexConfiguration(recorded) => {
            *recorded = RecordedOperationalRead::Unavailable {
                reason: crate::message!("view.index_configuration.sharing_withheld"),
            };
            FactShareDisposition::Keep
        }
        MssqlFact::TableMemory(recorded) => {
            *recorded =
                RecordedOperationalRead::Unavailable { reason: crate::message!("view.table_memory.sharing_withheld") };
            FactShareDisposition::Keep
        }
        MssqlFact::ChangeCapture(histories) => {
            histories.withdraw_for_sharing();
            FactShareDisposition::Keep
        }
        MssqlFact::ProcessCpuOriginal(recorded) => {
            *recorded =
                RecordedOperationalRead::Unavailable { reason: crate::message!("view.process_cpu.sharing_withheld") };
            FactShareDisposition::Keep
        }
        MssqlFact::NumaNodes(recorded) => {
            *recorded =
                RecordedOperationalRead::Unavailable { reason: crate::message!("view.numa_nodes.sharing_withheld") };
            FactShareDisposition::Keep
        }
        MssqlFact::FullTextPopulation(recorded) => {
            *recorded = RecordedOperationalRead::Unavailable {
                reason: crate::message!("view.full_text_populations.sharing_withheld"),
            };
            FactShareDisposition::Keep
        }
        MssqlFact::DatabasePerformanceCounters(recorded) => {
            **recorded = RecordedPerformanceCounters::Unavailable {
                reason: crate::message!("view.performance_counters.sharing_withheld"),
            };
            FactShareDisposition::Keep
        }
        MssqlFact::HyperscaleLogComponents(_) => FactShareDisposition::DropAndRecordUnavailable {
            order: 0,
            source: HYPERSCALE_LOG_COMPONENTS_SOURCE,
            message: crate::message!("view.hyperscale_log_components.sharing_withheld"),
        },
        MssqlFact::Storage(_) => FactShareDisposition::DropAndRecordUnavailable {
            order: 1,
            source: source_id::FILE_CAPACITY,
            message: crate::message!("view.storage.sharing_withheld"),
        },
        MssqlFact::TempdbMetadataMemory(_) => FactShareDisposition::DropAndRecordUnavailable {
            // The exact receipt/body is indivisible; masking cannot grant a new signature or source incarnation.
            order: 2,
            source: source_id::TEMPDB_METADATA_MEMORY,
            message: crate::message!("view.tempdb_metadata_memory.sharing_withheld"),
        },
        MssqlFact::MemoryClerks(_) => FactShareDisposition::DropAndRecordUnavailable {
            // Original receipt inputs are indivisible: withholding cannot repair or re-sign a masked body.
            order: 3,
            source: source_id::MEMORY_CLERKS,
            message: crate::message!("collected.memory_clerks.sharing_withheld"),
        },
        MssqlFact::DatabasePropertiesRead(_) => FactShareDisposition::DropAndRecordUnavailable {
            order: 5,
            source: DATABASE_PROPERTIES_SOURCE,
            message: crate::message!("view.database_properties.sharing_withheld"),
        },
        _ => FactShareDisposition::Keep,
    }
}

pub(crate) fn redact_for_sharing(
    fact: &mut MssqlFact,
    grammar: &GrammarProfile,
    obs_source: &mut SourceId,
    sources: &mut [SourceOutcome],
) -> FactShareDisposition {
    match fact {
        MssqlFact::MemoryFailures(evidence) => {
            if let Some(resource) = &mut evidence.resource {
                redact_resource_identity(resource);
            }
            FactShareDisposition::Keep
        }
        MssqlFact::CachedRuntime(read) => match super::cached_runtime::redact(sources, read) {
            Ok(()) => {
                *obs_source = CACHED_RUNTIME_READ_SOURCE.into();
                FactShareDisposition::Keep
            }
            Err(_) => FactShareDisposition::DropAndRecordUnavailable {
                order: 0,
                source: CACHED_RUNTIME_READ_SOURCE,
                message: crate::message!("view.completed_spills.invalid"),
            },
        },
        MssqlFact::AgentJobs { snapshot, read_complete } => {
            let message = if snapshot.is_valid_read(*read_complete) {
                crate::message!("view.mssql_agent_jobs.sharing_withheld")
            } else {
                crate::message!("view.jobs.invalid")
            };
            FactShareDisposition::DropAndRecordUnavailable { order: 1, source: MSSQL_AGENT_JOBS_SOURCE, message }
        }
        MssqlFact::ExtendedEvents(evidence) => {
            evidence.redact_for_sharing();
            if let Some(resource) = &mut evidence.resource {
                redact_resource_identity(resource);
            }
            FactShareDisposition::Keep
        }
        MssqlFact::CompilerAdmission(evidence) => {
            if let Some(context) = &mut evidence.context {
                redact_read_context(context);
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
                redact_read_context(context);
            }
            FactShareDisposition::Keep
        }
        MssqlFact::PageWaits(evidence) => {
            for observation in &mut evidence.observations {
                observation.request.redact_for_grammar(grammar);
                redact_activity_context_for_sharing(&mut observation.request);
                if let Some(target) = &mut observation.target
                    && !redact_page_target(target)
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
                    redact_native_qualifiers(object);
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

pub(crate) fn withdraw_suspect_pages(snapshot: &mut crate::SnapshotDraft) {
    let before = snapshot.observations.len();
    snapshot.observations.retain(|row| {
        !matches!(row.body, crate::ObservationBody::DeclaredSample(crate::observation::DeclaredSample::SuspectPages(_)))
    });
    if snapshot.mssql_suspect_pages().is_some() || snapshot.observations.len() != before {
        snapshot.clear_mssql_suspect_pages();
        snapshot.record_unavailable_evidence(
            crate::source_id::SUSPECT_PAGES,
            crate::message!("view.suspect_pages.sharing_withheld"),
        );
    }
}
