use super::{ENTRY_LIMIT, entry_reference as reference, focused_original, single_source_fact, summary};
use crate::{
    LocalSnapshotAnalysis,
    presentation::{
        mask::IdentityMasker,
        sections::{brief_json, projected},
        waits::wire,
    },
};
use culprit_model::reports::memory_participants::{MemoryParticipantExplanation, MemoryParticipantsReport};
use culprit_model::{GenericSection, disclosure::SqlDisclosure};
use culprit_model::{error::Result, error_detail::DeliveryProblem};
use culprit_mssql_portable::reports::admission::GrantStatementRelationship;
use serde_json::{Value, json};

mod backup_history;
mod change_capture;
mod columnstore_rowgroups;
mod full_text_populations;
mod table_full_text;
mod table_memory;
mod table_temporal;

use culprit_core::local_capture_analysis::{MssqlCaptureAnalysis, MssqlSnapshotReport};

pub(super) fn allows_analysis(kind: MssqlCaptureAnalysis) -> bool {
    match kind {
        MssqlCaptureAnalysis::PageServerReads
        | MssqlCaptureAnalysis::ManagedInstanceResources
        | MssqlCaptureAnalysis::PoolSettings
        | MssqlCaptureAnalysis::SuspectPages
        | MssqlCaptureAnalysis::IndexConfiguration
        | MssqlCaptureAnalysis::IndexedViews
        | MssqlCaptureAnalysis::InstanceResources
        | MssqlCaptureAnalysis::TableMemory => true,
        MssqlCaptureAnalysis::MemoryClerks
        | MssqlCaptureAnalysis::HyperscaleLogComponents
        | MssqlCaptureAnalysis::WaitCounters
        | MssqlCaptureAnalysis::TempdbMetadataMemory
        | MssqlCaptureAnalysis::PerformanceCounters
        | MssqlCaptureAnalysis::DatabaseProperties
        | MssqlCaptureAnalysis::TableFullText
        | MssqlCaptureAnalysis::TableTemporal
        | MssqlCaptureAnalysis::Compilation
        | MssqlCaptureAnalysis::ConfiguredLogRates
        | MssqlCaptureAnalysis::Cdc
        | MssqlCaptureAnalysis::ChangeFeed
        | MssqlCaptureAnalysis::ColumnstoreRowgroups
        | MssqlCaptureAnalysis::FullTextPopulations
        | MssqlCaptureAnalysis::BackupHistory
        | MssqlCaptureAnalysis::RequestMemory
        | MssqlCaptureAnalysis::TaskSpace
        | MssqlCaptureAnalysis::CompletedSpills => false,
    }
}

pub(super) fn snapshot_with(
    analysis: &LocalSnapshotAnalysis,
    report: &MssqlSnapshotReport,
    policy: Option<SqlDisclosure>,
    masker: &IdentityMasker<'_>,
) -> Result<Value> {
    Ok(match report {
        MssqlSnapshotReport::PerformanceCounters(report) => {
            super::requires_query_grant(policy)?;
            wire::performance_counters::value(report)
        }
        MssqlSnapshotReport::Cdc(report) => {
            super::requires_query_grant(policy)?;
            let mut value = change_capture::value(analysis, report.as_ref().into());
            value["enabled"] = json!(report.enabled);
            value
        }
        MssqlSnapshotReport::ChangeFeed(report) => {
            super::requires_query_grant(policy)?;
            change_capture::value(analysis, report.as_ref().into())
        }
        MssqlSnapshotReport::TableMemory(report) => table_memory::value_with(analysis, report, policy, masker)?,
        MssqlSnapshotReport::ColumnstoreRowgroups(report) => {
            super::requires_query_grant(policy)?;
            columnstore_rowgroups::value(analysis, report)
        }
        MssqlSnapshotReport::FullTextPopulations(report) => {
            super::requires_query_grant(policy)?;
            full_text_populations::value(analysis, report)
        }
        MssqlSnapshotReport::BackupHistory(report) => {
            super::requires_query_grant(policy)?;
            backup_history::value(analysis, report)
        }
        MssqlSnapshotReport::TempdbMetadataMemory(report) => {
            super::requires_query_grant(policy)?;
            brief_json(report)
        }
        MssqlSnapshotReport::InstanceResources(report) => match policy {
            Some(policy) => wire::instance_resources::value_with(report, policy, masker),
            None => wire::instance_resources::local_operator_value(report),
        },
        MssqlSnapshotReport::DatabaseProperties(report) => {
            super::requires_query_grant(policy)?;
            database_properties(report)
        }
        MssqlSnapshotReport::SuspectPages(report) => {
            json!(projected(&culprit_model::presentation::section::public_generic(report), policy, masker))
        }
        MssqlSnapshotReport::TableFullText(report) => {
            super::requires_query_grant(policy)?;
            table_full_text::value(report)
        }
        MssqlSnapshotReport::IndexedViews(report) => match policy {
            Some(policy) => wire::indexed_views::value_with(report, policy, masker),
            None => wire::indexed_views::local_operator_value(report),
        },
        MssqlSnapshotReport::IndexConfiguration(report) => match policy {
            Some(policy) => wire::index_configuration::value_with(report, policy, masker),
            None => wire::index_configuration::local_operator_value(report),
        },
        MssqlSnapshotReport::TableTemporal(report) => {
            super::requires_query_grant(policy)?;
            table_temporal::value(report)
        }
        MssqlSnapshotReport::Compilation(report) => {
            super::requires_query_grant(policy)?;
            compilation(analysis, report)
        }
        MssqlSnapshotReport::ConfiguredLogRates(report) => {
            super::requires_query_grant(policy)?;
            brief_json(report)
        }
        MssqlSnapshotReport::RequestMemory(report) => {
            super::requires_query_grant(policy)?;
            request_memory(analysis, report)?
        }
        MssqlSnapshotReport::TaskSpace(report) => {
            super::requires_query_grant(policy)?;
            task_space(analysis, report)?
        }
        MssqlSnapshotReport::CompletedSpills(report) => {
            super::requires_query_grant(policy)?;
            return completed_spills(analysis, report);
        }
    })
}

fn database_properties(report: &crate::reports::mssql::DatabasePropertiesReport) -> Value {
    let origin_fields_available = report.origin_fields().count();
    let origin_limit = crate::reports::mssql::DatabasePropertiesReport::MAX_ORIGIN_FIELDS;
    json!({
        "title":report.title,"summary":report.summary,"source_state":report.source_state,
        "read_complete":report.read_complete,"observed_at":report.observed_at,"limitations":report.limitations,
        "fields":report.fields.iter().take(ENTRY_LIMIT).map(database_property_field).collect::<Vec<_>>(),
        "native_origin_fields":report.origin_fields().take(origin_limit).map(database_property_field).collect::<Vec<_>>(),
        "native_origin_fields_available":origin_fields_available,
        "native_origin_fields_limited":origin_fields_available>origin_limit,
        "fields_available":report.fields.len(),
        "fields_presented":report.fields.len().min(ENTRY_LIMIT),"fields_omitted":report.fields.len().saturating_sub(ENTRY_LIMIT),
        "fields_limited":report.fields.len()>ENTRY_LIMIT,
    })
}

fn database_property_field(field: &culprit_mssql_portable::reports::catalog::DatabasePropertyField) -> Value {
    json!({"key":field.key,"label":field.label,"value":field.value,
        "native_code":field.native_code,"native_description":field.native_description})
}

fn compilation(analysis: &LocalSnapshotAnalysis, report: &crate::reports::mssql::CompilationReport) -> Value {
    let namespace = analysis.original().read().description.query_store_namespace();
    summary(
        &report.title,
        &report.summary,
        report.source_state,
        report.source_reason.as_deref(),
        &report.limitations,
        report.entries.len(),
        report
            .entries
            .iter()
            .take(ENTRY_LIMIT)
            .map(|entry| {
                json!({
                    "reference":reference(analysis,&entry.observation_key),
                    "historical_native_identity": {
                        "database_namespace":namespace,"query_id":entry.identity.query_id,
                        "context_settings_id":entry.identity.qualifiers.get("context_settings_id"),
                        "object_id":entry.identity.qualifiers.get("object_id"),
                        "query_hash":entry.identity.qualifiers.get("query_hash"),
                        "initial_compile_at":entry.identity.qualifiers.get("initial_compile_at"),
                    },
                    "statement":entry.statement.as_deref().map(statement),
                    "title":entry.title,"explanation":entry.explanation,"metrics":entry.metrics,
                    "investigation":entry.investigation,"verify":entry.verify,
                })
            })
            .collect(),
    )
}

fn statement(statement: &crate::reports::mssql::QueryStoreStatementExplanation) -> Value {
    json!({
        "binding":statement.binding,"origin":statement.origin,"monitoring_template_id":statement.monitoring_template_id,
        "preview":statement.preview,"preview_truncated":statement.preview_truncated,
        "unavailable":statement.unavailable,"unavailable_explanation":statement.unavailable_explanation,
        "explanation":statement.explanation,
    })
}

fn request_memory(analysis: &LocalSnapshotAnalysis, report: &MemoryParticipantsReport) -> Result<Value> {
    let entries = report.entries.iter().take(ENTRY_LIMIT).map(|entry| {
        let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
            culprit_core::facts::MssqlFact::ExecutionGrant(grant),
        )) = single_source_fact(analysis, &entry.observation_key)? else {
            return Err(DeliveryProblem::Integrity.error());
        };
        let request = qualified_grant_request(entry, grant)?;
        let participant = request.map(|request| {
            super::participant_for(
                request,
                &grant.observed_at,
                (grant.statement_relationship == GrantStatementRelationship::ObservedCurrentStatement)
                    .then_some(&request.statement),
                &culprit_portable_roster::engine_ids::MSSQL,
            )
        });
        Ok(json!({
            "reference":reference(analysis,&entry.observation_key),"title":entry.title,"explanation":entry.explanation,
            "investigation":entry.investigation,"verify":entry.verify,
            "mechanism":entry.mechanism,"qualified_request":entry.qualified_request,
            "native_observation":{
                "observed_at":grant.observed_at,"state":grant.state,"scope":grant.scope,
                "request_wait":grant.request.as_ref().and_then(|request| request.wait.as_ref()).map(|wait|json!({
                    "native_type":wait.native_type,"elapsed_ms":wait.elapsed_ms,
                })),
                "request_association":grant.request_association,"statement_relationship":grant.statement_relationship,
                "requested_kibibytes":grant.requested_kibibytes,"required_kibibytes":grant.required_kibibytes,
                "granted_kibibytes":grant.granted_kibibytes,"used_kibibytes":grant.used_kibibytes,
                "maximum_used_kibibytes":grant.maximum_used_kibibytes,"ideal_kibibytes":grant.ideal_kibibytes,
                "wait_ms":grant.wait_ms,
                "resource_observation":native_grant_resource(grant),
                "workload_group_tempdb":native_workload_group_tempdb(grant),
            },
            "participant_context":participant,
        }))
    }).collect::<Result<Vec<_>>>()?;
    let mut value = summary(
        &report.title,
        &report.summary,
        report.source_state,
        report.source_reason.as_deref(),
        &report.limitations,
        report.entries.len(),
        entries,
    );
    let source = &analysis.original().read().description;
    if let Some((_, result)) = source.focused_request_memory_result() {
        value["focus_source"] = json!(result.source);
        value["focus_membership"] = json!(result.membership);
    }
    value["original_participant_context"] = json!(focused_original(source));
    Ok(value)
}

fn native_grant_resource(grant: &culprit_core::telemetry::ExecutionGrantObservation) -> Value {
    grant.resource_observation.as_ref().map_or(Value::Null, |resource| {
        json!({
            "qualification":culprit_model::t!("view.request_memory.resource.limit"),
            "available_kibibytes":resource.available_kibibytes,
            "granted_kibibytes":resource.granted_kibibytes,
            "grantee_count":resource.grantee_count,"waiter_count":resource.waiter_count,
        })
    })
}

fn native_workload_group_tempdb(grant: &culprit_core::telemetry::ExecutionGrantObservation) -> Value {
    grant.workload_group_tempdb.as_ref().map_or(Value::Null, |group| {
        json!({
            "qualification":culprit_model::t!("view.request_memory.tempdb.limit"),
            "group_id":group.group_id,"pool_id":group.pool_id,
            "statistics_started_without_offset":group.statistics_started_without_offset,
            "current_kibibytes":group.current_kibibytes,"peak_kibibytes":group.peak_kibibytes,
            "limit_violations":group.limit_violations,
            "stored_limits":group.stored_limits.as_ref().map(|limits|json!({
                "fixed_mebibytes":limits.fixed_mebibytes,"percent":limits.percent,
            })),
        })
    })
}

fn task_space(
    analysis: &LocalSnapshotAnalysis,
    report: &culprit_mssql_portable::reports::task_space::TaskSpaceReport,
) -> Result<Value> {
    let entries = report.entries.iter().take(ENTRY_LIMIT).map(|entry| {
        let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(culprit_core::facts::MssqlFact::TaskSpace(task))) = single_source_fact(analysis, &entry.observation_key)? else {
            return Err(DeliveryProblem::Integrity.error());
        };

        let mut value = wire::task_space::entry_details(entry);
        value["reference"] = json!(reference(analysis, &entry.observation_key));
        value["native_observation"] = json!({
            "observed_at":task.observed_at,"bytes_per_page":task.bytes_per_page,
            "user_allocated_pages":task.user_allocated_pages,"user_deallocated_pages":task.user_deallocated_pages,
            "internal_allocated_pages":task.internal_allocated_pages,"internal_deallocated_pages":task.internal_deallocated_pages,
            "request_context":task.request_context(),
        });
        Ok(value)
    }).collect::<Result<Vec<_>>>()?;
    Ok(summary(
        &report.title,
        &report.summary,
        report.source_state,
        report.source_reason.as_deref(),
        &report.limitations,
        report.entries.len(),
        entries,
    ))
}

fn completed_spills(
    analysis: &LocalSnapshotAnalysis,
    report: &crate::reports::mssql::CompletedSpillReport,
) -> Result<Value> {
    let entries = report
        .entries
        .iter()
        .take(ENTRY_LIMIT)
        .map(|entry| {
            let mut value = wire::completed_spills::entry_details(entry);
            value["reference"] = json!(reference(analysis, &entry.identity.key()?));
            Ok(value)
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(summary(&report.title, &report.summary, None, None, &report.limitations, report.entries.len(), entries))
}

fn qualified_grant_request<'a>(
    entry: &MemoryParticipantExplanation,
    grant: &'a culprit_core::telemetry::ExecutionGrantObservation,
) -> Result<Option<&'a culprit_core::telemetry::ActivityObservation>> {
    if entry.observation_identity != grant.identity {
        return Err(DeliveryProblem::Integrity.error());
    }
    match &entry.qualified_request {
        None => Ok(None),
        Some(key) => grant
            .request
            .as_ref()
            .filter(|request| &request.key == key)
            .map(Some)
            .ok_or_else(|| DeliveryProblem::Integrity.error()),
    }
}

pub(super) fn captured_with(
    analysis: crate::MssqlCapturedAnalysis,
    policy: Option<SqlDisclosure>,
    masker: &IdentityMasker<'_>,
) -> Result<Value> {
    use crate::MssqlCapturedAnalysis;
    Ok(match analysis {
        MssqlCapturedAnalysis::ManagedInstanceResources(analysis) => {
            wire::managed_instance_resources::captured_with(&analysis, policy)
        }
        MssqlCapturedAnalysis::PageServerReads(analysis) => wire::page_server_reads::captured_with(&analysis, policy)?,
        MssqlCapturedAnalysis::MemoryClerks(analysis) => {
            super::requires_query_grant(policy)?;
            captured_section("memory_clerks", analysis.report(), analysis.original())
        }
        MssqlCapturedAnalysis::HyperscaleLogComponents(analysis) => {
            super::requires_query_grant(policy)?;
            captured_section("hyperscale_log_components", analysis.report(), analysis.original())
        }
        MssqlCapturedAnalysis::PoolSettings(analysis) => {
            let read = analysis.read();
            let native = read.description.observation.snapshot().ok_or_else(|| DeliveryProblem::Integrity.error())?;
            json!({
                "analysis": "pool_settings",
                "pool_settings": brief_json(&projected(analysis.report(), policy, masker)),
                "historical_context": true,
                "native_rows": native.records,
                "observed_rows": read.observations.len(),
                "read_complete": read.read_complete,
                "native_sources": native.sources,
                "original_read_bounds": {"from": native.observed_from, "until": native.observed_until},
                "collected_from": analysis.collected_from(),
                "collected_until": analysis.collected_until(),
                "local_verification_bytes": analysis.bytes_read(),
            })
        }
        MssqlCapturedAnalysis::WaitCounters(analysis) => {
            super::requires_query_grant(policy)?;
            wire::wait_counters::captured(&analysis)?
        }
    })
}

/// A saved read explained as labels and values. Neither the provider nor the private proof is exposed.
fn captured_section(name: &str, section: &GenericSection, original: &crate::LocalOperationalCapture) -> Value {
    json!({
        name: brief_json(section),
        "historical_context": true,
        "collected_from": original.collected_from(),
        "collected_until": original.collected_until(),
        "local_verification_bytes": original.bytes_read(),
    })
}

#[cfg(test)]
mod tests;
