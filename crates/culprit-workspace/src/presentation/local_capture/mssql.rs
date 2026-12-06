use super::{ENTRY_LIMIT, entry_reference as reference, focused_original, participant, single_source_fact, summary};
use crate::{LocalSnapshotAnalysis, presentation::waits::wire};
use culprit_core::{
    Result,
    telemetry::{DeliveryProblem, GrantStatementRelationship},
};
use serde_json::{Value, json};

mod backup_history;
mod cdc;
mod change_capture;
mod change_feed;
mod columnstore_rowgroups;
mod full_text_populations;
mod hyperscale_log_components;
mod memory_clerks;
mod table_full_text;
mod table_memory;
mod table_temporal;
mod tempdb_metadata_memory;

use culprit_core::local_capture_analysis::MssqlSnapshotReport;
pub(super) fn snapshot(analysis: &LocalSnapshotAnalysis, report: &MssqlSnapshotReport) -> Result<Value> {
    Ok(match report {
        MssqlSnapshotReport::PerformanceCounters(report) => wire::performance_counters::value(report),
        MssqlSnapshotReport::Cdc(report) => cdc::value(analysis, report),
        MssqlSnapshotReport::ChangeFeed(report) => change_feed::value(analysis, report),
        MssqlSnapshotReport::TableMemory(report) => table_memory::value(analysis, report)?,
        MssqlSnapshotReport::ColumnstoreRowgroups(report) => columnstore_rowgroups::value(analysis, report),
        MssqlSnapshotReport::FullTextPopulations(report) => full_text_populations::value(analysis, report),
        MssqlSnapshotReport::BackupHistory(report) => backup_history::value(analysis, report),
        MssqlSnapshotReport::TempdbMetadataMemory(report) => tempdb_metadata_memory::value(analysis, report),
        MssqlSnapshotReport::InstanceResources(report) => wire::instance_resources::value(report),
        MssqlSnapshotReport::DatabaseProperties(report) => database_properties(report),
        MssqlSnapshotReport::SuspectPages(report) => {
            json!(culprit_model::presentation::section::public_generic(report))
        }
        MssqlSnapshotReport::TableFullText(report) => table_full_text::value(report),
        MssqlSnapshotReport::IndexedViews(report) => wire::indexed_views::value(report),
        MssqlSnapshotReport::IndexConfiguration(report) => wire::index_configuration::value(report),
        MssqlSnapshotReport::TableTemporal(report) => table_temporal::value(report),
        MssqlSnapshotReport::Compilation(report) => compilation(analysis, report),
        MssqlSnapshotReport::ConfiguredLogRates(report) => wire::configured_log_rates::value(report),
        MssqlSnapshotReport::RequestMemory(report) => request_memory(analysis, report)?,
        MssqlSnapshotReport::TaskSpace(report) => task_space(analysis, report)?,
        MssqlSnapshotReport::CompletedSpills(report) => return completed_spills(analysis, report),
    })
}

const DATABASE_PROPERTY_ORIGIN_FIELDS: [&str; 7] = [
    "native_database_id",
    "catalog_database_id",
    "catalog_created_without_offset",
    "local_replica_role",
    "local_replica_role_source",
    "local_replica_role_observed_at",
    "local_replica_role_error_number",
];

fn database_properties(report: &culprit_core::DatabasePropertiesReport) -> Value {
    json!({
        "title":report.title,"summary":report.summary,"source_state":report.source_state,
        "read_complete":report.read_complete,"observed_at":report.observed_at,"limitations":report.limitations,
        "fields":report.fields.iter().take(ENTRY_LIMIT).map(database_property_field).collect::<Vec<_>>(),
        "native_origin_fields":report.fields.iter().filter(|field|database_property_origin(field))
            .take(DATABASE_PROPERTY_ORIGIN_FIELDS.len()).map(database_property_field).collect::<Vec<_>>(),
        "native_origin_fields_available":report.fields.iter().filter(|field|database_property_origin(field)).count(),
        "native_origin_fields_limited":report.fields.iter().filter(|field|database_property_origin(field)).count()>DATABASE_PROPERTY_ORIGIN_FIELDS.len(),
        "fields_available":report.fields.len(),
        "fields_presented":report.fields.len().min(ENTRY_LIMIT),"fields_omitted":report.fields.len().saturating_sub(ENTRY_LIMIT),
        "fields_limited":report.fields.len()>ENTRY_LIMIT,
    })
}

fn database_property_origin(field: &culprit_core::DatabasePropertyField) -> bool {
    DATABASE_PROPERTY_ORIGIN_FIELDS.contains(&field.key.as_str())
}

fn database_property_field(field: &culprit_core::DatabasePropertyField) -> Value {
    json!({"key":field.key,"label":field.label,"value":field.value,
        "native_code":field.native_code,"native_description":field.native_description})
}

fn compilation(analysis: &LocalSnapshotAnalysis, report: &culprit_core::CompilationReport) -> Value {
    let source = &analysis.original().read().description;
    let namespace = culprit_core::telemetry::query_store_database_namespace(&source.target, &source.partition);
    summary(
        &report.title,
        &report.summary,
        report.source_state,
        &report.source_reason,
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

fn statement(statement: &culprit_core::query_store_statement_report::QueryStoreStatementExplanation) -> Value {
    json!({
        "binding":statement.binding,"origin":statement.origin,"monitoring_template_id":statement.monitoring_template_id,
        "preview":statement.preview,"preview_truncated":statement.preview_truncated,
        "unavailable":statement.unavailable,"unavailable_explanation":statement.unavailable_explanation,
        "explanation":statement.explanation,
    })
}

fn request_memory(analysis: &LocalSnapshotAnalysis, report: &culprit_core::MemoryParticipantsReport) -> Result<Value> {
    let entries = report.entries.iter().take(ENTRY_LIMIT).map(|entry| {
        let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
            culprit_core::facts::MssqlFact::ExecutionGrant(grant),
        )) = single_source_fact(analysis, &entry.observation_key)? else {
            return Err(DeliveryProblem::Integrity.error());
        };
        let request = qualified_grant_request(entry, grant)?;
        let participant = request.map(|request| participant(
            request,
            &grant.observed_at,
            (grant.statement_relationship == GrantStatementRelationship::ObservedCurrentStatement).then_some(&request.statement),
        ));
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
        &report.source_reason,
        &report.limitations,
        report.entries.len(),
        entries,
    );
    let source = &analysis.original().read().description;
    if let Some((_, result)) = source.observation.focused_request_memory_result() {
        value["focus_source"] = json!(result.source);
        value["focus_membership"] = json!(result.membership);
    }
    value["original_participant_context"] = json!(focused_original(source));
    Ok(value)
}

fn native_grant_resource(grant: &culprit_core::telemetry::ExecutionGrantObservation) -> Value {
    grant.resource_observation.as_ref().map_or(Value::Null, |resource| {
        json!({
            "qualification":culprit_core::t!("view.request_memory.resource.limit"),
            "available_kibibytes":resource.available_kibibytes,
            "granted_kibibytes":resource.granted_kibibytes,
            "grantee_count":resource.grantee_count,"waiter_count":resource.waiter_count,
        })
    })
}

fn native_workload_group_tempdb(grant: &culprit_core::telemetry::ExecutionGrantObservation) -> Value {
    grant.workload_group_tempdb.as_ref().map_or(Value::Null, |group| {
        json!({
            "qualification":culprit_core::t!("view.request_memory.tempdb.limit"),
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

fn task_space(analysis: &LocalSnapshotAnalysis, report: &culprit_core::TaskSpaceReport) -> Result<Value> {
    let entries = report.entries.iter().take(ENTRY_LIMIT).map(|entry| {
        let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(culprit_core::facts::MssqlFact::TaskSpace(task))) = single_source_fact(analysis, &entry.observation_key)? else {
            return Err(DeliveryProblem::Integrity.error());
        };

        Ok(json!({
            "reference":reference(analysis,&entry.observation_key),"task":entry.task,"activity":entry.activity,
            "title":entry.title,"explanation":entry.explanation,"investigation":entry.investigation,"verify":entry.verify,
            "native_observation":{
                "observed_at":task.observed_at,"bytes_per_page":task.bytes_per_page,
                "user_allocated_pages":task.user_allocated_pages,"user_deallocated_pages":task.user_deallocated_pages,
                "internal_allocated_pages":task.internal_allocated_pages,"internal_deallocated_pages":task.internal_deallocated_pages,
                "request_context":task.request_context(),
            },
            "current_request":entry.current_request.as_ref().map(wire::task_space::current_request),
        }))
    }).collect::<Result<Vec<_>>>()?;
    Ok(summary(
        &report.title,
        &report.summary,
        report.source_state,
        &report.source_reason,
        &report.limitations,
        report.entries.len(),
        entries,
    ))
}

fn completed_spills(analysis: &LocalSnapshotAnalysis, report: &culprit_core::CompletedSpillReport) -> Result<Value> {
    let entries = report
        .entries
        .iter()
        .take(ENTRY_LIMIT)
        .map(|entry| {
            Ok(json!({
                "reference":reference(analysis, &entry.identity.key()?),
                "origin":entry.origin,"monitoring_template_id":entry.monitoring_template_id,
                "state":entry.state,"statement_binding":entry.statement_binding,
                "statement_unavailable":entry.statement_unavailable,
                "title":entry.title,"explanation":entry.explanation,"metrics":entry.metrics,
                "investigation":entry.investigation,"verify":entry.verify,
            }))
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(summary(&report.title, &report.summary, None, &None, &report.limitations, report.entries.len(), entries))
}

fn qualified_grant_request<'a>(
    entry: &culprit_core::MemoryParticipantExplanation,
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

pub(super) fn captured(analysis: crate::MssqlCapturedAnalysis) -> Result<Value> {
    use crate::MssqlCapturedAnalysis;
    Ok(match analysis {
        MssqlCapturedAnalysis::ManagedInstanceResources(analysis) => {
            wire::managed_instance_resources::captured(&analysis)
        }
        MssqlCapturedAnalysis::PageServerReads(analysis) => wire::page_server_reads::captured(&analysis)?,
        MssqlCapturedAnalysis::MemoryClerks(analysis) => memory_clerks::captured(&analysis)?,
        MssqlCapturedAnalysis::HyperscaleLogComponents(analysis) => hyperscale_log_components::captured(&analysis)?,
        MssqlCapturedAnalysis::PoolSettings(analysis) => wire::pool_settings::captured(&analysis)?,
        MssqlCapturedAnalysis::WaitCounters(analysis) => wire::wait_counters::captured(&analysis)?,
    })
}

#[cfg(test)]
mod tests;
