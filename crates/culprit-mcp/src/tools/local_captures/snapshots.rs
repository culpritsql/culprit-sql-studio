//! Bounded historical report values and proven redacted statement previews, without private receipt internals.
use crate::statement_context::statement as statement_context;
use culprit_core::{
    Result,
    telemetry::{CollectionTarget, DeliveryProblem, GrantStatementRelationship, digest},
};
use culprit_workspace::{LocalSnapshotAnalysis, LocalSnapshotReport};
use serde_json::{Value, json};

mod backup_history;
mod cdc;
mod change_capture;
mod change_feed;
mod columnstore_rowgroups;
mod full_text_populations;
mod table_full_text;
mod table_memory;
mod table_temporal;
mod tempdb_metadata_memory;

const ENTRY_LIMIT: usize = 5;

pub(super) fn captured(analysis: &LocalSnapshotAnalysis) -> Result<Value> {
    let original = analysis.original();
    let read = original.read();
    let native = read.description.observation.snapshot().ok_or_else(|| DeliveryProblem::Integrity.error())?;
    let context = read.context()?;
    let mut value = json!({
        "analysis": analysis.report().kind(),
        "historical_context": true,
        "independent_shared_scope": matches!(context.target, CollectionTarget::Shared(_)),
        "native_scope_qualified":context.has_qualified_local_owner(),
        "original_read_bounds": {"from":context.observed_from,"until":context.observed_until},
        "native_rows":native.records,"observed_rows":read.observations.len(),"read_complete":read.read_complete,
        "native_sources":native.sources.iter().map(|source|json!({
            "state":source.state,"rows":source.records,"complete_scope":source.complete_scope,
            "stopped":source.stopped,"error_code":source.error_code,
        })).collect::<Vec<_>>(),
        "collected_from":original.collected_from(),"collected_until":original.collected_until(),
        "local_verification_bytes":original.bytes_read(),
    });
    let name = super::super::response::value(analysis.report().kind())?;
    let name = name.as_str().ok_or_else(|| DeliveryProblem::Integrity.error())?;
    value[name] = report_value(analysis)?;
    Ok(value)
}

fn report_value(analysis: &LocalSnapshotAnalysis) -> Result<Value> {
    Ok(match analysis.report() {
        LocalSnapshotReport::Mssql(report) => return mssql::report_value(analysis, report),
        LocalSnapshotReport::Mysql(report) => return mysql::report_value(analysis, report),
        LocalSnapshotReport::ConnectionOutcomes(report) => connection_outcomes(analysis, report),
        LocalSnapshotReport::Jobs(report) => jobs(analysis, report)?,
        LocalSnapshotReport::CurrentRequestWork(report) => current_request_work(analysis, report)?,
        LocalSnapshotReport::StatementWork(report) => statement_work(analysis, report),
        LocalSnapshotReport::MaintenanceProgress(report) => maintenance_progress(analysis, report),
        LocalSnapshotReport::Storage(report) => storage(analysis, report),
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

fn connection_outcomes(analysis: &LocalSnapshotAnalysis, report: &culprit_core::ConnectionOutcomeReport) -> Value {
    let entries = report
        .entries
        .iter()
        .take(ENTRY_LIMIT)
        .map(|entry| {
            json!({
                "reference":reference(analysis,&entry.reference.observation_key),"scope":entry.scope,
                "title":entry.title,"explanation":entry.explanation,
                "metrics":entry.metrics.iter().map(|metric|json!({
                    "kind":metric.kind,"label":metric.label,"availability":metric.availability,
                    "value":metric.display_value,"unit":metric.unit,"nature":metric.nature,
                    "reset":metric.reset,"rate":metric.rate,"explanation":metric.explanation,
                })).collect::<Vec<_>>(),"investigation":entry.investigation,"verify":entry.verify,
            })
        })
        .collect();
    let mut value =
        summary(&report.title, &report.summary, None, &None, &report.limitations, report.entries.len(), entries);
    value["mapped_rows"] = json!(report.mapped_rows);
    value["entries_limited"] = json!(report.entries_limited || report.entries.len() > ENTRY_LIMIT);

    value
}

fn jobs(analysis: &LocalSnapshotAnalysis, report: &culprit_core::JobsReport) -> Result<Value> {
    use culprit_model::presentation::section::public_jobs;

    let section = analysis.job_section().ok_or_else(|| DeliveryProblem::Integrity.error())?;
    let section = public_jobs(section);
    let entries = section
        .rows
        .iter()
        .take(ENTRY_LIMIT)
        .map(|row| {
            let kind = report
                .entries
                .iter()
                .find(|entry| entry.row.source == row.source && entry.row.observation_key == row.observation_key)
                .ok_or_else(|| DeliveryProblem::Integrity.error())?
                .kind;
            let words = &row.entry;
            Ok(json!({
                "reference":reference(analysis,&row.observation_key),"job_id":row.job_id,"kind":kind,
                "state":row.state,"occurred_at":row.occurred_at,
                "title":words.title.text(),"explanation":words.explanation.text(),"metrics":row.metrics,
                "investigation":words.investigation.iter().map(|text| text.text()).collect::<Vec<_>>(),
                "verify":words.verification.iter().map(|text| text.text()).collect::<Vec<_>>(),
            }))
        })
        .collect::<Result<Vec<_>>>()?;
    let mut value = summary(
        section.header.title.text(),
        &report.summary,
        None,
        &None,
        &report.limitations,
        section.rows.len(),
        entries,
    );
    value["coverage"] = json!(section.header);
    value["entries_limited"] = json!(report.entries_limited || section.rows.len() > ENTRY_LIMIT);
    Ok(value)
}

fn current_request_work(
    analysis: &LocalSnapshotAnalysis,
    report: &culprit_core::CurrentRequestWorkReport,
) -> Result<Value> {
    let entries = report.entries.iter().take(ENTRY_LIMIT).map(|entry| {
        let culprit_core::ObservationBody::Engine(fact) = super::context::single_source_fact(analysis, &entry.observation_key)? else {return Err(DeliveryProblem::Integrity.error());};
        let statement = fact.current_request_statement().ok_or_else(|| DeliveryProblem::Integrity.error())?;
        Ok(json!({
            "reference":reference(analysis,&entry.observation_key),"actor":entry.actor,"observed_at":entry.observed_at,"scope":entry.scope,
            "title":entry.title,"explanation":entry.explanation,"metrics":entry.metrics,
            "statement":statement_context(statement),
            "investigation":entry.investigation,"verify":entry.verify,
        }))
    }).collect::<Result<Vec<_>>>()?;
    let mut value = summary(
        &report.title,
        &report.summary,
        Some(report.source_state),
        &report.source_reason,
        &report.limitations,
        report.entries.len(),
        entries,
    );
    value["binding"] = json!(report.binding);
    value["membership"] = json!(report.membership);
    value["original_participant_context"] =
        json!(super::context::focused_original(&analysis.original().read().description));
    Ok(value)
}

fn statement_work(analysis: &LocalSnapshotAnalysis, report: &culprit_core::StatementWorkReport) -> Value {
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
                    "reference":reference(analysis,&entry.observation_key),"query_id":entry.identity.query_id,
                    "scope":entry.scope,"observed_at":entry.observed_at,"reset":entry.reset,
                    "work":entry.work,"outcomes":entry.outcomes,"outcome_metrics":entry.outcome_metrics,
                })
            })
            .collect(),
    )
}

fn maintenance_progress(analysis: &LocalSnapshotAnalysis, report: &culprit_core::MaintenanceProgressReport) -> Value {
    let mut value = summary(&report.title,&report.summary,Some(report.source_state),&report.source_reason,&report.limitations,report.entries.len(),
                report.entries.iter().take(ENTRY_LIMIT).map(|entry|json!({
                    "reference":reference(analysis,&entry.observation_key),"actor":entry.actor,"command":entry.command,"phase":entry.phase,
                    "title":entry.title,"explanation":entry.explanation,"metrics":entry.metrics,
                    "investigation":entry.investigation,"verify":entry.verify,
                })).collect());
    value["binding"] = json!(report.binding);
    value["membership"] = json!(report.membership);
    value["original_participant_context"] =
        json!(super::context::focused_original(&analysis.original().read().description));

    value
}

fn storage(analysis: &LocalSnapshotAnalysis, report: &culprit_core::StorageReport) -> Value {
    let mut value = summary(
        &report.title,
        &report.summary,
        Some(report.source_state),
        &None,
        &report.limitations,
        report.entries.len(),
        report
            .entries
            .iter()
            .take(ENTRY_LIMIT)
            .map(|entry| {
                json!({
                    "reference":reference(analysis,&entry.observation_key),"scope":entry.scope,
                    "title":entry.title,"explanation":entry.explanation,"fields":entry.fields,
                })
            })
            .collect(),
    );
    value["file_summary"] = json!(report.file_summary);
    value["backend_presented_rows"] = json!(report.presented_rows);
    value["entries_limited"] = json!(report.entries_limited || report.entries.len() > ENTRY_LIMIT);

    value
}

fn summary(
    title: &str,
    text: &str,
    state: Option<culprit_core::SourceState>,
    reason: &Option<String>,
    limitations: &[String],
    available: usize,
    entries: Vec<Value>,
) -> Value {
    json!({"title":title,"summary":text,"source_state":state,"source_reason":reason,"limitations":limitations,
        "entries_available":available,"entries_presented":entries.len(),"entries_omitted":available.saturating_sub(entries.len()),"entries_limited":available>ENTRY_LIMIT,"entries":entries})
}
fn reference(analysis: &LocalSnapshotAnalysis, key: &str) -> String {
    let capture = &analysis.original().read().origin.capture;
    digest(
        format!(
            "local-snapshot-entry:{}:{}:{}:{key}",
            capture.manifest_sha256, capture.source_scope_id, capture.capture.observation_id
        )
        .as_bytes(),
    )
}

/// Select only the original key the shared interpretation qualified; this adapter makes no lifecycle decision.
mod group_replication;

mod galera;

mod mssql;
mod mysql;
