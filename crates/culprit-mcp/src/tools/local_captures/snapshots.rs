//! Bounded historical report values and proven redacted statement previews, without private receipt internals.
use culprit_core::{
    Result,
    telemetry::{CollectionTarget, DeliveryProblem},
};
use culprit_workspace::presentation::statement::public_json as statement_context;
use culprit_workspace::{LocalSnapshotAnalysis, LocalSnapshotReport};
use serde_json::{Value, json};

use culprit_workspace::presentation::local_capture::{
    ENTRY_LIMIT, entry_reference as reference, focused_original, native_snapshot, single_source_fact, summary,
};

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
        LocalSnapshotReport::Mysql(report) => mysql::report_value(analysis, report),
        LocalSnapshotReport::ConnectionOutcomes(report) => connection_outcomes(analysis, report),
        LocalSnapshotReport::Jobs { report, section } => jobs(analysis, report, section)?,
        LocalSnapshotReport::CurrentRequestWork(report) => current_request_work(analysis, report)?,
        LocalSnapshotReport::StatementWork(report) => {
            culprit_workspace::presentation::waits::wire::statement_work::captured(analysis, report)?
        }
        LocalSnapshotReport::MaintenanceProgress(report) => maintenance_progress(analysis, report),
        LocalSnapshotReport::Storage(report) => storage(analysis, report),
        LocalSnapshotReport::Mssql(_) => return native_snapshot(analysis),
    })
}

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

fn jobs(
    analysis: &LocalSnapshotAnalysis,
    report: &culprit_core::JobsReport,
    section: &culprit_model::JobsSection<culprit_model::JobEntryRow>,
) -> Result<Value> {
    use culprit_model::presentation::section::public_jobs;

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
            Ok(json!({
                "reference":reference(analysis,&row.observation_key),"job_id":row.job_id,"kind":kind,
                "state":row.state,"occurred_at":row.occurred_at,"entry":row.entry,"metrics":row.metrics,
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
        let culprit_core::ObservationBody::Engine(fact) = single_source_fact(analysis, &entry.observation_key)? else {return Err(DeliveryProblem::Integrity.error());};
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
    value["original_participant_context"] = json!(focused_original(&analysis.original().read().description));
    Ok(value)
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
    value["original_participant_context"] = json!(focused_original(&analysis.original().read().description));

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

mod mysql;
