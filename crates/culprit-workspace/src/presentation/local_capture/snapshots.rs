//! Bounded historical report values and proven redacted statement previews, without private receipt internals.
use crate::presentation::statement::statement_json;
use crate::{LocalCaptureAnalysisKind, LocalOperationalCapture, LocalSnapshotAnalysis, LocalSnapshotReport};
use culprit_core::{Observation, telemetry::CollectionDescription};
use culprit_model::disclosure::SqlDisclosure;
use culprit_model::{error::Result, error_detail::DeliveryProblem};
use culprit_protocol::{CollectionTarget, captured_snapshot::CapturedSnapshotRead};
use serde_json::{Value, json};

use crate::presentation::local_capture::{
    ENTRY_LIMIT, entry_reference as reference, focused_original, native_snapshot_with, single_source_fact, summary,
};

/// One saved read as its reader is told about it, whichever analysis explains it.
pub(super) struct SavedRead<'a, Row> {
    pub read: &'a CapturedSnapshotRead<CollectionDescription, Row>,
    pub collected_from: &'a str,
    pub collected_until: &'a str,
    pub bytes_read: u64,
}

impl<'a> From<&'a LocalOperationalCapture> for SavedRead<'a, Observation> {
    fn from(original: &'a LocalOperationalCapture) -> Self {
        Self {
            read: original.read(),
            collected_from: original.collected_from(),
            collected_until: original.collected_until(),
            bytes_read: original.bytes_read(),
        }
    }
}

impl<Row> SavedRead<'_, Row> {
    /// The report under its analysis' name, beside what the read itself covered.
    pub fn with_report(&self, analysis: LocalCaptureAnalysisKind, report: Value) -> Result<Value> {
        let native = self.read.description.observation.snapshot().ok_or_else(|| DeliveryProblem::Integrity.error())?;
        let context = self.read.description.snapshot_read_context()?;
        let mut value = json!({
            "analysis": analysis,
            "historical_context": true,
            "independent_shared_scope": matches!(context.target, CollectionTarget::Shared(_)),
            "native_scope_qualified":context.has_qualified_local_owner(),
            "original_read_bounds": {"from":context.observed_from,"until":context.observed_until},
            "native_rows":native.records,"observed_rows":self.read.observations.len(),
            "read_complete":self.read.read_complete,
            "native_sources":native.sources.iter().map(|source|json!({
                "state":source.state,"rows":source.records,"complete_scope":source.complete_scope,
                "stopped":source.stopped,"error_code":source.error_code,
            })).collect::<Vec<_>>(),
            "collected_from":self.collected_from,"collected_until":self.collected_until,
            "local_verification_bytes":self.bytes_read,
        });
        value[name_of(analysis)?] = report;
        Ok(value)
    }
}

/// The name of an analysis, which is also the key of its report.
pub(super) fn name_of(analysis: LocalCaptureAnalysisKind) -> Result<String> {
    let name = serde_json::to_value(analysis).ok();
    let name = name.and_then(|name| name.as_str().map(str::to_owned));
    name.ok_or_else(|| {
        crate::RequestOperation::presentation_failed();
        DeliveryProblem::Integrity.error()
    })
}

pub(super) fn captured_with(analysis: &LocalSnapshotAnalysis, policy: Option<SqlDisclosure>) -> Result<Value> {
    let report = report_value(analysis, policy)?;
    SavedRead::from(analysis.original()).with_report(analysis.report().kind(), report)
}

fn report_value(analysis: &LocalSnapshotAnalysis, policy: Option<SqlDisclosure>) -> Result<Value> {
    Ok(match analysis.report() {
        LocalSnapshotReport::ConnectionOutcomes(report) => {
            super::requires_query_grant(policy)?;
            connection_outcomes(analysis, report)
        }
        LocalSnapshotReport::Jobs { report, section } => jobs(analysis, report, section, policy)?,
        LocalSnapshotReport::CurrentRequestWork(report) => {
            super::requires_query_grant(policy)?;
            current_request_work(analysis, report, policy)?
        }
        LocalSnapshotReport::StatementWork(report) => {
            super::requires_query_grant(policy)?;
            crate::presentation::waits::wire::statement_work::captured(analysis, report)?
        }
        LocalSnapshotReport::MaintenanceProgress(report) => {
            super::requires_query_grant(policy)?;
            maintenance_progress(analysis, report)
        }
        LocalSnapshotReport::Storage(report) => {
            super::requires_query_grant(policy)?;
            storage(analysis, report)
        }
        _ => return native_snapshot_with(analysis, policy),
    })
}

fn connection_outcomes(
    analysis: &LocalSnapshotAnalysis,
    report: &culprit_protocol::reports::connection_outcome_report::ConnectionOutcomeReport,
) -> Value {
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
        summary(&report.title, &report.summary, None, None, &report.limitations, report.entries.len(), entries);
    value["mapped_rows"] = json!(report.mapped_rows);
    value["entries_limited"] = json!(report.entries_limited || report.entries.len() > ENTRY_LIMIT);

    value
}

fn jobs(
    analysis: &LocalSnapshotAnalysis,
    report: &culprit_core::JobsReport,
    section: &culprit_model::JobsSection<culprit_model::JobEntryRow>,
    policy: Option<SqlDisclosure>,
) -> Result<Value> {
    use culprit_model::presentation::section::public_jobs;

    let mut section = public_jobs(section);
    let raw_keys: Vec<_> = section.rows.iter().map(|row| (row.source.clone(), row.observation_key.clone())).collect();
    if let Some(policy) = policy {
        crate::presentation::mask::project_jobs_section(&mut section, policy);
    }
    let entries = section
        .rows
        .iter()
        .zip(&raw_keys)
        .take(ENTRY_LIMIT)
        .map(|(row, (raw_source, raw_key))| {
            let kind = report
                .entries
                .iter()
                .find(|entry| &entry.row.source == raw_source && &entry.row.observation_key == raw_key)
                .ok_or_else(|| DeliveryProblem::Integrity.error())?
                .kind;
            Ok(json!({
                "reference":reference(analysis, raw_key),"job_id":row.job_id,"kind":kind,
                "state":row.state,"occurred_at":row.occurred_at,"entry":row.entry,"metrics":row.metrics,
            }))
        })
        .collect::<Result<Vec<_>>>()?;
    let project = |value: &culprit_model::i18n::ReportText| match policy {
        Some(policy) => crate::presentation::mask::project_report_text(value, policy),
        None => value.clone(),
    };
    let summary_text = project(&report.summary);
    let limitations = report.limitations.iter().map(project).collect::<Vec<_>>();
    let mut value =
        summary(section.header.title.text(), &summary_text, None, None, &limitations, section.rows.len(), entries);
    value["coverage"] = json!(section.header);
    value["entries_limited"] = json!(report.entries_limited || section.rows.len() > ENTRY_LIMIT);
    Ok(value)
}

fn current_request_work(
    analysis: &LocalSnapshotAnalysis,
    report: &culprit_protocol::reports::current_request_work_report::CurrentRequestWorkReport,
    policy: Option<SqlDisclosure>,
) -> Result<Value> {
    let entries = report.entries.iter().take(ENTRY_LIMIT).map(|entry| {
        let culprit_core::ObservationBody::Engine(fact) = single_source_fact(analysis, &entry.observation_key)? else {return Err(DeliveryProblem::Integrity.error());};
        let statement = fact.current_request_statement().ok_or_else(|| DeliveryProblem::Integrity.error())?;
        Ok(json!({
            "reference":reference(analysis,&entry.observation_key),"actor":entry.actor,"observed_at":entry.observed_at,"scope":entry.scope,
            "title":entry.title,"explanation":entry.explanation,"metrics":entry.metrics,
            "statement":statement_json(statement, policy),
            "investigation":entry.investigation,"verify":entry.verify,
        }))
    }).collect::<Result<Vec<_>>>()?;
    let mut value = summary(
        &report.title,
        &report.summary,
        Some(report.source_state),
        report.source_reason.as_deref(),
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
    let mut value = summary(&report.title,&report.summary,Some(report.source_state),report.source_reason.as_deref(),&report.limitations,report.entries.len(),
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

fn storage(analysis: &LocalSnapshotAnalysis, report: &crate::reports::mssql::StorageReport) -> Value {
    let mut value = summary(
        &report.title,
        &report.summary,
        Some(report.source_state),
        None,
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
