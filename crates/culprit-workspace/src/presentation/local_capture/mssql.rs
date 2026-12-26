use super::{ENTRY_LIMIT, entry_reference as reference, snapshots::SavedRead, summary};
use crate::{
    LocalCaptureAnalysisKind, LocalSnapshotAnalysis,
    presentation::{
        sections::{brief_json, projected},
        waits::wire,
    },
};
use culprit_core::analysis::labelled::{AgentView, labelled};
use culprit_model::{GenericSection, Result, disclosure::SqlDisclosure};
use serde_json::{Value, json};

use culprit_core::local_capture_analysis::{MssqlCaptureAnalysis, MssqlSnapshotReport};

pub(super) fn allows_analysis(kind: MssqlCaptureAnalysis) -> bool {
    match kind {
        MssqlCaptureAnalysis::Section(section) => labelled(section).agent == AgentView::Masked,
        MssqlCaptureAnalysis::PageServerReads | MssqlCaptureAnalysis::ManagedInstanceResources => true,
        MssqlCaptureAnalysis::WaitCounters
        | MssqlCaptureAnalysis::Compilation
        | MssqlCaptureAnalysis::CompletedSpills => false,
    }
}

pub(super) fn snapshot_with(
    analysis: &LocalSnapshotAnalysis,
    report: &MssqlSnapshotReport,
    policy: Option<SqlDisclosure>,
) -> Result<Value> {
    Ok(match report {
        MssqlSnapshotReport::Section { section, report } => {
            if !allows_analysis(MssqlCaptureAnalysis::Section(*section)) {
                super::requires_query_grant(policy)?;
            }
            shown_section(report, policy)
        }
        MssqlSnapshotReport::Compilation(report) => {
            super::requires_query_grant(policy)?;
            compilation(analysis, report)
        }
        MssqlSnapshotReport::CompletedSpills(report) => {
            super::requires_query_grant(policy)?;
            return completed_spills(analysis, report);
        }
    })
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
            value["reference"] = json!(reference(analysis, &entry.identity.row_name()?.into_text()));
            Ok(value)
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(summary(&report.title, &report.summary, None, None, &report.limitations, report.entries.len(), entries))
}

pub(super) fn captured_with(analysis: crate::MssqlCapturedAnalysis, policy: Option<SqlDisclosure>) -> Result<Value> {
    use crate::MssqlCapturedAnalysis;
    let kind = LocalCaptureAnalysisKind::Mssql(analysis.kind());
    Ok(match analysis {
        MssqlCapturedAnalysis::ManagedInstanceResources(analysis) => {
            wire::managed_instance_resources::captured_with(&analysis, policy)
        }
        MssqlCapturedAnalysis::PageServerReads(analysis) => wire::page_server_reads::captured_with(&analysis, policy)?,
        MssqlCapturedAnalysis::PoolSettings(analysis) => SavedRead {
            read: analysis.read(),
            collected_from: analysis.collected_from(),
            collected_until: analysis.collected_until(),
            bytes_read: analysis.bytes_read(),
        }
        .with_report(kind, shown_section(analysis.report(), policy))?,
        MssqlCapturedAnalysis::WaitCounters(analysis) => {
            super::requires_query_grant(policy)?;
            wire::wait_counters::captured(&analysis)?
        }
    })
}

/// A report of labels and values, with only its first entries and only what this reader may see.
fn shown_section(section: &GenericSection, policy: Option<SqlDisclosure>) -> Value {
    brief_json(&projected(section, policy))
}

#[cfg(test)]
mod tests;
