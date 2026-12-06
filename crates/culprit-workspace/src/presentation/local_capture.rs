//! Public projections of authenticated local captures. Tool transports keep their own authorization and limits.
use crate::{LocalSnapshotAnalysis, LocalSnapshotReport, MssqlCapturedAnalysis};
use culprit_core::{
    Result,
    telemetry::{
        ActivityObservation, CollectionDescription, DefinitionPayload, DeliveryProblem, FocusSourceState,
        FocusedRequestBinding, digest,
    },
};
use serde_json::{Value, json};

use super::statement::public_json as statement;
mod mssql;

pub const ENTRY_LIMIT: usize = 5;

pub fn native_capture(report: MssqlCapturedAnalysis) -> Result<Value> {
    mssql::captured(report)
}

pub fn native_snapshot(analysis: &LocalSnapshotAnalysis) -> Result<Value> {
    match analysis.report() {
        LocalSnapshotReport::Mssql(report) => mssql::snapshot(analysis, report),
        LocalSnapshotReport::Mysql(report) => {
            use culprit_core::local_capture_analysis::MysqlSnapshotReport;
            let view = match report {
                MysqlSnapshotReport::GroupReplication(report) => report.public_view(),
                MysqlSnapshotReport::Galera(report) => report.public_view(),
            };
            let original_entries = view.entries;
            let mut value = super::waits::wire::member_replication::value(view);
            if let Some(entries) = value["entries"].as_array_mut() {
                for (entry, original) in entries.iter_mut().zip(original_entries) {
                    entry["reference"] = json!(entry_reference(analysis, &original.reference.observation_key));
                }
            }
            Ok(value)
        }
        _ => Err(DeliveryProblem::InvalidContract.error()),
    }
}

/// This is one observed request's context, never an allocator, business service or source-code ownership claim.
/// A withheld statement stays absent even if the surrounding observation retains a native SQL payload.
pub fn participant(
    row: &ActivityObservation,
    observed_at: &str,
    qualified_statement: Option<&DefinitionPayload>,
) -> Value {
    let qualified_statement =
        qualified_statement.filter(|_| row.key.request.is_some() && row.has_session_generation_authority());
    json!({
        "actor":row.key, "observed_at":observed_at, "scope":row.scope,
        "state":row.state, "command":row.command, "client":row.client,"database":row.database,
        "idle":row.idle,"session_generation_disqualified":!row.has_session_generation_authority(),
        "statement":qualified_statement.map(statement),
    })
}

/// Match the original through the existing native result, not a session-number lookup in a later frame.
pub fn focused_original(source: &CollectionDescription) -> Option<Value> {
    let focus = if let Some((_, _, result)) = source.observation.current_request_work_result() {
        if result.binding != FocusedRequestBinding::Matched {
            return None;
        }
        result.focus.as_deref()?
    } else if let Some((_, result)) = source.observation.maintenance_progress_result() {
        if result.binding != FocusedRequestBinding::Matched {
            return None;
        }
        result.focus.as_deref()?
    } else if let Some((_, result)) = source.observation.focused_request_memory_result() {
        if result.source != FocusSourceState::Matched {
            return None;
        }
        &result.focus
    } else {
        return None;
    };
    Some(participant(&focus.original, &focus.original_observed_at, Some(&focus.original.statement)))
}

/// These report families already require one declared source and unique original observation keys.
/// A broken report reference must fail, rather than quietly selecting another participant or hiding its absence.
pub fn single_source_fact<'a>(
    analysis: &'a LocalSnapshotAnalysis,
    key: &str,
) -> Result<&'a culprit_core::ObservationBody> {
    analysis
        .original()
        .read()
        .observations
        .iter()
        .find(|row| row.key == key)
        .map(|row| &row.body)
        .ok_or_else(|| DeliveryProblem::Integrity.error())
}

pub fn summary(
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
pub fn entry_reference(analysis: &LocalSnapshotAnalysis, key: &str) -> String {
    let capture = &analysis.original().read().origin.capture;
    digest(
        format!(
            "local-snapshot-entry:{}:{}:{}:{key}",
            capture.manifest_sha256, capture.source_scope_id, capture.capture.observation_id
        )
        .as_bytes(),
    )
}
