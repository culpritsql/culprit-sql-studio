//! Public projections of authenticated local captures. Tool transports keep their own authorization and limits.
use super::query_history::Fragment;
use crate::{LocalCapturedAnalysis, LocalSnapshotAnalysis, LocalSnapshotReport};
use culprit_core::telemetry::CapturedActivity;
use culprit_core::telemetry::{ActivityObservation, CollectionDescription};
use culprit_model::disclosure::SqlDisclosure;
use culprit_model::{
    error::Result,
    error_detail::DeliveryProblem,
    identity::FocusedRequestBinding,
    plan::{DefinitionPayload, digest},
};
use culprit_model::{hide_secrets, without_secrets};
use culprit_mssql_portable::reports::focus::FocusSourceState;
use serde_json::{Value, json};

use super::statement::{code_json, statement_json};
mod blocking;
mod context;
mod engine_report;
mod incident_history;
mod mssql;
mod mysql;
mod replication;
mod session_census;
mod snapshots;

pub use culprit_check_kit::presentation::entries::{ENTRY_LIMIT, summary};

/// Project an authenticated capture for a local operator JSON reader.
pub fn public_json(analysis: LocalCapturedAnalysis) -> Result<Value> {
    public_json_inner(analysis, None)
}

/// Project an authenticated capture under an explicit disclosure policy (such as an MCP agent grant).
pub fn public_json_with(analysis: LocalCapturedAnalysis, policy: SqlDisclosure) -> Result<Value> {
    public_json_inner(analysis, Some(policy))
}

pub(super) fn requires_query_grant(policy: Option<SqlDisclosure>) -> Result<()> {
    if policy.is_some_and(|policy| !policy.allows_original()) {
        return Err(culprit_model::error::Error::new(
            culprit_model::error::ErrorCode::PermissionDenied,
            culprit_model::message!("engine.agent.capture_requires_query"),
        ));
    }
    Ok(())
}

/// True when `analysis` has a redacted projection safe for non-original disclosure levels (e.g. `Stats`).
pub fn allows_analysis(analysis: crate::LocalCaptureAnalysisKind, policy: SqlDisclosure) -> bool {
    use culprit_core::local_capture_analysis::LocalCaptureAnalysisKind as Kind;
    if policy.allows_original() {
        return true;
    }
    match analysis {
        Kind::SourceOverhead | Kind::Jobs | Kind::CatalogObjects | Kind::CatalogMeasurements | Kind::Blocking => true,
        Kind::IncidentHistory
        | Kind::QueryWaitFragments
        | Kind::RuntimeFragments
        | Kind::ConnectionOutcomes
        | Kind::Replication
        | Kind::CurrentRequestWork
        | Kind::StatementWork
        | Kind::MaintenanceProgress
        | Kind::Storage
        | Kind::SessionCensus => false,
        Kind::Mssql(kind) => mssql::allows_analysis(kind),
        Kind::Mysql(kind) => mysql::allows_analysis(kind),
        Kind::Engine(kind) => engine_report::allows_analysis(kind),
    }
}

/// Check whether `analysis` is permitted under `policy` before performing any outbox lookup.
pub fn check_analysis_grant(analysis: crate::LocalCaptureAnalysisKind, policy: SqlDisclosure) -> Result<()> {
    if !allows_analysis(analysis, policy) {
        return requires_query_grant(Some(policy));
    }
    Ok(())
}

fn public_json_inner(analysis: LocalCapturedAnalysis, policy: Option<SqlDisclosure>) -> Result<Value> {
    Ok(match analysis {
        LocalCapturedAnalysis::IncidentHistory(analysis) => {
            requires_query_grant(policy)?;
            incident_history::captured(&analysis)?
        }
        LocalCapturedAnalysis::SourceOverhead(analysis) => json!({
            "source_overhead": match policy {
                Some(policy) => crate::presentation::waits::wire::source_acquisitions::value_with(analysis.report(), policy),
                None => crate::presentation::waits::wire::source_acquisitions::value(analysis.report()),
            },
            "seal": analysis.original().map(|original| original.seal),
            "local_verification_bytes": analysis.bytes_read(),
        }),
        LocalCapturedAnalysis::RuntimeFragments(analysis) => {
            requires_query_grant(policy)?;
            json!({"runtime_fragments":Fragment::Runtime(analysis.report()).public_json().inspect_err(|_| crate::RequestOperation::presentation_failed())?,"local_verification_bytes":analysis.bytes_read()})
        }
        LocalCapturedAnalysis::QueryWaitFragments(analysis) => {
            requires_query_grant(policy)?;
            json!({"query_wait_fragments": Fragment::Waits(analysis.report()).public_json().inspect_err(|_| crate::RequestOperation::presentation_failed())?, "local_verification_bytes": analysis.bytes_read()})
        }
        LocalCapturedAnalysis::Catalog(analysis) => {
            let mut section = culprit_model::presentation::section::public_generic(analysis.section());
            let mut original = analysis.original().clone();
            if let Some(policy) = policy {
                super::mask::project_generic_section(&mut section, policy);
                if !policy.allows_original() {
                    original.capture.observation_id = without_secrets(&original.capture.observation_id).into_owned();
                    if let Some(revision) = &mut original.capture.revision {
                        hide_secrets([&mut revision.outbox_id]);
                    }
                }
            }
            json!({
                "section": section,
                "original": original,
                "collected_from": analysis.collected_from(),
                "collected_until": analysis.collected_until(),
                "local_verification_bytes": analysis.bytes_read(),
            })
        }
        LocalCapturedAnalysis::Snapshot(analysis) => snapshots::captured_with(&analysis, policy)?,
        LocalCapturedAnalysis::Blocking(analysis) => blocking::captured_with(&analysis, policy)?,
        LocalCapturedAnalysis::SessionCensus(analysis) => {
            requires_query_grant(policy)?;
            session_census::captured(&analysis)?
        }
        LocalCapturedAnalysis::Replication(analysis) => {
            requires_query_grant(policy)?;
            replication::captured(&analysis)?
        }
        LocalCapturedAnalysis::Mssql(native) => mssql::captured_with(native, policy)?,
    })
}

pub fn native_snapshot(analysis: &LocalSnapshotAnalysis) -> Result<Value> {
    native_snapshot_with(analysis, None)
}

pub(crate) fn native_snapshot_with(analysis: &LocalSnapshotAnalysis, policy: Option<SqlDisclosure>) -> Result<Value> {
    match analysis.report() {
        LocalSnapshotReport::Mssql(report) => mssql::snapshot_with(analysis, report, policy),
        LocalSnapshotReport::Mysql(report) => Ok(mysql::snapshot_with(analysis, report, policy)),
        LocalSnapshotReport::Engine(report) => engine_report::snapshot_with(analysis, report, policy),
        _ => Err(DeliveryProblem::InvalidContract.error()),
    }
}

fn member_snapshot_with(
    analysis: &LocalSnapshotAnalysis,
    view: culprit_check_kit::replication::MemberReportView<'_>,
    policy: Option<SqlDisclosure>,
) -> Value {
    let original_entries = view.entries;
    let mut value = match policy {
        Some(policy) => super::waits::wire::member_replication::value_with(view, policy),
        None => super::waits::wire::member_replication::local_operator_value(view),
    };
    if let Some(entries) = value["entries"].as_array_mut() {
        for (entry, original) in entries.iter_mut().zip(original_entries) {
            entry["reference"] = json!(entry_reference(analysis, &original.reference.observation_key));
        }
    }
    value
}

/// This is one observed request's context, never an allocator, business service or source-code ownership claim.
/// A withheld statement stays absent even if the surrounding observation retains a native SQL payload.
pub fn participant_for(
    row: &ActivityObservation,
    observed_at: &str,
    qualified_statement: Option<&DefinitionPayload>,
    engine: &culprit_model::EngineId,
) -> Value {
    participant_for_with(row, observed_at, qualified_statement, engine, None)
}

pub(crate) fn participant_for_with(
    row: &ActivityObservation,
    observed_at: &str,
    qualified_statement: Option<&DefinitionPayload>,
    engine: &culprit_model::EngineId,
    policy: Option<SqlDisclosure>,
) -> Value {
    participant_with_authority(
        row,
        observed_at,
        qualified_statement,
        row.has_session_generation_authority_for_engine(engine),
        policy,
    )
}

fn participant_with_authority(
    row: &ActivityObservation,
    observed_at: &str,
    qualified_statement: Option<&DefinitionPayload>,
    session_authority: bool,
    policy: Option<SqlDisclosure>,
) -> Value {
    let statement = qualified_statement
        .filter(|_| row.key.request.is_some() && session_authority)
        .map(|payload| statement_json(payload, policy));
    let code = row.code.as_ref().filter(|_| session_authority).map(|code| code_json(code, policy));
    let mut value = match policy.is_some_and(|policy| !policy.allows_original()) {
        true => json!({
            "actor": culprit_check_kit::presentation::activity::mask_activity_key(&row.key),
            "observed_at": observed_at,
            "scope": row.scope,
            "state": row.state,
            "command": row.command,
            "client": super::mask::shown_client(row.client.as_ref()),
            "database": row.database.as_deref().map(|db| without_secrets(db).into_owned()),
            "idle": row.idle,
            "session_generation_disqualified": !session_authority,
            "statement": statement,
            "code": code,
        }),
        false => json!({
            "actor":row.key, "observed_at":observed_at, "scope":row.scope,
            "state":row.state, "command":row.command, "client":super::mask::shown_client(row.client.as_ref()),"database":row.database,
            "idle":row.idle,"session_generation_disqualified":!session_authority,
            "statement":statement,
            "code":code,
        }),
    };
    if let Some(previous) = row.previous.as_ref().filter(|_| session_authority) {
        let statement = previous.text().map(|text| statement_json(text, policy));
        value["previous"] = json!({"context": previous.context(), "statement": statement});
    }
    value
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
    } else if let Some((_, result)) = source.focused_request_memory_result() {
        if result.source != FocusSourceState::Matched {
            return None;
        }
        &result.focus
    } else {
        return None;
    };
    Some(participant_for(
        &focus.original,
        &focus.original_observed_at,
        Some(&focus.original.statement),
        &focus.target.engine(),
    ))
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

pub fn entry_reference(analysis: &LocalSnapshotAnalysis, key: &str) -> String {
    let capture = &analysis.original().read().origin.capture;
    digest(
        format!(
            "local-snapshot-entry:{}:{}:{}:{key}",
            capture.manifest_sha256.as_str(),
            capture.source_scope_id,
            capture.capture.observation_id
        )
        .as_bytes(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disclosure_probe::{SHOWN_CLIENT, stored_client};
    use culprit_core::{ObservationBody, facts, telemetry::TelemetryRecord};
    use culprit_model::plan::ActivityClient;

    fn stored_request() -> ActivityObservation {
        let (_, records) = crate::capture_fixtures::task_space::task_space_evidence_cases().remove(0);
        let Some(TelemetryRecord::Operational(row)) = records.into_iter().next() else { panic!("no task") };
        let ObservationBody::Engine(facts::EngineFact::Mssql(facts::MssqlFact::TaskSpace(task))) = row.body else {
            panic!("no task")
        };
        task.request.unwrap()
    }

    #[test]
    fn a_saved_batch_never_stands_where_the_statement_would() {
        use culprit_model::{
            NativeIdentity,
            plan::{DefinitionPayload, PayloadUnavailable},
        };
        use culprit_protocol::activity::{CodeContent, CodeIdentity, CodePhase, RequestCode};

        let mut request = stored_request();
        let engine = culprit_portable_roster::engine_ids::MSSQL;
        let shown = |request: &_| {
            let request: &ActivityObservation = request;
            participant_for_with(request, "2026-11-13T10:00:00Z", Some(&request.statement), &engine, None)
        };
        assert_eq!(shown(&request)["code"], Value::Null);
        request.statement_identity = None;
        request.statement = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing };
        let mut with = |content| {
            let identity = CodeIdentity::new(NativeIdentity::new("02AB"));
            request.code = Some(RequestCode { identity, content, phase: CodePhase::Ended });
            let shown = shown(&request);
            assert_eq!(shown["statement"]["availability"], "unavailable");
            shown["code"].clone()
        };
        let text = DefinitionPayload::from_redacted_text("SELECT 1; SELECT 2".into());
        let batch = with(CodeContent::Batch { text });
        assert_eq!((&batch["kind"], &batch["text"]["preview"]), (&json!("batch"), &json!("SELECT 1; SELECT 2")));
        let module = with(CodeContent::module(NativeIdentity::new("7"), Some("dbo.close_day".into()), None));
        assert_eq!((&module["kind"], &module["name"]), (&json!("module"), &json!("dbo.close_day")));
        assert_eq!(with(CodeContent::Unknown), json!({"phase": "ended", "kind": "unknown"}));
    }

    #[test]
    fn nobody_sees_the_password_in_a_stored_clients_name() {
        let mut request = stored_request();
        request.client = Some(ActivityClient { application: Some(stored_client()), user: None, host: None });
        let roster = culprit_portable_roster::builtin_roster();
        let engine = roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
        for policy in [None, Some(SqlDisclosure::redacted(engine))] {
            let shown = participant_for_with(&request, "2026-11-13T10:00:00Z", None, &engine.id(), policy);
            assert_eq!(shown["client"]["application"], SHOWN_CLIENT);
        }
    }
}
