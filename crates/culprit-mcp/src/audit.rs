//! One row joins the effect owner's receipt with the disposition of the response.
use crate::tools::AuditFields;
use culprit_core::{Error, t};
use culprit_workspace::{AuditEntry, AuditOutcome, EffectReceipt, RequestOperation, RequestSettlement, Workspace};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio::sync::mpsc::UnboundedReceiver;

struct Failure {
    outcome: AuditOutcome,
    message: String,
}

fn error_code_str(code: culprit_core::ErrorCode) -> &'static str {
    match code {
        culprit_core::ErrorCode::InvalidInput => "invalid_input",
        culprit_core::ErrorCode::NotFound => "not_found",
        culprit_core::ErrorCode::ConnectionFailed => "connection_failed",
        culprit_core::ErrorCode::AuthFailed => "auth_failed",
        culprit_core::ErrorCode::PermissionDenied => "permission_denied",
        culprit_core::ErrorCode::Timeout => "timeout",
        culprit_core::ErrorCode::Unsupported => "unsupported",
        culprit_core::ErrorCode::QueryFailed => "query_failed",
        culprit_core::ErrorCode::Internal => "internal",
        culprit_core::ErrorCode::ConfirmationRequired => "confirmation_required",
    }
}

fn safe_audit_error_message(error: &Error) -> String {
    let code = error_code_str(error.code);
    if let culprit_model::i18n::Message::Catalog { key, .. } = error.message_source() {
        let key_text = culprit_model::i18n::catalog_key_text(culprit_model::i18n::borrow_catalog_key(&key));
        if culprit_model::i18n::has_registered_catalog_key(key_text) {
            return format!("{code}: {key_text}");
        }
    }
    code.to_owned()
}

impl From<&Error> for Failure {
    fn from(error: &Error) -> Self {
        let outcome = if error.code == culprit_core::ErrorCode::PermissionDenied {
            AuditOutcome::Denied
        } else {
            AuditOutcome::Error
        };
        Self { outcome, message: safe_audit_error_message(error) }
    }
}

#[derive(Default)]
struct ResponseState {
    operation: Option<Result<(), Failure>>,
    delivered: bool,
}

impl ResponseState {
    fn disposition(self, settlement: RequestSettlement) -> (AuditOutcome, Option<String>) {
        if settlement.pending_approval {
            return (AuditOutcome::Error, Some(t!("mcp.audit.interrupted")));
        }
        if let Some(withheld) = settlement.withheld_statement_message() {
            return if settlement.receipt == Some(EffectReceipt::ApprovedReadCompleted) {
                let completed = t!("mcp.audit.read_completed");
                (AuditOutcome::Ok, Some(format!("{completed} {withheld}")))
            } else {
                (AuditOutcome::Error, Some(withheld))
            };
        }
        let completed = matches!(self.operation, Some(Ok(())));
        let receipt = match settlement.receipt {
            Some(EffectReceipt::MarkWritten) => Some(t!("mcp.audit.mark_written")),
            Some(EffectReceipt::ReportSaved) => Some(t!("mcp.audit.report_saved")),
            Some(EffectReceipt::AwaitingReport) => Some(t!("mcp.audit.publication_incomplete")),
            Some(EffectReceipt::PartialReport) => Some(t!("mcp.audit.partial_report")),
            Some(EffectReceipt::ApprovedReadCompleted) => Some(t!("mcp.audit.read_completed")),
            Some(EffectReceipt::MeasurementsCached) => Some(t!("mcp.audit.measurements_cached")),
            Some(EffectReceipt::MeasurementsNotCached) => Some(t!("mcp.audit.measurements_not_cached")),
            Some(EffectReceipt::CachedMeasurements) => Some(t!("mcp.audit.cached_measurements")),
            None => None,
        };
        let partial = matches!(settlement.receipt, Some(EffectReceipt::PartialReport | EffectReceipt::AwaitingReport));
        if receipt.is_some() || completed || settlement.presentation_failed {
            let mut notes = Vec::new();
            if settlement.query_log_linked {
                notes.push(t!("mcp.audit.query_log_linked"));
            }
            notes.extend(receipt);
            if !self.delivered || (!partial && !completed) {
                notes.push(t!("mcp.audit.undelivered"));
            }
            let outcome = if partial { AuditOutcome::Error } else { AuditOutcome::Ok };
            return (outcome, (!notes.is_empty()).then(|| notes.join(" ")));
        }
        let failure = settlement.failure.as_ref().map(Failure::from).or_else(|| self.operation.and_then(Result::err));
        if let Some(failure) = failure {
            return (failure.outcome, Some(failure.message));
        }
        // Orderly teardown runs after the effect owners, including blocking writers and approval withdrawal.
        // A killed process cannot run this fallback. An unresolved commit cannot attest cancellation.
        let message = if settlement.commit_started {
            t!("mcp.audit.interrupted")
        } else {
            culprit_core::telemetry::CollectionStop::Cancelled.error().message
        };
        (AuditOutcome::Error, Some(message))
    }
}

#[derive(Clone, Default)]
pub(super) struct RequestAudit(Arc<Mutex<ResponseState>>);

impl RequestAudit {
    pub(super) fn start(
        ws: Arc<Workspace>,
        client: &str,
        tool: &str,
        mut staged: UnboundedReceiver<AuditFields>,
    ) -> (Self, RequestOperation) {
        let started = Instant::now();
        let client = client.to_owned();
        let tool = tool.to_owned();
        let audit = Self::default();
        let state = audit.0.clone();
        let request = RequestOperation::observed(move |settlement| {
            staged.close();
            let admitted = settlement.workers_admitted;
            let response = std::mem::take(&mut *state.lock().unwrap_or_else(std::sync::PoisonError::into_inner));
            let (outcome, message) = culprit_core::i18n::scope("en", || response.disposition(settlement));
            let mut entry = AuditEntry {
                ts: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                client,
                tool,
                outcome,
                message,
                duration_ms: (started.elapsed().as_secs_f64() * 10_000.0).round() / 10.0,
                connection: None,
                sql: None,
                sql_len: None,
                sql_fingerprint: None,
                with_indexes: None,
            };
            let mut pre_redacted = false;
            if admitted {
                while let Ok(update) = staged.try_recv() {
                    match update {
                        AuditFields::Connection(name) => entry.connection = Some(name),
                        AuditFields::Statement { sql, sql_len, raw_for_fingerprint, indexes } => {
                            entry.sql = Some(sql);
                            entry.sql_len = Some(sql_len);
                            entry.sql_fingerprint = ws.audit_sql_fingerprint(&raw_for_fingerprint);
                            entry.with_indexes = indexes;
                            pre_redacted = true;
                        }
                    }
                }
            }
            let write = if pre_redacted { ws.audit_redacted(&entry) } else { ws.audit(&entry) };
            if write.is_err() {
                warn_audit_unavailable();
            }
        });
        (audit, request)
    }

    pub(super) fn completed(&self, error: Option<&Error>) {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner).operation =
            Some(error.map_or(Ok(()), |error| Err(Failure::from(error))));
    }

    pub(super) fn delivered(&self) {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner).delivered = true;
    }
}

fn warn_audit_unavailable() {
    static WARNED: std::sync::Once = std::sync::Once::new();
    WARNED.call_once(|| {
        use std::io::Write;
        let message = culprit_core::i18n::scope("en", || t!("mcp.audit.write_failed"));
        let _ = writeln!(std::io::stderr().lock(), "{message}");
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn poisoned_audit_lock_recovers_without_panicking() {
        let audit = RequestAudit::default();
        let poisoned = audit.0.clone();
        let _ = std::thread::spawn(move || {
            let _guard = poisoned.lock().unwrap();
            panic!("intentional poison");
        })
        .join();
        assert!(audit.0.is_poisoned());
        audit.completed(None);
        audit.delivered();
        let state = audit.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        assert!(matches!(state.operation, Some(Ok(()))));
        assert!(state.delivered);
    }

    #[test]
    fn safe_audit_error_message_rejects_unregistered_catalog_keys() {
        let forged = Error::new(
            culprit_core::ErrorCode::InvalidInput,
            culprit_model::i18n::Message::catalog("SELECT 'audit-secret-canary'", &[]),
        );
        let logged = safe_audit_error_message(&forged);
        assert_eq!(logged, "invalid_input", "unregistered catalog key must not enter audit log: {logged}");
        assert!(!logged.contains("audit-secret-canary"));

        let registered = Error::not_found(culprit_model::message!(
            "mcp.error.no_finding",
            id = "missing-index:public.orders",
            connection = "prod"
        ));
        assert_eq!(safe_audit_error_message(&registered), "not_found: mcp.error.no_finding");
    }
}
