//! A statement link preserves the independently captured definition, namespace and payload availability.
use culprit_model::{
    i18n::Message,
    message,
    plan::{DefinitionPayload, PayloadUnavailable},
    workload::StatementOrigin,
};
use culprit_protocol::DiagnosticEvidenceRef;

const STATEMENT_PREVIEW_CHARACTERS: usize = 512;

pub use culprit_mssql_portable::reports::compilation::{
    QueryStoreDefinitionNamespace, QueryStoreDefinitionRead, QueryStoreStatementBinding,
};

pub type QueryStoreStatementExplanation = culprit_mssql_portable::reports::compilation::QueryStoreStatementExplanation<
    culprit_protocol::DiagnosticEvidenceRef,
>;

/// Domain renderers supply their own prose. The complete verified payload and one preview policy stay shared.
pub struct StatementEvidence<'a> {
    pub binding: QueryStoreStatementBinding,
    pub payload: &'a DefinitionPayload,
    pub origin: StatementOrigin,
    pub monitoring_template_id: Option<String>,
    pub definition: Option<DiagnosticEvidenceRef>,
}

impl StatementEvidence<'_> {
    pub fn explanation(self, explanation: Message) -> QueryStoreStatementExplanation {
        let (preview, preview_truncated, unavailable) = match self.payload {
            DefinitionPayload::Available { text, .. } => {
                let prefix = culprit_model::sql::scanner::template_prefix(
                    text,
                    culprit_mssql_portable::PROFILE.grammar(),
                    STATEMENT_PREVIEW_CHARACTERS,
                );
                (Some(prefix.to_owned()), prefix.len() < text.len(), None)
            }
            DefinitionPayload::Unavailable { reason } => (None, false, Some(*reason)),
        };
        QueryStoreStatementExplanation {
            binding: self.binding,
            definition: self.definition,
            origin: self.origin,
            monitoring_template_id: self.monitoring_template_id,
            preview,
            preview_truncated,
            unavailable,
            unavailable_explanation: unavailable.map(|reason| payload_unavailable(reason).into()),
            explanation: explanation.into(),
        }
    }
}

fn payload_unavailable(reason: PayloadUnavailable) -> Message {
    message!("view.query_store_statement.unavailable", reason = why_unavailable(reason))
}

/// The end of a sentence that says that a text or a plan isn't there.
pub(crate) fn why_unavailable(reason: PayloadUnavailable) -> Message {
    match reason {
        PayloadUnavailable::Missing => message!("engine.cached_plans.reason.missing"),
        PayloadUnavailable::Restricted => message!("engine.cached_plans.reason.restricted"),
        PayloadUnavailable::Encrypted => message!("engine.cached_plans.reason.encrypted"),
        PayloadUnavailable::Oversized => message!("engine.cached_plans.reason.oversized"),
        PayloadUnavailable::RedactionFailed => message!("engine.cached_plans.reason.redaction"),
        PayloadUnavailable::NotCollected => message!("engine.cached_plans.reason.not_collected"),
        PayloadUnavailable::SourceUnavailable => message!("engine.cached_plans.reason.source"),
        PayloadUnavailable::KeptInOriginal => message!("engine.cached_plans.reason.in_original"),
        PayloadUnavailable::NotInTime => message!("engine.cached_plans.reason.not_in_time"),
        PayloadUnavailable::BeingChanged => message!("engine.cached_plans.reason.being_changed"),
        PayloadUnavailable::SeveralStatements => message!("engine.cached_plans.reason.several_statements"),
        PayloadUnavailable::SessionMovedOn => message!("engine.cached_plans.reason.session_moved_on"),
        PayloadUnavailable::NotUnderstood => message!("engine.cached_plans.reason.not_understood"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncates_long_preview_and_explains_unavailable_payload() {
        let prefix = format!("SELECT {} FROM", "order_id, ".repeat(48) + "customer_id");
        let long = format!("{prefix} [customer table with a long private suffix]");
        assert!(prefix.len() < STATEMENT_PREVIEW_CHARACTERS && long.len() > STATEMENT_PREVIEW_CHARACTERS);
        let available = DefinitionPayload::from_redacted_text(long);
        let rendered = StatementEvidence {
            binding: QueryStoreStatementBinding::Captured,
            payload: &available,
            origin: StatementOrigin::Application,
            monitoring_template_id: None,
            definition: None,
        }
        .explanation(Message::from("captured"));
        assert!(rendered.preview_truncated);
        assert_eq!(rendered.preview.as_deref(), Some(prefix.as_str()));
        assert!(rendered.unavailable.is_none());

        let restricted = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Restricted };
        let unavail = StatementEvidence {
            binding: QueryStoreStatementBinding::NotObserved,
            payload: &restricted,
            origin: StatementOrigin::Unknown,
            monitoring_template_id: None,
            definition: None,
        }
        .explanation(Message::from("not observed"));
        assert!(!unavail.preview_truncated);
        assert_eq!(unavail.unavailable, Some(PayloadUnavailable::Restricted));
        assert_eq!(
            unavail.unavailable_explanation.as_deref(),
            Some(payload_unavailable(PayloadUnavailable::Restricted).render().as_str())
        );
    }

    #[test]
    fn an_oversized_unicode_identifier_is_withheld_before_preview_selection() {
        let payload = DefinitionPayload::sql_with_grammar(
            &format!("SELECT [{}] FROM dbo.orders", "界".repeat(600)),
            culprit_mssql_portable::PROFILE.grammar(),
        );
        let DefinitionPayload::Available { text, .. } = payload else { panic!("expected masked statement") };
        assert_eq!(text, "SELECT … FROM dbo.orders");
    }

    #[test]
    fn captured_origin_and_unicode_preview_use_the_existing_payload_and_character_limit() {
        for origin in
            [StatementOrigin::Application, StatementOrigin::CulpritMonitoring, StatementOrigin::EngineInternal]
        {
            let expected_template = (origin == StatementOrigin::CulpritMonitoring)
                .then(|| culprit_model::plan::digest(b"original-capture-monitoring-template"));
            let columns = (0..44).map(|i| format!("[界{i:07}],")).collect::<String>();
            let payload = DefinitionPayload::sql_with_grammar(
                &format!(
                    "SELECT 'private-captured-canary' AS secret, {columns}amount FROM dbo.orders OPTION(RECOMPILE)"
                ),
                culprit_mssql_portable::PROFILE.grammar(),
            );
            let statement = StatementEvidence {
                binding: QueryStoreStatementBinding::Captured,
                payload: &payload,
                origin,
                monitoring_template_id: expected_template.clone(),
                definition: None,
            }
            .explanation(Message::from("captured"));
            assert_eq!(statement.binding, QueryStoreStatementBinding::Captured);
            assert_eq!(statement.origin, origin);
            assert_eq!(statement.monitoring_template_id, expected_template);
            assert!(statement.preview_truncated);
            let preview = statement.preview.as_deref().unwrap();
            assert_eq!(preview, format!("SELECT '?' AS secret, {columns}amount"));
            assert_eq!(preview.chars().count(), STATEMENT_PREVIEW_CHARACTERS);
            assert!(preview.len() > STATEMENT_PREVIEW_CHARACTERS);
            assert!(!preview.contains("private-captured-canary"));
        }
    }
}
