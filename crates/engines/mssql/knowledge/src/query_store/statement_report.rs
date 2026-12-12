//! A statement link preserves the independently captured definition, namespace and payload availability.
use culprit_model::{
    plan::{DefinitionPayload, PayloadUnavailable},
    t,
    workload::StatementOrigin,
};
use culprit_protocol::DiagnosticEvidenceRef;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

const STATEMENT_PREVIEW_CHARACTERS: usize = 512;

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct QueryStoreDefinitionRead {
    pub namespace: QueryStoreDefinitionNamespace,
    /// Selected authenticated manifest rows, never the entire Query Store query population.
    pub selected_rows: u32,
    pub observed_rows: u32,
    pub read_complete: bool,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum QueryStoreDefinitionNamespace {
    Matched,
    Unverified,
    Changed,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum QueryStoreStatementBinding {
    Captured,
    Matched,
    NotObserved,
    SourceUnverified,
    SourceChanged,
    /// The original runtime reference did not retain a complete native query incarnation.
    IdentityUnavailable,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct QueryStoreStatementExplanation {
    pub binding: QueryStoreStatementBinding,
    pub definition: Option<DiagnosticEvidenceRef>,
    pub origin: StatementOrigin,
    pub monitoring_template_id: Option<String>,
    pub preview: Option<String>,
    /// Presentation truncation of a complete verified body. A warehouse prefix never supplies this authority.
    pub preview_truncated: bool,
    pub unavailable: Option<PayloadUnavailable>,
    /// Rust-rendered availability; surfaces retain the typed reason without duplicating its vocabulary.
    pub unavailable_explanation: Option<String>,
    pub explanation: String,
}

/// Domain renderers supply their own prose. The complete verified payload and one preview policy stay shared.
pub struct StatementEvidence<'a> {
    pub binding: QueryStoreStatementBinding,
    pub payload: &'a DefinitionPayload,
    pub origin: StatementOrigin,
    pub monitoring_template_id: Option<String>,
    pub definition: Option<DiagnosticEvidenceRef>,
}

impl StatementEvidence<'_> {
    pub fn explanation(self, explanation: String) -> QueryStoreStatementExplanation {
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
            unavailable_explanation: unavailable.map(payload_unavailable),
            explanation,
        }
    }
}

fn payload_unavailable(reason: PayloadUnavailable) -> String {
    let reason = match reason {
        PayloadUnavailable::Missing => t!("engine.cached_plans.reason.missing"),
        PayloadUnavailable::Restricted => t!("engine.cached_plans.reason.restricted"),
        PayloadUnavailable::Encrypted => t!("engine.cached_plans.reason.encrypted"),
        PayloadUnavailable::Oversized => t!("engine.cached_plans.reason.oversized"),
        PayloadUnavailable::RedactionFailed => t!("engine.cached_plans.reason.redaction"),
        PayloadUnavailable::NotCollected => t!("engine.cached_plans.reason.not_collected"),
        PayloadUnavailable::SourceUnavailable => t!("engine.cached_plans.reason.source"),
    };
    t!("view.query_store_statement.unavailable", reason = reason)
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
        .explanation("captured".into());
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
        .explanation("not observed".into());
        assert!(!unavail.preview_truncated);
        assert_eq!(unavail.unavailable, Some(PayloadUnavailable::Restricted));
        assert_eq!(unavail.unavailable_explanation, Some(payload_unavailable(PayloadUnavailable::Restricted)));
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
            .explanation("captured".into());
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
