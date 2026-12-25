//! One bounded SQL excerpt and native-unavailability wording for observation output.
pub use culprit_check_kit::presentation::statement::*;

#[cfg(test)]
mod tests {
    use culprit_model::plan::DefinitionPayload;
    use serde_json::json;

    use super::{PUBLIC_PREVIEW_CHARS, public_json_with};

    #[test]
    fn a_redacted_sql_preview_ends_between_complete_tokens() {
        let engine =
            culprit_portable_roster::builtin_roster().require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
        let policy = culprit_model::disclosure::SqlDisclosure::redacted(engine);
        let prefix = format!("SELECT {} FROM", "order_id, ".repeat(48) + "customer_id");
        let text = format!("{prefix} [customer table with a long private suffix] WHERE token='private'");
        assert!(prefix.chars().count() < PUBLIC_PREVIEW_CHARS && text.chars().count() > PUBLIC_PREVIEW_CHARS);
        let payload = DefinitionPayload::from_redacted_text(text);
        let output = public_json_with(&payload, policy);
        assert_eq!(output, json!({"availability":"available","preview":prefix,"preview_truncated":true}));
    }
}
