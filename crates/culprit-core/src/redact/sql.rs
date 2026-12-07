//! Model SQL redaction shared by plans and captured evidence.

// bridge(core-cut): removed by the Core re-export sweep
pub use culprit_model::sql::{
    MAX_REDACT_TOKENS, ProseSource, RedactLimit, redact_expression_checked, redact_expression_for_grammar,
    redact_prose_checked, redact_prose_for_grammar, redact_prose_in_mode_for_grammar, redact_sql_checked,
    redact_sql_for_grammar, redact_sql_in_mode_for_grammar, redact_strings_for_grammar, strip_database,
};
