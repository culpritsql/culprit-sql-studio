//! Model SQL redaction shared by plans and captured evidence.

#[cfg(feature = "telemetry")]
pub use culprit_model::sql::redact_finding_label_for_grammar;

pub use culprit_model::sql::{
    SIZED_TYPES, redact_prose_for_grammar, redact_prose_in_mode_for_grammar, redact_sql_for_grammar,
    redact_sql_in_mode_for_grammar, redact_sql_with_grammar, redact_strings_for_grammar, strip_database, strip_parts,
};
