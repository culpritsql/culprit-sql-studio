//! Model SQL redaction shared by plans and captured evidence.

// bridge(core-cut): removed by the Core re-export sweep
pub use culprit_model::sql::{
    redact_finding_label_for_grammar, redact_prose_for_grammar, redact_prose_in_mode_for_grammar,
    redact_sql_for_grammar, redact_sql_in_mode_for_grammar, redact_strings_for_grammar, strip_database, strip_parts,
};
