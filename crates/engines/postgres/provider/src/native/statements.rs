//! Statement layout, SQL, and row decoders live in Knowledge.
#[cfg(any(test, feature = "native-test-support"))]
pub use culprit_postgres_knowledge::statements::GUARDED_COLUMNS;
pub(crate) use culprit_postgres_knowledge::statements::{
    Layout, counters, query, scan_identity_group, scan_identity_projection, statements_base, statements_base_legacy,
    validate_guarded_counters, validate_guarded_sample,
};
#[cfg(test)]
pub(crate) use culprit_postgres_knowledge::statements::{
    TEMP_WRITE_TIME_COLUMN, catalog, scan_identity, temporary_projection, temporary_work,
};
pub use culprit_postgres_knowledge::statements::{definition, validate_guarded_definition};

#[cfg(test)]
mod tests;
