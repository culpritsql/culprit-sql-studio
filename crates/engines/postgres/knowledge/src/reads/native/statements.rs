//! Statement layout, SQL, and row decoders live in Knowledge.
#[cfg(any(test, feature = "native-test-support"))]
pub use crate::statements::GUARDED_COLUMNS;
pub use crate::statements::{
    Layout, Selection, counters, may_exceed, query, scan_identity_group, scan_identity_projection, selection,
    statements_base, statements_base_legacy, survey_sql, validate_guarded_counters, validate_guarded_sample,
};
#[cfg(test)]
pub use crate::statements::{TEMP_WRITE_TIME_COLUMN, catalog, scan_identity, temporary_projection, temporary_work};
pub use crate::statements::{definition, validate_guarded_definition};

#[cfg(test)]
mod tests;
