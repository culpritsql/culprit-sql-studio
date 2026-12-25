//! Statement layout, SQL, and row decoders live in Knowledge.
#[cfg(any(test, feature = "native-test-support"))]
pub use crate::statements::guarded_columns;
pub use crate::statements::{
    Layout, counter_epoch, counters, may_exceed, query, scan_identity_group, scan_identity_projection, selected_work,
    selection, statements_base, statements_base_legacy, survey_sql, validate_guarded_counters, validate_guarded_sample,
};
#[cfg(test)]
pub use crate::statements::{TEMP_WRITE_TIME_COLUMN, catalog, scan_identity, temporary_projection, temporary_work};
pub use crate::statements::{definition, validate_guarded_definition};

#[cfg(test)]
mod tests;
