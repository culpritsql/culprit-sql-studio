//! Declared SQLite reads and pure interpretation of their typed results.
//! The provider supplies the native session, authenticates the source, and settles the read.

#[cfg(test)]
mod bindings;

pub use check_list::SqliteCheck;
use culprit_protocol::CollectionStop;
pub use culprit_sqlite_portable::ID;

pub mod analysis_policy;
pub mod catalog;
pub mod catalog_section;
mod check_list;
pub mod checks;
pub mod evidence;
pub mod file;
pub mod foreign_key_words;
pub mod foreign_keys;
pub mod guidance;
mod own_answers;
pub mod own_catalog;
pub mod own_checks;
mod own_health;
pub mod own_policies;
pub mod own_rows;
mod own_saved_catalog;
pub mod own_scans;
pub mod plan_labels;
pub mod reads;
pub mod retained_catalog;
pub mod scan;
pub mod selected;
pub mod session;
pub mod sql_lint;
pub mod wait_policy;

fn invalid() -> culprit_model::Error {
    CollectionStop::InvalidPage.error()
}

fn label(value: &str) -> bool {
    culprit_model::ids::valid_evidence_key(value) && !value.trim().is_empty()
}

#[cfg(test)]
mod tests;
