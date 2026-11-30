//! Pure retained-evidence, catalog, and incident synthesis without database drivers, collectors, or credentials.
pub mod archived_advice;
pub mod checks_synthesis;
pub mod collected_context;
pub mod collected_evidence;
pub mod collected_resources;
pub mod incident_history;
pub mod operational_reports;

pub use checks_synthesis::{BUILTIN_RULES_VERSION, ChecksSynthesizer};
