//! Generic retained-evidence replay. The native composition supplies admitted record meaning.

pub mod checks_synthesis;
pub mod collected_context;
pub mod evaluation;
pub mod operational_reports;
pub mod report_parts;
pub mod runtime_window;

pub use culprit_protocol::{synthesis_archived_advice as archived_advice, synthesis_output_budget::OutputBudget};
