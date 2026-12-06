//! SQL Server's pure Showplan XML masker lives with its portable codec.

// bridge(core-cut): removed by the Core re-export sweep
pub use culprit_mssql_portable::plan::showplan::is_showplan_xml_document;
pub(in crate::redact) use culprit_mssql_portable::plan::showplan::{redact_showplan, redaction_failed};
#[cfg(test)]
pub(crate) use culprit_mssql_portable::plan::showplan::{test_xml_attribute, test_xml_element_text};
