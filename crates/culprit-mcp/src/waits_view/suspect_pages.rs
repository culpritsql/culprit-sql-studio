//! Publish the same section for a saved report and a local native read.
use culprit_core::{
    GenericSection, Report,
    reports::suspect_pages::{SECTION_ID, public_section},
};
use serde_json::Value;

pub(super) fn attach(response: &mut Value, report: &Report) {
    if let Some(history) = report.section(SECTION_ID) {
        response[SECTION_ID] = value(history);
    }
}

pub(crate) fn value(report: &GenericSection) -> Value {
    serde_json::to_value(public_section(report)).expect("suspect pages section is serializable")
}

#[cfg(test)]
mod tests;
