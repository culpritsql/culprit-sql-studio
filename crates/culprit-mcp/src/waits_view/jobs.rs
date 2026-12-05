//! Publish the owner-qualified typed rows from the admitted original.
use culprit_core::{ResolvedSnapshot, Result};
use culprit_model::presentation::section::public_jobs;
use serde_json::{Value, json};

const ENTRY_LIMIT: usize = 5;

pub(super) fn attach(response: &mut Value, snapshot: &ResolvedSnapshot<'_>) -> Result<()> {
    if let Some(section) = culprit_core::analysis::jobs::published_section(*snapshot)? {
        let mut section = public_jobs(&section);
        let available = section.rows.len();
        section.rows.truncate(ENTRY_LIMIT);
        response["job_rows"] = json!({"available": available, "presented": section.rows.len()});
        response["job_section"] = json!(section);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
