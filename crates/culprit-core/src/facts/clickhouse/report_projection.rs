//! Attach the owner's interpretation to the concrete native read.
use super::*;

pub(crate) trait RequestWorkReport {
    fn request_work_entry(&self) -> culprit_model::Result<crate::CurrentRequestWorkEntry>;
}

impl RequestWorkReport for ClickhouseFact {
    fn request_work_entry(&self) -> culprit_model::Result<crate::CurrentRequestWorkEntry> {
        use crate::analysis::current_request_work::build_entry;
        use culprit_clickhouse_knowledge::health;
        use culprit_model::{Error, locate_error, t};

        let ClickhouseFact::CurrentRequestWork(row) = self else {
            return Err(locate_error!(Error::invalid(t!("view.current_request_work.invalid"))));
        };
        let key = row.key()?;
        let words = health::word_request_work(row);
        Ok(build_entry(
            key,
            row.observed_at.clone(),
            row.actor.clone(),
            row.database.clone(),
            ActivityScopeBasis::SessionDatabase,
            row.statement_identity.clone(),
            row.statement.clone(),
            words.title,
            words.details,
        ))
    }
}
