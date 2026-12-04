//! Attach the owner's interpretation to the concrete native read.
use super::*;

impl ClickhouseFact {
    pub(crate) fn request_work_entry(&self) -> culprit_model::Result<crate::CurrentRequestWorkEntry> {
        use crate::analysis::current_request_work::build_entry;
        use culprit_check_kit::request_work::RequestWorkDetails;
        use culprit_clickhouse_knowledge::health;
        use culprit_model::Metric;
        use culprit_model::{Error, locate_error, t};
        let Self::CurrentRequestWork(row) = self else {
            return Err(locate_error!(Error::invalid(t!("view.current_request_work.invalid"))));
        };
        let declared = row.declared()?;
        let words = health::word_request_work(&declared);
        Ok(build_entry(
            declared.key()?,
            declared.observed_at,
            declared.actor,
            declared.database,
            row.scope,
            declared.statement_identity,
            declared.statement,
            words.title,
            RequestWorkDetails {
                explanation: words.explanation,
                metrics: words.metrics.into_iter().map(|(key, text)| Metric::said_text(key, text)).collect(),
                investigation: words.investigation,
                verify: words.verify,
            },
        ))
    }
}
