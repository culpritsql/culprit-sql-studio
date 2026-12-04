use crate::analysis::views::current_request_work::{Details, build_entry};
use crate::{
    CurrentRequestWorkEntry, ObservationBody,
    facts::{ClickhouseFact, EngineFact},
    telemetry::CurrentRequestWorkProfile,
};
use culprit_clickhouse_knowledge::health;
use culprit_model::{Metric, Result};

pub(crate) fn not_observed_summary(profile: CurrentRequestWorkProfile) -> Option<String> {
    (profile == CurrentRequestWorkProfile::ClickHouseProcess).then(health::absent_request_work)
}

pub(crate) fn try_entry(body: &ObservationBody) -> Option<Result<CurrentRequestWorkEntry>> {
    let ObservationBody::Engine(EngineFact::Clickhouse(ClickhouseFact::CurrentRequestWork(row))) = body else {
        return None;
    };
    Some((|| {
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
            Details {
                explanation: words.explanation,
                metrics: words.metrics.into_iter().map(|(key, text)| Metric::said_text(key, text)).collect(),
                investigation: words.investigation,
                verify: words.verify,
            },
        ))
    })())
}
