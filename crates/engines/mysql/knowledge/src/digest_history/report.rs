//! What the statement report has to know about the digests of MySQL and MariaDB.
//!
//! The server counts a run when it ends, and then all of its time at once. So an hour can have more time of a statement
//! than the hour is long, and a statement that is still running is missing from it.
use super::{CountedDigests, LOCK_TIME_METRIC, MYSQL_DIGEST_SOURCE, ROWS_EXAMINED_KEY, matches_schema, reading};
use crate::{invalid, reads::native::statements::lock_waits};
use culprit_check_kit::statement_report::{CountedServer, Definition, KeptPlans};
use culprit_model::{
    EngineId, MeasurementScope, Result, WaitClass,
    plan::DefinitionPayload,
    runtime_measurement::{RuntimeMetricKey, StatementCounter},
    waits::WaitStat,
    workload::RecordedWaits,
};
use culprit_mysql_portable::PLAN_POLICY;
use culprit_protocol::StatementCounterSample;
use std::convert::Infallible;

impl CountedServer for CountedDigests {
    const ENGINE: EngineId = crate::ID;
    const SOURCE: &'static str = MYSQL_DIGEST_SOURCE;
    const SCOPE: MeasurementScope = MeasurementScope::Database;
    const HAS_ROLE: bool = true;
    const KEPT_PLANS: Option<KeptPlans> = None;
    type Statements = Self;
    /// The default database of the sessions that ran them.
    type Owner<'a> = &'a str;
    type Costs = Infallible;

    fn owner(sample: &StatementCounterSample) -> Result<&str> {
        let schema = sample.identity.qualifiers.get("schema").filter(|_| sample.scope == Self::SCOPE);
        schema.filter(|schema| matches_schema(&sample.identity, schema)).map(String::as_str).ok_or_else(invalid)
    }

    fn wait(totals: &[StatementCounter]) -> Option<WaitStat> {
        lock_waits(lock_ms(totals)).into_iter().next()
    }

    /// The server adds up no other wait for a digest.
    fn recorded_waits(totals: &[StatementCounter]) -> Option<RecordedWaits> {
        Some(RecordedWaits { known_ms: [(WaitClass::Lock, lock_ms(totals)?)].into(), unassigned_ms: 0.0 })
    }

    /// A digest has no comments, so it can't say who sent it. But monitoring reads only the server's own tables, and that
    /// can be seen from the text.
    fn is_application(definition: &Definition<'_>) -> bool {
        let DefinitionPayload::Available { text, .. } = definition.sql else { return false };
        !definition.origin.excludes_application_work()
            && !PLAN_POLICY.is_monitoring_text(crate::digest_text::word_and_statement(text).1)
    }

    fn rows_examined(totals: &[StatementCounter]) -> Option<f64> {
        rows(totals, ROWS_EXAMINED_KEY)
    }

    fn rows_changed(totals: &[StatementCounter]) -> Option<f64> {
        rows(totals, reading::ROWS_AFFECTED_KEY)
    }
}

fn native<'a>(totals: &'a [StatementCounter], name: &str) -> Option<&'a StatementCounter> {
    totals.iter().find(|counter| matches!(&counter.key, RuntimeMetricKey::Native(key) if key == name))
}

fn lock_ms(totals: &[StatementCounter]) -> Option<f64> {
    native(totals, LOCK_TIME_METRIC)?.milliseconds()
}

fn rows(totals: &[StatementCounter], name: &str) -> Option<f64> {
    native(totals, name)?.total.exact_real()
}

#[cfg(test)]
mod tests;
