//! What a source recorded of each query in one closed interval, so that they can be ranked. A query whose text is missing
//! can't be shown, but its work is as real as the work of the others.
use super::{BoundDefinitions, Plan};
use culprit_model::{
    Result,
    derived_diagnosis::runtime::{CapturedTotals, CountedWaits, MeasurementRules},
    identity::NativePlanIdentity,
    runtime_measurement::{RuntimeMeasurement, StatementReferences, WaitMeasurement},
    workload::{
        StatementOrigin,
        family::{RecordedInterval, RecordedPeriod, RecordedQuery, RecordedWork, UndescribedQuery},
        share::OmittedStatements,
    },
};
use culprit_protocol::query_definitions::QueryDefinition;
use std::collections::BTreeMap;

pub(super) enum Measurement<'a, Pages> {
    Runtime(&'a RuntimeMeasurement<Pages>),
    Wait(&'a WaitMeasurement),
}

impl<'a, Pages> Measurement<'a, Pages> {
    pub fn references(&self) -> &'a StatementReferences {
        match self {
            Self::Runtime(row) => &row.key.references,
            Self::Wait(wait) => &wait.key.references,
        }
    }
}

struct QueryRows<'a, Pages> {
    definition: Option<&'a QueryDefinition>,
    /// By the ID of their definition.
    plans: BTreeMap<&'a str, &'a NativePlanIdentity>,
    runtime: Vec<&'a RuntimeMeasurement<Pages>>,
    waits: Vec<&'a WaitMeasurement>,
}

/// `whole` is the work of all these measurements and of the `unlisted` statements together. The result is `None` when the
/// work of one query can't be counted, because then the others would look larger than they are.
pub(super) fn recorded<'a, Pages: 'a>(
    whole: RecordedPeriod,
    unlisted: Option<OmittedStatements>,
    measurements: impl IntoIterator<Item = Measurement<'a, Pages>>,
    resolve: impl Fn(&StatementReferences) -> Result<BoundDefinitions<'a>>,
    rules: MeasurementRules,
    waits: impl Fn(Vec<&'a WaitMeasurement>) -> Option<CountedWaits>,
) -> Result<Option<RecordedInterval<'a>>> {
    let mut queries = BTreeMap::<Option<&str>, QueryRows<'a, Pages>>::new();
    for measurement in measurements {
        let references = measurement.references();
        let bound = resolve(references)?;
        if bound.query.is_some_and(|query| query.origin.excludes_application_work()) {
            continue;
        }
        let id = references.query.as_ref().and_then(|query| query.definition_id.as_deref());
        let query = queries.entry(id).or_insert_with(|| QueryRows {
            definition: bound.query,
            plans: BTreeMap::new(),
            runtime: Vec::new(),
            waits: Vec::new(),
        });
        query.plans.extend(bound.plan.map(|Plan { id, identity, .. }| (id, identity)));
        match measurement {
            Measurement::Runtime(row) => query.runtime.push(row),
            Measurement::Wait(wait) => query.waits.push(wait),
        }
    }
    let mut recorded = RecordedInterval { whole, queries: vec![], undescribed: vec![], unlisted };
    for query in queries.into_values() {
        let totals = CapturedTotals::from_measurements(&recorded.whole.interval, query.runtime, rules, |_| Ok(None))?;
        let Some(work) = totals.and_then(|totals| totals.with_waits(waits(query.waits)).work()) else {
            return Ok(None);
        };
        let identity = query.definition.map(|definition| &definition.identity);
        // Only a definition says that a query is the application's. The rest may be the source's own work.
        match query.definition.filter(|definition| definition.origin == StatementOrigin::Application) {
            Some(definition) => recorded.queries.push(described(definition, query.plans, work)),
            None => recorded.undescribed.push(UndescribedQuery { query: identity, work, is_nested: false }),
        }
    }
    Ok(Some(recorded))
}

fn described<'a>(
    definition: &'a QueryDefinition,
    plans: BTreeMap<&'a str, &'a NativePlanIdentity>,
    work: RecordedWork,
) -> RecordedQuery<'a> {
    let text = definition.sql.whole_text();
    let plans = plans.into_values().collect();
    RecordedQuery { query: &definition.identity, context: &definition.context, text, plans, work }
}

#[cfg(test)]
mod tests;
