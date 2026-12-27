//! Controlled native query histories for warehouse and archive window comparisons.

use crate::capture_fixtures::query_cohorts::{QueryCohortCase, query_cohort_evidence};
use culprit_core::telemetry::*;
use culprit_model::workload::RuntimePopulationMembership;
use culprit_model::{
    identity::{NativePlanIdentity, NativeQueryIdentity},
    runtime_measurement::{MeasurementValue, NativeMeasurementKey, RuntimeMetricKey},
    time::TelemetryInterval,
};
use culprit_protocol::CollectionTarget;
use culprit_protocol::PublishedResourceWindow;
use culprit_protocol::query_definitions::NativeDefinitionIdentity;

/// Hour 24 is the first one of the next day.
pub fn window(from: u32, until: u32) -> PublishedResourceWindow {
    let day = |hour: u32| format!("2020-01-{:02}T{:02}:00:00Z", 1 + hour / 24, hour % 24);
    PublishedResourceWindow { from: day(from), until: day(until) }
}

pub fn case(hour: u32, epoch: Option<&str>) -> (CollectionDescription, Vec<TelemetryRecord>) {
    case_until(hour, hour + 1, epoch)
}

pub fn case_until(hour: u32, until: u32, epoch: Option<&str>) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let (mut source, mut rows) = query_cohort_evidence(QueryCohortCase::PlanVariation);
    let CollectionTarget::Database(database) = &mut source.target else { panic!() };
    database.incarnation = epoch.map(str::to_owned);
    move_interval(&mut source, &mut rows, hour, until);
    rebind(&source, &mut rows);
    (source, rows)
}

pub fn move_interval(source: &mut CollectionDescription, rows: &mut [TelemetryRecord], from: u32, until: u32) {
    let SourceObservation::QueryHistory(history) = &mut source.observation else { panic!() };
    history.interval = TelemetryInterval {
        native_id: format!("native-hour-{from}"),
        from: window(from, until).from,
        until: window(from, until).until,
    };
    if let Some(catalog) = &mut history.population_catalog
        && let RuntimePopulationMembership::ObservedWindow { from: start, until: end } = &mut catalog.membership
    {
        *start = culprit_model::UtcInstant::parse(&history.interval.from).unwrap();
        *end = culprit_model::UtcInstant::parse(&history.interval.until).unwrap();
    }
    let delta = chrono::Duration::hours(i64::from(from) - 6);
    for runtime in rows.iter_mut().filter_map(|row| match row {
        TelemetryRecord::QueryRuntime(runtime) => Some(runtime),
        _ => None,
    }) {
        for value in [&mut runtime.first_execution_at, &mut runtime.last_execution_at].into_iter().flatten() {
            *value = (chrono::DateTime::parse_from_rfc3339(value).unwrap() + delta).to_rfc3339();
        }
    }
}

/// The hash of its text is what makes a recorded query a statement that can be ranked.
pub fn hash_queries(source: &CollectionDescription, rows: &mut [TelemetryRecord], hash: &str) {
    for row in &mut *rows {
        let qualifiers = match row {
            TelemetryRecord::QueryDefinition(query) => &mut query.identity.qualifiers,
            TelemetryRecord::PlanDefinition(plan) => &mut plan.identity.query.qualifiers,
            TelemetryRecord::QueryRuntime(runtime) => {
                &mut runtime.key.references.query.as_mut().unwrap().native.qualifiers
            }
            TelemetryRecord::QueryWaits(wait) => &mut wait.key.references.query.as_mut().unwrap().native.qualifiers,
            _ => panic!("a recorded hour has only these rows"),
        };
        qualifiers.insert("query_hash".into(), hash.into());
    }
    rebind(source, rows);
}

pub fn rebind(source: &CollectionDescription, rows: &mut [TelemetryRecord]) {
    for row in rows {
        match row {
            TelemetryRecord::QueryDefinition(query) => query.id = query.identity.definition_id(source).unwrap(),
            TelemetryRecord::PlanDefinition(plan) => {
                plan.id = plan.identity.definition_id(source).unwrap();
                plan.query_definition_id = Some(plan.identity.query.definition_id(source).unwrap());
            }
            TelemetryRecord::QueryRuntime(runtime) => rebind_key(source, &mut runtime.key),
            TelemetryRecord::QueryWaits(wait) => rebind_key(source, &mut wait.key),
            _ => panic!("controlled query corpus contains only its original four families"),
        }
    }
}

fn rebind_key(source: &CollectionDescription, key: &mut NativeMeasurementKey) {
    let query = key.references.query.as_mut().unwrap();
    let identity =
        NativeQueryIdentity { query_id: query.native.id.clone(), qualifiers: query.native.qualifiers.clone() };
    query.definition_id = Some(identity.definition_id(source).unwrap());
    if let Some(plan) = &mut key.references.plan {
        plan.definition_id = Some(
            NativePlanIdentity {
                plan_id: plan.native.id.clone(),
                query: identity,
                qualifiers: plan.native.qualifiers.clone(),
            }
            .definition_id(source)
            .unwrap(),
        );
    }
}

pub fn scale_duration(rows: &mut [TelemetryRecord], factor: f64) {
    for row in rows {
        if let TelemetryRecord::QueryRuntime(runtime) = row {
            let duration = runtime.metrics.iter_mut().find(|metric| metric.key == RuntimeMetricKey::Duration).unwrap();
            duration.average = duration.average.map(|value| value * factor);
            for endpoint in [&mut duration.minimum, &mut duration.maximum, &mut duration.last].into_iter().flatten() {
                let MeasurementValue::Real(value) = endpoint else {
                    panic!("this controlled duration corpus uses native float endpoints")
                };
                *value *= factor;
            }
            duration.standard_deviation = duration.standard_deviation.map(|value| value * factor);
        }
    }
}
