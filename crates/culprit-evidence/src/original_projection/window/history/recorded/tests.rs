use super::*;
use culprit_model::{
    Counter, NativeIdentity, NativeQueryIdentity, TelemetryInterval, WaitClass,
    plan::{DefinitionPayload, PayloadUnavailable},
    runtime_measurement::{
        MeasurementValue, NativeDefinitionReference, NativeMeasurementKey, RuntimeMetric, RuntimeMetricKey,
        RuntimeMetricUnit,
    },
    workload::{RecordedWaits, family::WorkExtent},
};
use std::convert::Infallible;

const TEXT: &str = "UPDATE app.days SET state = ?";

fn definition(id: &str, origin: StatementOrigin, text: Option<&str>) -> QueryDefinition {
    QueryDefinition {
        id: id.into(),
        origin,
        monitoring_template_id: None,
        identity: NativeQueryIdentity { query_id: format!("native {id}"), qualifiers: BTreeMap::new() },
        variant_family: None,
        context: [("handle".into(), format!("handle of {id}").into())].into(),
        context_available: true,
        source_text_bytes: None,
        sql: match text {
            Some(text) => DefinitionPayload::from_redacted_text(text.into()),
            None => DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotInTime },
        },
    }
}

fn plan(id: &str, query: &QueryDefinition) -> (NativePlanIdentity, DefinitionPayload) {
    let identity =
        NativePlanIdentity { plan_id: id.into(), query: query.identity.clone(), qualifiers: BTreeMap::new() };
    (identity, DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected })
}

fn key(query: Option<&str>, plan: Option<&str>) -> NativeMeasurementKey {
    let reference = |id: &str| NativeDefinitionReference {
        native: NativeIdentity::new(format!("native {id}")),
        definition_id: Some(id.into()),
    };
    NativeMeasurementKey {
        native: NativeIdentity::new("row"),
        references: StatementReferences { query: query.map(reference), plan: plan.map(reference) },
        cohort: None,
    }
}

fn ran(query: Option<&str>, plan: Option<&str>, runs: u64, mean_ms: f64) -> RuntimeMeasurement<Infallible> {
    let duration = RuntimeMetric::average(RuntimeMetricKey::Duration, RuntimeMetricUnit::Milliseconds, mean_ms);
    RuntimeMeasurement {
        key: key(query, plan),
        executions: Counter::new(runs),
        metrics: vec![duration],
        page_server_reads: None,
        is_forced: None,
        first_execution_at: None,
        last_execution_at: None,
    }
}

fn waited(query: &str, ms: u64) -> WaitMeasurement {
    WaitMeasurement {
        key: key(Some(query), None),
        category: "lock".into(),
        unit: RuntimeMetricUnit::Milliseconds,
        total: Some(MeasurementValue::count(ms)),
        average: None,
        minimum: None,
        maximum: None,
        last: None,
        standard_deviation: None,
        category_description: None,
        outcome_description: None,
    }
}

fn whole() -> RecordedPeriod {
    let interval = TelemetryInterval {
        native_id: "71".into(),
        from: "2030-05-06T04:00:00Z".into(),
        until: "2030-05-06T05:00:00Z".into(),
    };
    RecordedPeriod::one(interval, RecordedWork::nothing())
}

struct Hour {
    definitions: Vec<QueryDefinition>,
    plans: BTreeMap<&'static str, (NativePlanIdentity, DefinitionPayload)>,
    runtime: Vec<RuntimeMeasurement<Infallible>>,
    waits: Vec<WaitMeasurement>,
}

impl Hour {
    fn new(definitions: Vec<QueryDefinition>, runtime: Vec<RuntimeMeasurement<Infallible>>) -> Self {
        Self { definitions, plans: BTreeMap::new(), runtime, waits: vec![] }
    }

    fn recorded(&self) -> Option<RecordedInterval<'_>> {
        let resolve = |references: &StatementReferences| {
            let id = |reference: &Option<NativeDefinitionReference>| reference.as_ref()?.definition_id.clone();
            let query = id(&references.query);
            Ok(BoundDefinitions {
                query: self.definitions.iter().find(|definition| Some(&definition.id) == query.as_ref()),
                plan: id(&references.plan).and_then(|id| {
                    let (id, (identity, payload)) = self.plans.get_key_value(id.as_str())?;
                    Some(Plan { id, identity, payload })
                }),
            })
        };
        let rows = self.runtime.iter().map(Measurement::Runtime).chain(self.waits.iter().map(Measurement::Wait));
        recorded(whole(), None, rows, resolve, MeasurementRules::default(), |rows| {
            let ms = rows.iter().filter_map(|row| row.total.as_ref()?.exact_real()).sum();
            let recorded = RecordedWaits { known_ms: [(WaitClass::Lock, ms)].into(), unassigned_ms: 0.0 };
            Some(CountedWaits { recorded, unread: Vec::new() })
        })
        .unwrap()
    }
}

fn locks(work: &RecordedWork) -> f64 {
    work.totals.waits.as_ref().unwrap().known_ms[&WaitClass::Lock]
}

#[test]
fn a_query_has_all_its_plans_runs_and_waits() {
    let query = definition("a", StatementOrigin::Application, Some(TEXT));
    let plans = [("p1", plan("41", &query)), ("p2", plan("42", &query))].into();
    let runtime = vec![ran(Some("a"), Some("p1"), 2, 10.0), ran(Some("a"), Some("p2"), 3, 20.0)];
    let hour = Hour {
        definitions: vec![query],
        plans,
        runtime,
        // A wait that is recorded without a run still belongs to its query.
        waits: vec![waited("a", 25), waited("a", 5)],
    };
    let recorded = hour.recorded().unwrap();
    let [query] = &recorded.queries[..] else { panic!("one query") };
    assert_eq!((query.query.query_id.as_str(), query.text), ("native a", Some(TEXT)));
    assert_eq!(query.context["handle"], "handle of a".into());
    assert_eq!(query.plans.iter().map(|plan| plan.plan_id.as_str()).collect::<Vec<_>>(), ["41", "42"]);
    assert_eq!((query.work.calls, query.work.elapsed_ms, locks(&query.work)), (5.0, Some(80.0), 30.0));
    assert_eq!(query.work.extent, WorkExtent::Exact);
    assert!(recorded.undescribed.is_empty());
}

#[test]
fn a_query_without_its_text_still_counts() {
    let hour = Hour::new(
        vec![definition("a", StatementOrigin::Application, None)],
        vec![ran(Some("a"), Some("not read"), 2, 10.0)],
    );
    let recorded = hour.recorded().unwrap();
    let [query] = &recorded.queries[..] else { panic!("one query") };
    assert_eq!((query.text, query.plans.len(), query.work.calls), (None, 0, 2.0));
}

#[test]
fn work_that_may_not_be_the_applications_is_kept_apart_and_other_work_is_left_out() {
    use StatementOrigin::{Culprit, CulpritMonitoring, EngineInternal, Unknown};
    let origins = [("u", Unknown), ("e", EngineInternal), ("c", Culprit), ("m", CulpritMonitoring)];
    let definitions = origins.map(|(id, origin)| definition(id, origin, Some(TEXT))).into();
    let runs = [("u", 1), ("e", 2), ("c", 4), ("m", 8), ("no definition", 16)];
    let hour = Hour::new(definitions, runs.map(|(id, runs)| ran(Some(id), None, runs, 1.0)).into());
    let recorded = hour.recorded().unwrap();
    assert!(recorded.queries.is_empty());
    let id = |query: &NativeQueryIdentity| query.query_id.clone();
    let mut runs: Vec<_> = recorded.undescribed.iter().map(|one| (one.query.map(id), one.work.calls)).collect();
    runs.sort_by(|(_, one), (_, other)| one.total_cmp(other));
    assert_eq!(runs, [(Some("native u".to_owned()), 1.0), (None, 16.0)]);
}

#[test]
fn one_query_that_cannot_be_counted_leaves_the_interval_unranked() {
    let known = || definition("a", StatementOrigin::Application, Some(TEXT));
    let hour = Hour::new(vec![known()], vec![ran(Some("a"), None, 1, 1.0), ran(None, None, 1, 1.0)]);
    assert!(hour.recorded().is_none());
    let too_many = culprit_model::native_counters::MAX_EXACT_COUNT + 1;
    assert!(Hour::new(vec![known()], vec![ran(Some("a"), None, too_many, 1.0)]).recorded().is_none());
}
