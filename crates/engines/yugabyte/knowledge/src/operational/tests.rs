use super::*;

const NODE: &str = "0123456789abcdef0123456789abcdef";
const FROM: &str = "2026-10-01T12:00:00Z";
const UNTIL: &str = "2026-10-01T12:05:00Z";

fn period() -> ActivityPeriod {
    ActivityPeriod {
        source: culprit_model::LocalizedText::engine("samples"),
        requested_start: FROM.into(),
        requested_end: UNTIL.into(),
        first_sample: None,
        last_sample: None,
        scope: culprit_model::workload::CounterScope::Node,
        nodes: vec![NODE.into()],
        observations: 0.0,
        weighted_observations: 0.0,
        partial: false,
        notes: vec![],
    }
}

fn counters(row: OperationalRow) -> NativeCounterSet {
    let OperationalRow::Counters(counters) = row else { panic!("counters") };
    counters
}

fn window(whole_from: Option<&str>, every_ms: Option<u32>) -> NativeCounterSet {
    let window = SampledWindow { whole_from: whole_from.map(str::to_owned), every_ms };
    counters(sampled_window(NODE, 16384, &period(), window).unwrap())
}

fn event(component: &str, wait: &str, query: Option<&str>, observations: f64, weighted: f64) -> NativeCounterSet {
    let event = ActivityEvent {
        category: "storage".into(),
        component: component.into(),
        wait_event: wait.into(),
        query_id: query.map(str::to_owned),
        node: Some(NODE.into()),
        observations,
        weighted_observations: weighted,
    };
    counters(decode_ash_event_counters(NODE, 16384, FROM, UNTIL, event).unwrap())
}

fn read(rows: &[NativeCounterSet]) -> std::result::Result<ActiveSamples, Unsampled> {
    active_samples(rows.iter().enumerate())
}

#[test]
fn the_read_declares_the_source_of_each_of_its_parts() {
    assert_eq!(
        OperationalRead::SOURCES.to_vec(),
        OperationalRead::ALL.iter().map(|read| read.source()).collect::<Vec<_>>()
    );
}

#[test]
fn the_samples_of_sessions_become_an_estimate_for_each_query() {
    let rows = [
        event("YSQL", "TableRead", Some("42"), 30.0, 60.0),
        // The storage layer works for the same session at the same time.
        event("TServer", "TableRead", Some("42"), 500.0, 500.0),
        event("YSQL", "OnCpu_Active", Some("42"), 10.0, 10.0),
        event("YSQL", "OnCpu_Active", None, 5.0, 5.0),
        window(Some(FROM), Some(500)),
    ];
    let seen = read(&rows).unwrap();
    assert_eq!((seen.from.as_str(), seen.until.as_str(), seen.row), (FROM, UNTIL, 4));
    assert_eq!(seen.whole, SampledTime { estimated_ms: 37_500.0, samples: 45 });
    let [statement] = seen.statements.as_slice() else { panic!("{seen:?}") };
    assert_eq!(statement.id, StatementId::HashOnly { hash: "42".into(), schema: None });
    assert_eq!(statement.time, SampledTime { estimated_ms: 35_000.0, samples: 40 });
    assert_eq!(statement.rows, [0, 2]);
}

#[test]
fn a_time_without_samples_is_one_without_work() {
    let seen = read(&[window(Some(FROM), Some(1_000))]).unwrap();
    assert_eq!((seen.whole, seen.statements.len()), (SampledTime::default(), 0));
}

#[test]
fn without_the_interval_or_with_unknown_gaps_nobody_can_estimate() {
    let samples = event("YSQL", "TableRead", Some("42"), 30.0, 30.0);
    assert_eq!(read(&[samples.clone(), window(Some(FROM), None)]), Err(Unsampled::Interval));
    assert_eq!(read(&[samples.clone(), window(None, Some(1_000))]), Err(Unsampled::Gaps));
    assert_eq!(read(&[samples]), Err(Unsampled::Gaps));
}
