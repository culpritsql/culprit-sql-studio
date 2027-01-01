use super::*;
use crate::{
    evidence::YSQL_ASH_SOURCE,
    operational::{OperationalRow, SampledWindow, sampled_window},
    operational_fixture::{FROM, NODE, OTHER, Row, source},
};
use culprit_model::{CaptureIdentity, CaptureRevision, waits::ActivityPeriod, workload::CounterScope};

fn scan(sources: Vec<StateSourceCoverage>, rows: &[Row]) -> ScanParts<YugabyteFact<()>, Infallible> {
    let identity = CaptureIdentity {
        observation_id: "sample".into(),
        revision: Some(CaptureRevision { outbox_id: "outbox".into(), owner_epoch: "1".into(), sequence: "7".into() }),
    };
    let source = source(sources);
    operational(&SavedCapture {
        identity: &identity,
        source: &source,
        scope: None,
        settings: &[],
        statements: None,
        before: None,
        rows: rows.iter().enumerate().collect(),
        complete: true,
    })
    .unwrap()
}

fn limited(name: &str, records: u32) -> StateSourceCoverage {
    StateSourceCoverage::observed(name.into(), records, false).with_failure(Some(ErrorCode::PermissionDenied.into()))
}

#[test]
fn the_termination_history_retains_its_local_window_and_role_visibility() {
    let event = Row::ended(TerminationReason::Sigkill, NODE);
    for (coverage, partial, visibility) in [
        (
            StateSourceCoverage::collected(YB_TERMINATED_QUERIES_SOURCE.into(), 1),
            false,
            "Complete monitoring privilege for this database",
        ),
        (limited(YB_TERMINATED_QUERIES_SOURCE, 1), true, "Only what the login's own role ran"),
    ] {
        let parts = scan(vec![coverage], std::slice::from_ref(&event));
        let history = parts.facts.iter().find_map(YugabyteFact::termination_history).unwrap();
        assert_eq!(history.source.text(), format!("yb_terminated_queries (node {NODE})"));
        assert_eq!(history.visibility.text(), visibility);
        assert_eq!(history.partial, partial);
        assert_eq!(history.events.len(), 1);
        assert_eq!(history.requested_start, "2026-01-03T00:00:00.000000000Z");
        assert_eq!(history.requested_end, "2026-01-03T00:05:00.000000000Z");
    }
}

#[test]
fn only_a_kill_uses_the_memory_reading_on_its_own_node() {
    let parts = scan(
        vec![
            StateSourceCoverage::collected(YB_SERVERS_METRICS_SOURCE.into(), 2),
            StateSourceCoverage::collected(YB_TERMINATED_QUERIES_SOURCE.into(), 2),
        ],
        &[
            Row::memory(OTHER, 95, 100),
            Row::ended(TerminationReason::Sigsegv, NODE),
            Row::memory(NODE, 85, 100),
            Row::ended(TerminationReason::Sigkill, NODE),
        ],
    );
    let killed = subject_key(TerminationReason::Sigkill, Some("-42"));
    let crashed = subject_key(TerminationReason::Sigsegv, Some("-42"));
    assert_eq!(parts.about, vec![(crashed, 1), (killed.clone(), 3), (killed, 2)]);
}

fn sampling_window() -> Row {
    let start = "2026-01-03T00:00:00Z";
    let period = ActivityPeriod {
        source: LocalizedText::new(culprit_model::message!("provider.yugabyte.coverage.sampling_interval")),
        requested_start: start.into(),
        requested_end: FROM.into(),
        first_sample: None,
        last_sample: None,
        scope: CounterScope::Node,
        nodes: vec![NODE.into()],
        observations: 0.0,
        weighted_observations: 0.0,
        partial: false,
        notes: vec![],
    };
    let window = SampledWindow { whole_from: Some(start.into()), every_ms: Some(1000) };
    let OperationalRow::Counters(point) = sampled_window(NODE, 1, &period, window).unwrap() else {
        panic!("sampling window")
    };
    Row::counters(YSQL_ASH_SOURCE, point)
}

#[test]
fn a_sampled_share_requires_all_rows_and_visibility_of_every_role() {
    let rows = [Row::memory(NODE, 30, 100), sampling_window()];
    for (read, visible) in [
        (StateSourceCoverage::collected(YSQL_ASH_SOURCE.into(), 1), true),
        (StateSourceCoverage::collected(YSQL_ASH_SOURCE.into(), 2), false),
        (limited(YSQL_ASH_SOURCE, 1), false),
    ] {
        let parts = scan(vec![read, StateSourceCoverage::collected(YB_SERVERS_METRICS_SOURCE.into(), 1)], &rows);
        assert_eq!(parts.sampled.is_some(), visible);
        if let Some(sampled) = parts.sampled {
            assert_eq!(sampled.row, 1);
        }
    }
}
