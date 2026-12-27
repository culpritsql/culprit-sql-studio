use super::*;
use culprit_check_kit::test_support::{ScanFixture, assert_reports, findings};
use culprit_model::{CounterStart, finding::Finding};
use culprit_yugabyte_portable::reports::{
    NodeResource,
    TerminationReason::{Other, Sigkill, Sigsegv, TempFileLimit},
};

const NODE: &str = "0123456789abcdef0123456789abcdef";
const OTHER_NODE: &str = "fedcba9876543210fedcba9876543210";

/// The nth time that the server ended this query.
fn end(reason: TerminationReason, query: Option<&str>, nth: usize) -> QueryTermination {
    QueryTermination {
        query_id: query.map(str::to_owned),
        node: Some(NODE.into()),
        started_at: None,
        ended_at: format!("2026-10-01T12:00:{nth:02}Z"),
        reason,
    }
}

fn times(count: usize, reason: TerminationReason, query: &str) -> Vec<QueryTermination> {
    (0..count).map(|nth| end(reason, Some(query), nth)).collect()
}

fn found(events: Vec<QueryTermination>) -> Vec<Finding> {
    found_beside(events, None)
}

fn found_beside(events: Vec<QueryTermination>, resources: Option<&NodeResources>) -> Vec<Finding> {
    let fixture = ScanFixture::shipped(&culprit_yugabyte_portable::PROFILE)
        .dating_counters(CounterStart::StatisticsReset)
        .query("42", "SELECT total FROM app.orders ORDER BY total", |_| {})
        .admit();
    findings(&fixture, &TerminatedQueriesDiagnosis(fixture.contributed(ended_queries(&events, resources))))
}

#[test]
fn a_crash_counts_at_once_and_the_limit_for_temporary_files_from_five_times() {
    assert_reports("terminated-queries:sigsegv:42", Severity::Medium, found(times(1, Sigsegv, "42")));
    assert_reports("terminated-queries:sigkill:42", Severity::Medium, found(times(1, Sigkill, "42")));
    assert_reports("terminated-queries:temp-file-limit:42", Severity::Low, found(times(5, TempFileLimit, "42")));

    assert!(found(times(4, TempFileLimit, "42")).is_empty());
    let apart = [times(4, TempFileLimit, "42"), times(4, TempFileLimit, "43")].concat();
    assert!(found(apart).is_empty(), "each query counts for itself");
    assert!(found(times(9, Other, "42")).is_empty(), "nobody knows what this reason means");
    assert!(found(vec![]).is_empty());
}

#[test]
fn a_finding_names_the_query_the_nodes_and_the_last_time() {
    let mut events = times(6, TempFileLimit, "42");
    events[3].node = Some(OTHER_NODE.into());
    events.reverse();
    let finding = &found(events)[0];
    assert!(finding.title.contains("orders"), "{}", finding.title);
    let said = &finding.summary;
    assert!(said.contains("6 times") && said.contains(NODE) && said.contains(OTHER_NODE), "{said}");
    assert!(said.contains("12:00:05") && !said.contains("12:00:04"), "{said}");
    assert_eq!(finding.queries[0].id, "42");

    let finding = &found(times(1, Sigkill, "-7"))[0];
    assert!(finding.title.contains("-7") && finding.queries.is_empty(), "{}", finding.title);
    assert!(finding.summary.contains("once"), "{}", finding.summary);
    let finding = &found(vec![end(Sigkill, None, 0)])[0];
    assert_eq!(finding.id.as_str(), "terminated-queries:sigkill:unknown");
}

#[test]
fn a_kill_says_what_memory_its_node_had_left_and_how_far_away_that_was_read() {
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    let state = |node: &str, available: Option<f64>| NodeResource {
        host_memory_total_bytes: Some(16.0 * GB),
        host_memory_available_bytes: available,
        ..crate::evidence::unavailable_node(node.into())
    };
    let said = |reason, read_at: &str, nodes| {
        let resources = NodeResources {
            source: Default::default(),
            observed_from: read_at.into(),
            observed_until: read_at.into(),
            nodes_expected: None,
            partial: false,
            notes: vec![],
            nodes,
        };
        found_beside(vec![end(reason, Some("42"), 0)], Some(&resources)).remove(0).summary
    };
    let here = || vec![state(OTHER_NODE, Some(9.0 * GB)), state(NODE, Some(GB))];
    let without = found(times(1, Sigkill, "42")).remove(0).summary;
    let after = said(Sigkill, "2026-10-01T12:03:00Z", here());
    assert_eq!(
        after.strip_prefix(&without),
        Some(&*format!(" 3 min after that, node {NODE} had 1.0 GB of its 16.0 GB of memory available."))
    );
    let before = said(Sigkill, "2026-10-01T11:58:00Z", here());
    assert!(before.starts_with(&without) && before.contains("only before that: 2 min earlier"), "{before}");

    // Another node's memory, or a reading without a number, says nothing about this kill.
    for elsewhere in [vec![], vec![state(OTHER_NODE, Some(GB))], vec![state(NODE, None)]] {
        assert_eq!(said(Sigkill, "2026-10-01T12:03:00Z", elsewhere), without);
    }
    assert!(!said(Sigsegv, "2026-10-01T12:03:00Z", here()).contains("GB"), "a crash isn't about memory");
}

#[test]
fn the_worst_reason_comes_first_and_one_query_can_have_two() {
    let found = found([times(9, TempFileLimit, "42"), times(1, Sigsegv, "42")].concat());
    let ids: Vec<_> = found.iter().map(|finding| finding.id.as_str()).collect();
    assert_eq!(ids, ["terminated-queries:sigsegv:42", "terminated-queries:temp-file-limit:42"]);
}
