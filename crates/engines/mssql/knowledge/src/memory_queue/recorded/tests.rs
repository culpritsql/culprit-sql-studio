//! What one recorded moment of the memory queue says about the requests in it.
use super::*;
use crate::{
    request_work::memory::{NativeExecutionGrant, NativeRequestMemory, RequestGrantAssociation},
    test_support::request_memory::{access, associated, context, coverage, observation},
    tests::healthy,
};
use culprit_check_kit::test_support::{FixtureScan, findings};
use culprit_model::{
    NativeActivityIdentity, Severity,
    finding::Finding,
    identity::{NativeIdentity, SessionLifecycle},
    plan::PayloadUnavailable,
};
use culprit_mssql_portable::{PROFILE, reports::admission::GrantStatementRelationship};
use culprit_protocol::{
    SourcePartition,
    activity::{ActivitySessionContext, ActivityWait},
};
use serde_json::json;

/// The grants of one moment and what their read said about itself.
struct Point {
    captured: NativeRequestMemory,
    source: SourceOutcome,
}

fn snapshot(rows: Vec<NativeExecutionGrant>) -> Point {
    let context = context();
    let captured = RequestMemorySnapshot {
        source: "current request memory".into(),
        observed_at: context.observed_from.clone(),
        context,
        observations: rows,
    };
    Point { captured, source: coverage(SourceState::Collected) }
}

fn partial_snapshot(rows: Vec<NativeExecutionGrant>) -> Point {
    Point { source: coverage(SourceState::Partial), ..snapshot(rows) }
}

fn finding_at_point(snapshot: &Point) -> Option<Finding> {
    let point = QueuePoint::from_recorded(&snapshot.captured, std::slice::from_ref(&snapshot.source), access());
    let scan: FixtureScan = healthy().admit();
    let mut found = findings(&scan, &MemoryQueueDiagnosis::bind(scan.contributed(point)));
    assert!(found.len() < 2 && found.iter().all(|finding| finding.id.as_str().contains(":recorded:")));
    found.pop()
}

fn observed_text(finding: &Finding) -> String {
    serde_json::to_string(&finding.metrics).unwrap()
}

fn grant(id: &str, state: ExecutionGrantState) -> NativeExecutionGrant {
    let mut row: NativeExecutionGrant = observation(id, state);
    associated(&mut row);
    row.resource = Some(NativeIdentity::new("pool-2").qualified("resource_semaphore_id", "0"));
    if state == ExecutionGrantState::Waiting {
        row.granted_kibibytes = None;
        row.used_kibibytes = None;
    }
    let request = row.request.as_mut().unwrap();
    request.statement = DefinitionPayload::sql_with_grammar(
        if state == ExecutionGrantState::Waiting {
            "SELECT waiting_marker FROM dbo.orders"
        } else {
            "SELECT output_marker FROM dbo.large_rows"
        },
        PROFILE.grammar(),
    );
    if state == ExecutionGrantState::Granted {
        request.wait = Some(ActivityWait {
            native_type: Some("ASYNC_NETWORK_IO".into()),
            elapsed_ms: Some(culprit_model::Counter::new(3000)),
            class: None,
            owners: vec![],
            identified_resources: vec![],
            resources: None,
        });
    }
    assert!(row.is_valid());
    row
}

fn unassociated(mut row: NativeExecutionGrant) -> NativeExecutionGrant {
    row.request = None;
    row.scope = None;
    row.request_association = RequestGrantAssociation::MissingRequest;
    row.statement_relationship = GrantStatementRelationship::Unresolved;
    assert!(row.is_valid());
    row
}

fn ordinary_reservation(id: &str, granted: Option<&str>) -> NativeExecutionGrant {
    let mut row = grant(id, ExecutionGrantState::Granted);
    row.granted_kibibytes = granted.and_then(Counter::from_native_decimal);
    let request = row.request.as_mut().unwrap();
    request.wait = None;
    request.statement =
        DefinitionPayload::sql_with_grammar(&format!("SELECT reservation_{id} FROM dbo.inputs"), PROFILE.grammar());
    assert!(row.is_valid());
    row
}

#[test]
fn native_waiting_sql_and_output_reservation_have_an_independent_informational_diagnosis() {
    let snapshot = snapshot(vec![grant("41", ExecutionGrantState::Waiting), grant("42", ExecutionGrantState::Granted)]);
    let finding = finding_at_point(&snapshot).unwrap();
    assert_eq!(finding.check, "memory-queue");
    assert_eq!(finding.actionability, Actionability::Information);
    assert_eq!(finding.severity, Severity::Low);
    assert!(finding.summary.contains("2020-01-01T08:01:00Z"));
    assert!(observed_text(&finding).contains("waiting_marker"));
    assert!(observed_text(&finding).contains("output_marker"));
    assert_eq!(finding.fix.as_ref().unwrap().summary, t!("view.request_memory.output_wait.investigation"));
    assert!(finding.fix.as_ref().unwrap().sql.is_none());
    assert!(finding.queries.is_empty(), "native request SQL cannot invent a workload query reference");
    assert_eq!(finding.verify, vec![t!("view.request_memory.output_wait.verify")]);
}

#[test]
fn partial_native_reads_preserve_positive_requests_as_a_lower_bound_without_counting_unowned_rows() {
    for count in [1_usize, 2] {
        let mut rows: Vec<_> =
            (41..41 + count).map(|id| grant(&id.to_string(), ExecutionGrantState::Waiting)).collect();
        rows.push(grant("51", ExecutionGrantState::Granted));
        for id in 81..85 {
            let mut unknown = unassociated(grant(&id.to_string(), ExecutionGrantState::Waiting));
            unknown.queue.position = Some(Counter::new(9_007_199_254_740_997));
            rows.push(unknown);
        }
        let collected = finding_at_point(&snapshot(rows.clone())).unwrap();
        let snapshot = partial_snapshot(rows);
        let finding = finding_at_point(&snapshot).expect("partial visibility preserves qualified requests");
        assert_eq!(
            finding
                .metrics
                .iter()
                .filter(|metric| metric.label.starts_with("Observed statement for waiting request"))
                .count(),
            count,
        );
        assert_eq!(finding.id, collected.id, "source completeness cannot invent a different native point");
        let expected_summary = match count {
            1 => "Recorded at 2020-01-01T08:01:00Z. At least 1 request was waiting for query memory.",
            2 => "Recorded at 2020-01-01T08:01:00Z. At least 2 requests were waiting for query memory.",
            _ => unreachable!(),
        };
        assert_eq!(finding.summary, format!("{expected_summary} {}", t!("check.memory_queue.recorded.output_context")));
        assert_eq!(
            collected.summary,
            format!(
                "Recorded at 2020-01-01T08:01:00Z. Requests waiting for query memory: {count}. {}",
                t!("check.memory_queue.recorded.output_context")
            ),
            "the collected source's words stay unchanged"
        );
        assert!(finding.caveats.contains(&t!("view.memory_participants.limit.source_partial")));
        assert!(!collected.caveats.contains(&t!("view.memory_participants.limit.source_partial")));
        assert_eq!(finding.actionability, Actionability::Information);
        assert_eq!(finding.severity, Severity::Low);
        assert_eq!(
            finding.metrics.iter().filter(|metric| metric.key.starts_with("request-context:")).count(),
            count + 1
        );
        let context = observed_text(&finding);
        assert!(context.contains("waiting_marker") && context.contains("output_marker"));
        assert!(!context.contains("9007199254740997"), "a queue position cannot inflate the observed request count");
        assert_eq!(finding.fix.as_ref().unwrap().summary, t!("view.request_memory.output_wait.investigation"));
        assert!(finding.fix.as_ref().unwrap().sql.is_none() && finding.queries.is_empty());
    }
}

#[test]
fn partial_native_reads_require_the_original_request_roster_and_generation_proof() {
    for change in [
        "missing-request",
        "insufficient-request",
        "changed-request",
        "missing-statement-identity",
        "missing-session-generation",
        "missing-request-generation",
        "duplicate-request",
    ] {
        let mut row = grant("41", ExecutionGrantState::Waiting);
        match change {
            "missing-request" | "insufficient-request" | "changed-request" => {
                row = unassociated(row);
                row.request_association = match change {
                    "missing-request" => RequestGrantAssociation::MissingRequest,
                    "insufficient-request" => RequestGrantAssociation::InsufficientEvidence,
                    _ => RequestGrantAssociation::ChangedRequest,
                };
            }
            "missing-statement-identity" => row.request.as_mut().unwrap().statement_identity = None,
            "missing-session-generation" => row.request.as_mut().unwrap().key.session.generation.clear(),
            "missing-request-generation" => {
                row.request.as_mut().unwrap().key.request.as_mut().unwrap().generation.clear()
            }
            "duplicate-request" => {}
            _ => unreachable!(),
        }
        let mut rows = vec![row];
        if change == "duplicate-request" {
            let mut duplicate = grant("42", ExecutionGrantState::Granted);
            duplicate.request.as_mut().unwrap().key = rows[0].request.as_ref().unwrap().key.clone();
            rows.push(duplicate);
        }
        assert!(finding_at_point(&partial_snapshot(rows)).is_none(), "{change}");
    }
}

#[test]
fn partial_mars_context_never_borrows_sql_from_a_peer_or_negative_session_generation() {
    let waiter = grant("41", ExecutionGrantState::Waiting);
    let mut peer = grant("42", ExecutionGrantState::Granted);
    peer.request.as_mut().unwrap().key.session = waiter.request.as_ref().unwrap().key.session.clone();
    peer.request.as_mut().unwrap().key.request =
        Some(NativeActivityIdentity { id: "1".into(), generation: "request-2".into() });
    peer.request.as_mut().unwrap().statement =
        DefinitionPayload::sql_with_grammar("SELECT mars_peer_canary FROM dbo.other_rows", PROFILE.grammar());
    peer.statement_relationship = GrantStatementRelationship::Unresolved;
    let peer_key = peer.key().unwrap();
    let mut snapshot = partial_snapshot(vec![waiter, peer]);
    let finding = finding_at_point(&snapshot).unwrap();
    let text = observed_text(&finding);
    assert!(text.contains("waiting_marker"));
    assert!(!text.contains("mars_peer_canary"));
    let peer_context =
        finding.metrics.iter().find(|metric| metric.key == format!("request-context:{peer_key}")).unwrap();
    assert_eq!(peer_context.text.as_deref(), Some(t!("check.memory_queue.recorded.statement_unavailable").as_str()));
    snapshot.captured.observations[1].request.as_mut().unwrap().session_context =
        Some(Box::new(ActivitySessionContext {
            lifecycle: SessionLifecycle::PoolResetPrelogin,
            login_age_ms: None,
            last_request_end_age_ms: None,
            client_library: None,
            client_process_id: None,
            native: None,
        }));
    assert!(snapshot.captured.is_valid(), "negative generation context remains valid retained evidence");
    assert!(finding_at_point(&snapshot).is_none(), "a negative MARS peer withdraws the shared session generation");
}

#[test]
fn healthy_and_ordinary_blocking_reservations_do_not_get_output_delivery_advice() {
    assert!(finding_at_point(&snapshot(vec![grant("42", ExecutionGrantState::Granted)])).is_none());
    let mut holder = grant("42", ExecutionGrantState::Granted);
    holder.request.as_mut().unwrap().wait.as_mut().unwrap().native_type = Some("LCK_M_S".into());
    let finding = finding_at_point(&snapshot(vec![grant("41", ExecutionGrantState::Waiting), holder])).unwrap();
    assert_eq!(finding.fix.as_ref().unwrap().summary, t!("view.request_memory.waiting.investigation"));
    assert!(observed_text(&finding).contains("output_marker"), "the observed statement stays participant context");
    assert!(!finding.summary.contains(&t!("check.memory_queue.recorded.output_context")));
}

#[test]
fn unrelated_memory_resources_and_unqualified_reservations_keep_the_waiting_request_context() {
    for change in ["foreign-resource", "missing-resource", "zero-grant", "unresolved-request"] {
        let waiter = grant("41", ExecutionGrantState::Waiting);
        let mut holder = grant("42", ExecutionGrantState::Granted);
        match change {
            "foreign-resource" => holder.resource = Some(NativeIdentity::new("foreign-pool")),
            "missing-resource" => holder.resource = None,
            "zero-grant" => holder.granted_kibibytes = Some(Counter::new(0)),
            "unresolved-request" => holder = unassociated(holder),
            _ => unreachable!(),
        }
        let finding = finding_at_point(&snapshot(vec![waiter, holder])).unwrap();
        assert_eq!(finding.fix.as_ref().unwrap().summary, t!("view.request_memory.waiting.investigation"), "{change}");
    }
}

#[test]
fn duplicate_full_request_identity_withdraws_the_recorded_case() {
    let waiter = grant("41", ExecutionGrantState::Waiting);
    let mut holder = grant("42", ExecutionGrantState::Granted);
    holder.request.as_mut().unwrap().key = waiter.request.as_ref().unwrap().key.clone();
    let snapshot = snapshot(vec![waiter, holder]);
    assert!(snapshot.captured.is_valid());
    assert!(
        finding_at_point(&snapshot).is_none(),
        "a duplicated native request cannot establish separate participants"
    );
}

#[test]
fn statement_absence_and_later_context_never_borrow_workload_sql() {
    for relationship in [GrantStatementRelationship::Unresolved, GrantStatementRelationship::ObservedCurrentStatement] {
        let mut waiter = grant("41", ExecutionGrantState::Waiting);
        waiter.statement_relationship = relationship;
        waiter.request.as_mut().unwrap().statement =
            DefinitionPayload::Unavailable { reason: PayloadUnavailable::Restricted };
        let finding = finding_at_point(&snapshot(vec![waiter])).unwrap();
        assert!(observed_text(&finding).contains(&t!("check.memory_queue.recorded.statement_unavailable")));
        assert!(!observed_text(&finding).contains("waiting_marker"));
    }
}

#[test]
fn request_count_and_unicode_statement_previews_are_bounded_and_order_independent() {
    let mut rows = Vec::new();
    for id in 41..49 {
        rows.push(grant(&id.to_string(), ExecutionGrantState::Waiting));
    }
    for id in 51..55 {
        rows.push(grant(&id.to_string(), ExecutionGrantState::Granted));
    }
    for row in &mut rows {
        row.request.as_mut().unwrap().statement = DefinitionPayload::sql_with_grammar(
            &format!("SELECT {} FROM dbo.long_statement", "列".repeat(1000)),
            PROFILE.grammar(),
        );
    }
    let mut snapshot = snapshot(rows);
    let finding = finding_at_point(&snapshot).unwrap();
    assert_eq!(
        finding.metrics.iter().filter(|metric| metric.key.starts_with("request-context:")).count(),
        MAX_DISPLAYED_CONTEXTS
    );
    for metric in finding.metrics.iter().filter(|metric| metric.key.starts_with("request-context:")) {
        assert!(metric.text.as_ref().unwrap().chars().count() <= MAX_STATEMENT_CHARACTERS + 1);
    }
    assert!(finding.caveats.contains(&t!("check.memory_queue.recorded.omitted", count = "7")));
    snapshot.captured.observations.reverse();
    assert_eq!(observed_text(&finding_at_point(&snapshot).unwrap()), observed_text(&finding));
}

#[test]
fn display_redaction_removes_private_literals_without_rewriting_original_native_facts() {
    let mut waiter = grant("41", ExecutionGrantState::Waiting);
    let raw = "SELECT raw_context_marker FROM dbo.orders WHERE private_value=N'private-native-literal-canary'";
    waiter.request.as_mut().unwrap().statement = serde_json::from_value(json!({
        "state":"available", "text":raw, "sha256":digest(raw.as_bytes()), "redaction_version":culprit_model::plan::REDACTION_VERSION
    }))
    .unwrap();
    assert!(waiter.is_valid());
    let snapshot = snapshot(vec![waiter]);
    let original = serde_json::to_value(&snapshot.captured).unwrap();
    let finding = finding_at_point(&snapshot).unwrap();
    let display = observed_text(&finding);
    assert!(display.contains("raw_context_marker"));
    assert!(!display.contains("private-native-literal-canary"));
    assert_eq!(serde_json::to_value(&snapshot.captured).unwrap(), original);
    assert!(original.to_string().contains("private-native-literal-canary"));
}

#[test]
fn concurrent_reservations_identify_original_same_resource_participants_in_both_orders() {
    let rows = vec![
        grant("41", ExecutionGrantState::Waiting),
        ordinary_reservation("42", Some("1024")),
        ordinary_reservation("43", Some("2048")),
    ];
    let mut snapshot = snapshot(rows);
    let original = serde_json::to_value(&snapshot.captured).unwrap();
    let finding = finding_at_point(&snapshot).unwrap();

    assert!(finding.summary.contains(&t!("check.memory_queue.recorded.concurrency")));

    assert_eq!(
        finding
            .metrics
            .iter()
            .filter(|metric| metric.label.starts_with("Observed statement for granted request"))
            .count(),
        2
    );
    assert!(finding.summary.contains(&t!("check.memory_queue.recorded.concurrency")));
    assert!(finding.summary.contains(&t!("check.memory_queue.recorded.reservations", n = 2, count = "2")));
    assert_eq!(finding.fix.as_ref().unwrap().summary, t!("check.memory_queue.recorded.concurrency_investigation"));
    assert_eq!(finding.verify, vec![t!("view.request_memory.verify")]);
    assert_eq!(finding.actionability, Actionability::Information);
    assert_eq!(finding.severity, Severity::Low);
    assert!(finding.queries.is_empty() && finding.fix.as_ref().unwrap().sql.is_none());
    let text = observed_text(&finding);
    assert!(text.contains("waiting_marker") && text.contains("reservation_42") && text.contains("reservation_43"));
    assert_eq!(serde_json::to_value(&snapshot.captured).unwrap(), original);
    snapshot.captured.observations.reverse();
    let reversed = finding_at_point(&snapshot).unwrap();
    assert_eq!(finding.id, reversed.id);
    assert_eq!(finding.summary, reversed.summary);
    assert_eq!(observed_text(&finding), observed_text(&reversed));
    assert_eq!(finding.fix.as_ref().unwrap().summary, reversed.fix.as_ref().unwrap().summary);
}

#[test]
fn concurrency_requires_distinct_granted_requests_on_one_waiting_resource_without_a_size_verdict() {
    for grant_size in ["1024", "1073741824"] {
        let one =
            snapshot(vec![grant("41", ExecutionGrantState::Waiting), ordinary_reservation("42", Some(grant_size))]);
        let finding = finding_at_point(&one).unwrap();

        assert!(!finding.summary.contains(&t!("check.memory_queue.recorded.concurrency")));
        assert!(observed_text(&finding).contains("reservation_42"));
        assert_eq!(finding.fix.as_ref().unwrap().summary, t!("view.request_memory.waiting.investigation"));
    }
    let mut other_waiter = grant("51", ExecutionGrantState::Waiting);
    let mut other_grant = ordinary_reservation("52", Some("2048"));
    let other_resource = Some(NativeIdentity::new("pool-2").qualified("resource_semaphore_id", "1"));
    other_waiter.resource = other_resource.clone();
    other_grant.resource = other_resource;
    let snapshot = snapshot(vec![
        grant("41", ExecutionGrantState::Waiting),
        ordinary_reservation("42", Some("1024")),
        other_waiter,
        other_grant,
    ]);
    let finding = finding_at_point(&snapshot).unwrap();

    assert_eq!(
        finding
            .metrics
            .iter()
            .filter(|metric| metric.label.starts_with("Observed statement for granted request"))
            .count(),
        2
    );

    assert!(!finding.summary.contains(&t!("check.memory_queue.recorded.concurrency")));
    assert!(!finding.summary.contains(&t!("check.memory_queue.recorded.concurrency")));
    assert!(observed_text(&finding).contains("reservation_42") && observed_text(&finding).contains("reservation_52"));
}

#[test]
fn ordinary_reservations_require_positive_current_grants_without_borrowing_waiting_or_peak_values() {
    for missing in [None, Some("0")] {
        let mut unknown = ordinary_reservation("43", missing);
        unknown.maximum_used_kibibytes = Some(Counter::new(u64::MAX));
        let snapshot = snapshot(vec![
            grant("41", ExecutionGrantState::Waiting),
            grant("44", ExecutionGrantState::Waiting),
            ordinary_reservation("42", Some("1024")),
            unknown,
        ]);
        let finding = finding_at_point(&snapshot).unwrap();

        assert_eq!(
            finding
                .metrics
                .iter()
                .filter(|metric| metric.label.starts_with("Observed statement for granted request"))
                .count(),
            1
        );

        assert!(!finding.summary.contains(&t!("check.memory_queue.recorded.concurrency")));
        assert!(observed_text(&finding).contains("reservation_42"));
        assert!(!observed_text(&finding).contains("reservation_43"));
        assert!(!observed_text(&finding).contains(&u64::MAX.to_string()));
    }
}

#[test]
fn ordinary_and_output_wait_reservations_share_one_display_budget_without_duplicate_contexts() {
    let mut rows = vec![grant("41", ExecutionGrantState::Waiting), grant("42", ExecutionGrantState::Waiting)];
    rows.push(grant("51", ExecutionGrantState::Granted));
    rows.extend((52..57).map(|id| ordinary_reservation(&id.to_string(), Some("1024"))));
    let mut snapshot = snapshot(rows);
    let finding = finding_at_point(&snapshot).unwrap();
    let contexts =
        finding.metrics.iter().filter(|metric| metric.key.starts_with("request-context:")).collect::<Vec<_>>();
    assert_eq!(contexts.len(), MAX_DISPLAYED_CONTEXTS);
    let keys = contexts.iter().map(|metric| &metric.key).collect::<std::collections::BTreeSet<_>>();
    assert_eq!(keys.len(), contexts.len());
    assert_eq!(contexts.iter().filter(|metric| metric.text.as_ref().unwrap().contains("output_marker")).count(), 1);
    assert!(finding.summary.contains(&t!("check.memory_queue.recorded.concurrency")));
    assert!(finding.summary.contains(&t!("check.memory_queue.recorded.output_context")));
    assert!(
        finding.fix.as_ref().unwrap().summary.contains(&t!("check.memory_queue.recorded.concurrency_investigation"))
    );
    assert!(finding.fix.as_ref().unwrap().summary.contains(&t!("view.request_memory.output_wait.investigation")));
    assert_eq!(finding.verify, vec![t!("view.request_memory.verify"), t!("view.request_memory.output_wait.verify")]);
    assert!(finding.caveats.contains(&t!("check.memory_queue.recorded.omitted", count = "3")));
    snapshot.captured.observations.reverse();
    let reversed = finding_at_point(&snapshot).unwrap();
    assert_eq!(observed_text(&finding), observed_text(&reversed));
}

#[test]
fn ordinary_reservation_context_keeps_existing_clock_scope_generation_and_duplicate_request_fences() {
    for change in ["clock", "unknown-epoch", "foreign-database", "duplicate-request", "different-semaphore"] {
        let mut snapshot = snapshot(vec![
            grant("41", ExecutionGrantState::Waiting),
            ordinary_reservation("42", Some("1024")),
            ordinary_reservation("43", Some("2048")),
        ]);
        let read = &mut snapshot.captured;
        match change {
            "clock" => read.observations[2].observed_at = "2020-01-01T08:01:01Z".into(),
            "unknown-epoch" => {
                let SourcePartition::InstanceLocal { epoch, .. } = &mut read.context.partition else { unreachable!() };
                *epoch = None;
            }
            "foreign-database" => read.observations[2].request.as_mut().unwrap().database = Some("foreign".into()),
            "duplicate-request" => {
                let key = read.observations[1].request.as_ref().unwrap().key.clone();
                read.observations[2].request.as_mut().unwrap().key = key;
            }
            "different-semaphore" => {
                read.observations[2].resource =
                    Some(NativeIdentity::new("pool-2").qualified("resource_semaphore_id", "1"))
            }
            _ => unreachable!(),
        }
        if change == "different-semaphore" {
            let finding = finding_at_point(&snapshot).unwrap();

            assert_eq!(
                finding
                    .metrics
                    .iter()
                    .filter(|metric| metric.label.starts_with("Observed statement for granted request"))
                    .count(),
                1
            );

            assert!(!finding.summary.contains(&t!("check.memory_queue.recorded.concurrency")));
            assert!(!observed_text(&finding).contains("reservation_43"));
        } else {
            assert!(finding_at_point(&snapshot).is_none(), "{change}");
        }
    }
}

#[test]
fn partial_concurrent_reservations_preserve_positive_context_with_bounded_redaction_and_no_sql_fallback() {
    let mut first = ordinary_reservation("42", Some("1024"));
    let raw = format!(
        "SELECT N'reservation-secret-canary' AS token,reservation_private_marker,{} FROM dbo.inputs",
        "列".repeat(1000)
    );
    first.request.as_mut().unwrap().statement = serde_json::from_value(json!({
        "state":"available","text":raw,"sha256":digest(raw.as_bytes()),"redaction_version":culprit_model::plan::REDACTION_VERSION
    }))
    .unwrap();
    let mut later_sql = ordinary_reservation("43", Some("2048"));
    later_sql.statement_relationship = GrantStatementRelationship::Unresolved;
    later_sql.request.as_mut().unwrap().statement =
        DefinitionPayload::sql_with_grammar("SELECT later_statement_must_not_be_borrowed", PROFILE.grammar());
    let snapshot = partial_snapshot(vec![grant("41", ExecutionGrantState::Waiting), first, later_sql]);
    let original = serde_json::to_value(&snapshot.captured).unwrap();
    let finding = finding_at_point(&snapshot).unwrap();
    assert!(finding.summary.contains("At least 1 request was waiting"));
    assert!(finding.summary.contains(&t!("check.memory_queue.recorded.concurrency")));
    assert!(finding.caveats.contains(&t!("view.memory_participants.limit.source_partial")));
    let text = observed_text(&finding);
    assert!(text.contains("reservation_private_marker"));
    assert!(!text.contains("reservation-secret-canary") && !text.contains("later_statement_must_not_be_borrowed"));
    assert!(text.contains(&t!("check.memory_queue.recorded.statement_unavailable")));
    for metric in finding.metrics.iter().filter(|metric| metric.key.starts_with("request-context:")) {
        assert!(metric.text.as_ref().unwrap().chars().count() <= MAX_STATEMENT_CHARACTERS + 1);
    }
    assert_eq!(serde_json::to_value(&snapshot.captured).unwrap(), original);
}

/// Each read belongs to one known member and one whole moment, and was read once.
#[test]
fn a_moment_needs_a_known_owner_and_one_read() {
    let point = |change: fn(&mut Point, &mut Vec<SourceOutcome>)| {
        let mut snapshot = snapshot(vec![grant("41", ExecutionGrantState::Waiting)]);
        let mut sources = vec![snapshot.source.clone()];
        change(&mut snapshot, &mut sources);
        QueuePoint::from_recorded(&snapshot.captured, &sources, access()).is_some()
    };
    assert!(point(|_, _| {}));
    assert!(!point(|_, sources| sources.clear()));
    assert!(!point(|_, sources| sources.push(sources[0].clone())));
    for state in [SourceState::Unavailable, SourceState::Empty, SourceState::NotApplicable] {
        let snapshot = snapshot(vec![grant("41", ExecutionGrantState::Waiting)]);
        assert!(QueuePoint::from_recorded(&snapshot.captured, &[coverage(state)], access()).is_none(), "{state:?}");
    }
    assert!(!point(|snapshot, _| {
        let SourcePartition::InstanceLocal { epoch, .. } = &mut snapshot.captured.context.partition else {
            unreachable!()
        };
        *epoch = None;
    }));
    assert!(!point(|snapshot, _| snapshot.captured.context.observed_until = "2019-01-01T00:00:00Z".into()));
    assert!(!point(|snapshot, _| snapshot.captured.observed_at.clear()));
}

/// The waiting requests come first and leave room for the ones that hold the memory.
#[test]
fn at_most_three_waiting_requests_are_shown() {
    for (waiting, shown) in [(2, 2), (3, 3), (4, 3)] {
        let mut rows: Vec<_> =
            (41..41 + waiting).map(|id| grant(&id.to_string(), ExecutionGrantState::Waiting)).collect();
        rows.push(ordinary_reservation("51", Some("1024")));
        let finding = finding_at_point(&snapshot(rows)).unwrap();
        let labels = |start: &str| finding.metrics.iter().filter(|metric| metric.label.starts_with(start)).count();
        assert_eq!(labels("Observed statement for waiting request"), shown, "{waiting} wait");
        assert_eq!(labels("Observed statement for granted request"), 1);
        let omitted = finding.caveats.contains(&t!("check.memory_queue.recorded.omitted", count = "1"));
        assert_eq!(omitted, waiting == 4);
    }
}
