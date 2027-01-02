use super::*;
use crate::{
    CollectionStop, SourcePartition,
    activity::{ActivityBlockingStatus, ActivityCounters, ActivityPoint},
    source_read::tests::episode::evidence,
};
use culprit_model::{
    ActivityScopeBasis, DatabaseIdentity, EngineId, NativeIdentity, SharedResourceIdentity, SharedResourceKind,
    coverage::{HiddenStart, UnplacedAnswer, UnreadAnswer},
    plan::{DefinitionPayload, PayloadUnavailable},
};
use std::convert::Infallible;

const ENGINE: EngineId = EngineId::from_static("fixture");

type Row = ActivityPoint<Option<Box<super::super::ActivitySessionContext<Infallible>>>, Infallible>;
type Frame<'a> = ActivityFrameEvidence<'a, Row, ()>;

/// A poll of this server that shows these rows.
fn poll<'a>(native: &'a ActivitySnapshotDescription, member: Option<&str>, rows: &'a [Row]) -> Frame<'a> {
    let named = |name: &str| SharedResourceIdentity {
        engine: ENGINE,
        kind: SharedResourceKind::Node,
        namespace: NativeIdentity::new("cluster"),
        native: NativeIdentity::new(name),
    };
    let epoch = native.epoch.clone();
    let context = NativeReadContext {
        target: DatabaseIdentity::server(ENGINE, "orders", "db.example.test", 1000, None).into(),
        partition: SourcePartition::InstanceLocal { member: member.map(named), epoch },
        observed_from: native.observed_from.clone(),
        observed_until: native.observed_until.clone(),
        database_writable: None,
    };
    ActivityFrameEvidence {
        source: &(),
        native,
        context,
        scope_id: "a".repeat(64),
        index: ActivityIndex::with_authority(rows, |_| true).unwrap(),
        references: BTreeMap::new(),
        read_complete: true,
    }
}

fn session(id: &str) -> ActivityKey {
    let session = NativeActivityIdentity { id: id.into(), generation: "2020-01-01T05:00:00Z".into() };
    ActivityKey { session, request: None, transaction: None }
}

/// Whether a whole poll of this server that shows nobody proves that a session which was there before is gone.
fn proves_that_it_is_gone(member: Option<&str>, epoch: Option<&str>, hides_its_start: bool) -> bool {
    let answer = UnplacedAnswer::new("started_at", None).needs("SEE THE START");
    let mut native = super::super::tests::description(0, true);
    native.epoch = epoch.map(str::to_owned);
    native.coverage.hidden_start = hides_its_start.then(|| Box::new(HiddenStart { answer, ran_since: None }));
    poll(&native, member, &[]).proves_absence(&session("51"))
}

/// Otherwise an incident ends because somebody polled another server or another run of it, while its trouble goes on.
#[test]
fn only_a_poll_of_a_known_server_that_names_or_hides_its_start_proves_that_a_session_is_gone() {
    assert!(proves_that_it_is_gone(Some("one"), Some("started"), false));
    assert!(proves_that_it_is_gone(Some("one"), None, true));
    assert!(!proves_that_it_is_gone(Some("one"), None, false), "nobody knows which run that was");
    assert!(!proves_that_it_is_gone(None, None, true), "nobody knows which server that was");
    assert!(!proves_that_it_is_gone(None, Some("started"), false));
}

fn row(key: ActivityKey, open_transactions: Option<u32>) -> Row {
    ActivityPoint {
        idle: key.request.is_none(),
        request_counters: key.request.as_ref().map(|_| ActivityCounters::default()),
        key,
        open_transactions,
        session_context: None,
        blocking_status: ActivityBlockingStatus::Known,
        waiting_on_lock: None,
        scope: ActivityScopeBasis::RequestDatabase,
        state: "fixture".into(),
        database: None,
        command: None,
        last_request_age_ms: None,
        elapsed_ms: None,
        transaction_age_ms: None,
        session_counters: ActivityCounters::default(),
        wait: None,
        query_hash: None,
        statement_identity: None,
        code: None,
        client: None,
        statement: DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing },
        previous: None,
        statement_maintenance: None,
    }
}

/// A session whose transaction has no name can still be in the one that the incident is about.
#[test]
fn a_session_is_gone_only_if_nothing_in_the_poll_can_still_be_it() {
    let gone = |change: fn(&mut ActivitySnapshotDescription), rows: &[Row], of: &ActivityKey| {
        let mut native = super::super::tests::description(u32::try_from(rows.len()).unwrap(), true);
        change(&mut native);
        poll(&native, Some("one"), rows).proves_absence(of)
    };
    let hides_transactions = |native: &mut ActivitySnapshotDescription| {
        native.coverage.unread_transactions = Some(UnreadAnswer::Stopped(CollectionStop::QueryLimit));
    };
    let transaction = |id| ActivityKey { transaction: Some("900".into()), ..session(id) };
    let rows = |open| [row(session("51"), Some(open))];
    assert!(!gone(|_| {}, &rows(1), &session("51")) && gone(|_| {}, &rows(1), &session("52")));
    assert!(gone(|_| {}, &rows(1), &transaction("51")), "the server names every open one");
    assert!(!gone(hides_transactions, &rows(1), &transaction("51")));
    assert!(gone(hides_transactions, &rows(0), &transaction("51")), "it has none open");
    assert!(gone(hides_transactions, &rows(1), &transaction("52")), "that is somebody else's");

    let native = super::super::tests::description(1, true);
    let other = [row(ActivityKey { request: Some(session("1").session), ..session("51") }, None)];
    let mut frame = poll(&native, Some("one"), &other);
    assert!(frame.proves_absence(&session("51")));
    frame.index = ActivityIndex::with_authority(&other, |_| false).unwrap();
    assert!(!frame.proves_absence(&session("51")), "the number can belong to another session by now");
}

/// A busy server has more sessions than a poll lists. The poll still has everybody of a kind that the server counted.
#[test]
fn a_poll_that_stopped_at_its_limit_shows_who_is_gone_only_for_a_kind_that_it_has_whole() {
    let request = |id: &str| ActivityKey { request: Some(session("1").session), ..session(id) };
    let rows = [row(request("51"), None), row(request("52"), None)];
    let sees_all = |running, member, read_complete| {
        let mut native = super::super::tests::description(2, false);
        (native.native_rows, native.counted.running) = (500, Some(running));
        native.coverage.stopped = Some(CollectionStop::RowLimit);
        assert!(native.is_valid());
        let mut frame = poll(&native, member, &rows);
        frame.read_complete = read_complete;
        assert!(!frame.sees_every_session() && !frame.proves_absence(&session("53")));
        assert_eq!(frame.proves_absence(&request("53")), frame.sees_all(SessionKind::Runs));
        frame.sees_all(SessionKind::Runs)
    };
    assert!(sees_all(2, Some("one"), true) && !sees_all(3, Some("one"), true));
    assert!(!sees_all(2, None, true), "nobody knows which server that was");
    assert!(!sees_all(2, Some("one"), false), "it ended before its last row");
}

/// The archive has the rows of a poll and its header apart.
#[test]
fn a_poll_belongs_to_the_capture_that_all_its_rows_name() {
    let (first, other) = (evidence("poll"), evidence("another poll"));
    let rows = [row(session("51"), None)];
    let belongs = |rows: &[Row], reference: Option<&DiagnosticEvidenceRef>, input: &DiagnosticCaptureRef| {
        let native = super::super::tests::description(u32::try_from(rows.len()).unwrap(), true);
        let mut frame = poll(&native, Some("one"), rows);
        frame.scope_id.clone_from(&first.source_scope_id);
        frame.references = reference.map(|reference| (session("51"), reference)).into_iter().collect();
        frame.belongs_to(input)
    };
    let input = first.capture_ref();
    assert!(belongs(&rows, Some(&first), &input) && belongs(&[], None, &input));
    assert!(!belongs(&rows, Some(&other), &input) && !belongs(&rows, None, &input));
    let elsewhere = DiagnosticCaptureRef { source_scope_id: "b".repeat(64), ..input.clone() };
    assert!(!belongs(&[], None, &elsewhere));
    let mut nameless = input;
    nameless.capture.observation_id.clear();
    assert!(!belongs(&[], None, &nameless));
}
