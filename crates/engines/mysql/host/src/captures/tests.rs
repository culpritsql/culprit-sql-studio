use super::{bind_mysql_activity_point, bind_mysql_frozen};
use culprit_core::telemetry::{CollectionRequest, CollectionSelection, SourceObservation};
use culprit_model::{SharedResourceIdentity, SourceState, StateSourceCoverage};
use culprit_mysql_knowledge::{
    frozen_capture::FrozenCapture, native_failures::error_log::MysqlErrorLogSnapshot, reads::sources,
    resource_discovery::InstanceRead, session_memory::SessionMemorySnapshot,
};
use culprit_protocol::CollectionSubject;

fn instance() -> SharedResourceIdentity {
    culprit_mysql_knowledge::instance::resource(
        culprit_mysql_knowledge::reads::Flavor::Mysql,
        "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
    )
    .unwrap()
}

fn request(read: InstanceRead) -> CollectionRequest {
    CollectionRequest {
        subject: CollectionSubject::Shared { resource: instance() },
        selection: CollectionSelection::plain_snapshot(read.dataset()),
        budget: Default::default(),
    }
}

fn assert_partial_empty(capture: FrozenCapture, read: InstanceRead) {
    let bound = bind_mysql_frozen(capture, &request(read)).unwrap();
    let SourceObservation::Snapshot { snapshot, .. } = bound.description.observation else {
        panic!("missing instance snapshot");
    };
    assert_eq!(snapshot.dataset, read.dataset());
    assert_eq!(snapshot.coverage_state().unwrap(), SourceState::Partial);
    assert_eq!(snapshot.records, 0);
    assert!(bound.records.is_empty());
}

#[test]
fn the_empty_error_log_cannot_be_relabelled_from_another_native_source() {
    let snapshot = MysqlErrorLogSnapshot {
        source: sources::NATIVE_FAILURES.name.into(),
        observed_from: "2020-01-01T00:00:00Z".into(),
        observed_until: "2020-01-01T00:00:01Z".into(),
        resource: Some(instance()),
        observations: vec![],
    };
    let capture = |snapshot| FrozenCapture::ErrorLog { snapshot, complete_scope: false };
    let read = InstanceRead::NativeFailures;
    assert_partial_empty(capture(snapshot.clone()), read);
    let mut conflicting = snapshot.clone();
    conflicting.source = sources::SESSION_MEMORY.name.into();
    assert!(conflicting.is_valid());
    assert!(bind_mysql_frozen(capture(conflicting), &request(read)).is_err());

    let mut maria = snapshot.clone();
    let member = culprit_mysql_knowledge::instance::resource(
        culprit_mysql_knowledge::reads::Flavor::Mariadb,
        "q83hHHfky00d9QAi5bwmy+JVlfE=",
    )
    .unwrap();
    maria.resource = Some(member.clone());
    let mut unsupported = request(read);
    unsupported.subject = CollectionSubject::Shared { resource: member };
    assert!(bind_mysql_frozen(capture(maria), &unsupported).is_err());

    let mut reversed = snapshot;
    std::mem::swap(&mut reversed.observed_from, &mut reversed.observed_until);
    assert!(bind_mysql_frozen(capture(reversed), &request(read)).is_err());
}

#[test]
fn empty_session_memory_keeps_its_source_owner_and_partial_coverage() {
    let snapshot = SessionMemorySnapshot {
        source: sources::SESSION_MEMORY.name.into(),
        observed_from: "2020-01-01T00:00:00Z".into(),
        observed_until: "2020-01-01T00:00:01Z".into(),
        resource: instance(),
        observations: vec![],
    };
    let coverage = StateSourceCoverage::observed(snapshot.source.clone(), 0, false);
    let capture = |snapshot, coverage| FrozenCapture::SessionMemory { snapshot, coverage };
    let read = InstanceRead::SessionMemory;
    assert_partial_empty(capture(snapshot.clone(), coverage.clone()), read);
    let mut conflicting = snapshot.clone();
    conflicting.source = sources::NATIVE_FAILURES.name.into();
    assert!(conflicting.is_valid());
    assert!(bind_mysql_frozen(capture(conflicting, coverage.clone()), &request(read)).is_err());

    let claimed = StateSourceCoverage::observed(snapshot.source.clone(), 1, true);
    assert!(bind_mysql_frozen(capture(snapshot.clone(), claimed), &request(read)).is_err());
    let mut foreign = snapshot;
    foreign.resource = culprit_mysql_knowledge::instance::resource(
        culprit_mysql_knowledge::reads::Flavor::Mysql,
        "bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee",
    )
    .unwrap();
    assert!(bind_mysql_frozen(capture(foreign, coverage), &request(read)).is_err());
}

#[test]
fn thread_pool_admission_preserves_partial_groups_and_refuses_a_false_complete_census() {
    use culprit_mysql_knowledge::{
        frozen_capture::InstanceCapture,
        thread_pool::{MARIADB_THREAD_POOL_GROUPS, MariadbThreadGroup},
    };
    let member = culprit_mysql_knowledge::instance::resource(
        culprit_mysql_knowledge::reads::Flavor::Mariadb,
        "q83hHHfky00d9QAi5bwmy+JVlfE=",
    )
    .unwrap();
    let mut request = request(InstanceRead::ThreadPool);
    request.subject = CollectionSubject::Shared { resource: member.clone() };
    let bind = |groups: Vec<MariadbThreadGroup>, complete: bool| {
        let owner = InstanceCapture {
            member: member.clone(),
            process_epoch: "observed-process".into(),
            observed_from: "2020-01-01T00:00:00Z".into(),
            observed_until: "2020-01-01T00:00:01Z".into(),
        };
        let coverage = StateSourceCoverage::observed(MARIADB_THREAD_POOL_GROUPS.into(), groups.len() as u32, complete);
        bind_mysql_frozen(FrozenCapture::ThreadPool { owner, groups, coverage }, &request)
    };
    let first = MariadbThreadGroup { group: 0, group_count: 2, active: 3, standby: 1, queued: 0, stalled: false };
    let second = MariadbThreadGroup { group: 1, ..first };
    let partial = bind(vec![first], false).unwrap();
    let SourceObservation::Snapshot { snapshot, .. } = partial.description.observation else { panic!() };
    assert_eq!(snapshot.coverage_state().unwrap(), SourceState::Partial);
    assert_eq!(partial.records.len(), 1);
    assert_eq!(bind(vec![second, first], true).unwrap().records.len(), 2);
    assert!(bind(vec![first], true).is_err());
    assert!(bind(vec![first, first], true).is_err());
    assert!(bind(vec![first, MariadbThreadGroup { group_count: 3, ..second }], false).is_err());
}

/// A report says when the last statement ended, whichever engine the session is from.
#[test]
fn an_idle_session_ended_its_last_statement_as_long_after_its_start_as_that_took() {
    use culprit_mysql_knowledge::reads::{native::activity::decode, session::Rec};
    let row = Rec::from_values(vec![
        ("id", 2u64.into()),
        ("thread_id", 102u64.into()),
        ("thread_type", "FOREGROUND".into()),
        ("thread_name", "thread/sql/one_connection".into()),
        ("db", "shop".into()),
        ("user_name", "app".into()),
        ("host", "client".into()),
        ("command", "Sleep".into()),
        ("state", "".into()),
        ("seconds", 9u64.into()),
        ("instrumented", "YES".into()),
        ("event_id", 3u64.into()),
        ("timer_start", 4u64.into()),
        ("elapsed_ps", 3_000_000_000_000u64.into()),
        ("end_event_id", 3u64.into()),
        ("request_db", "shop".into()),
        ("query_hash", "digest".into()),
    ]);
    let session = bind_mysql_activity_point(decode(&row, "shop", true).unwrap().unwrap());
    let ended = session.session_context.as_ref().unwrap().last_request_end_age_ms;
    assert_eq!([session.last_request_age_ms, ended].map(|age| age.map(|age| age.get())), [Some(9_000), Some(6_000)]);
}
