use super::bind_mysql_frozen;
use crate::telemetry::{CollectionRequest, CollectionSelection, SourceObservation};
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
