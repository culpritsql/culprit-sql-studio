use super::{bind_mysql_activity_point, bind_mysql_frozen};
use culprit_core::telemetry::{CollectionRequest, CollectionSelection, SourceObservation};
use culprit_model::{SharedResourceIdentity, SourceState, StateSourceCoverage, coverage::SourcePart};
use culprit_mysql_knowledge::{
    frozen_capture::{FrozenCapture, InstanceCapture},
    reads::{Flavor, FrozenRows, InstanceRead, RowsFrame, sources},
};
use culprit_protocol::{CollectionStop, CollectionSubject};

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

fn assert_partial_empty(capture: FrozenCapture, read: InstanceRead) -> StateSourceCoverage {
    let bound = bind_mysql_frozen(capture, &request(read)).unwrap();
    let SourceObservation::Snapshot { snapshot, .. } = bound.description.observation else {
        panic!("missing instance snapshot");
    };
    assert_eq!(snapshot.dataset, read.dataset());
    assert_eq!(snapshot.coverage_state().unwrap(), SourceState::Partial);
    assert_eq!(snapshot.records, 0);
    assert!(bound.records.is_empty());
    let [source] = snapshot.sources.try_into().unwrap();
    source
}

/// A read of this server that found nothing before its limit ended it.
fn empty<Row>(source: &str) -> RowsFrame<Row> {
    let owner = InstanceCapture {
        member: instance(),
        process_epoch: "observed-process".into(),
        observed_from: "2020-01-01T00:00:00Z".into(),
        observed_until: "2020-01-01T00:00:01Z".into(),
    };
    let coverage = StateSourceCoverage::collected(source.into(), 0).with_part(Some(SourcePart::FirstRows { of: None }));
    RowsFrame { owner, coverage, rows: vec![] }
}

/// What the host keeps of a read that found nothing, and everything that it refuses instead.
fn only_the_server_that_answered_owns<Row>(
    read: InstanceRead,
    [source, another]: [&str; 2],
    capture: fn(RowsFrame<Row>) -> FrozenRows,
) {
    let capture = |frame| FrozenCapture::Rows(Box::new(capture(frame)));
    let refused = |frame, request: &CollectionRequest| bind_mysql_frozen(capture(frame), request).is_err();
    let cut = assert_partial_empty(capture(empty(source)), read);
    assert_eq!(cut.stopped, Some(CollectionStop::RowLimit), "whoever reads the list has to know that it goes on");
    assert!(refused(empty(another), &request(read)), "another read's source");

    let mut claimed = empty(source);
    claimed.coverage = StateSourceCoverage::observed(source.into(), 1, true);
    assert!(refused(claimed, &request(read)), "a row that isn't there");

    let member = |product, id| culprit_mysql_knowledge::instance::resource(product, id).unwrap();
    let mut foreign = empty(source);
    foreign.owner.member = member(Flavor::Mysql, "bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee");
    assert!(refused(foreign, &request(read)), "another server than the request names");

    let mut maria = empty(source);
    maria.owner.member = member(Flavor::Mariadb, "q83hHHfky00d9QAi5bwmy+JVlfE=");
    let mut unsupported = request(read);
    unsupported.subject = CollectionSubject::Shared { resource: maria.owner.member.clone() };
    assert!(refused(maria, &unsupported), "a product without such rows");

    let mut reversed = empty(source);
    std::mem::swap(&mut reversed.owner.observed_from, &mut reversed.owner.observed_until);
    assert!(refused(reversed, &request(read)), "a read that ended before it began");
}

#[test]
fn an_empty_answer_keeps_its_source_its_server_and_its_time() {
    let [log, memory] = [sources::NATIVE_FAILURES.name, sources::SESSION_MEMORY.name];
    only_the_server_that_answered_owns(InstanceRead::NativeFailures, [log, memory], FrozenRows::NativeFailures);
    only_the_server_that_answered_owns(InstanceRead::SessionMemory, [memory, log], FrozenRows::SessionMemory);
}

#[test]
fn thread_pool_admission_preserves_a_cut_list_and_refuses_groups_that_the_read_never_lists() {
    use culprit_mysql_knowledge::thread_pool::{MARIADB_THREAD_POOL_GROUPS, MariadbThreadGroup};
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
        bind_mysql_frozen(FrozenCapture::ThreadPool { owner, groups, coverage, running: None }, &request)
    };
    let first = MariadbThreadGroup { group: 0, active: 3, standby: 1, queued: 0, stalled: true };
    let second = MariadbThreadGroup { group: 1, ..first };
    let partial = bind(vec![first], false).unwrap();
    let SourceObservation::Snapshot { snapshot, .. } = partial.description.observation else { panic!() };
    assert_eq!(snapshot.coverage_state().unwrap(), SourceState::Partial);
    assert_eq!(partial.records.len(), 1);
    assert_eq!(bind(vec![second, first], true).unwrap().records.len(), 2);
    assert_eq!(bind(vec![], true).unwrap().records.len(), 0, "every group takes its work");
    assert!(bind(vec![first, first], true).is_err());
    assert!(bind(vec![first, MariadbThreadGroup { stalled: false, ..second }], false).is_err());
}

/// A report says when the last statement ended, whichever engine the session is from.
#[test]
fn an_idle_session_ended_its_last_statement_as_long_after_its_start_as_that_took() {
    use culprit_mysql_knowledge::reads::native::activity::{decode, test_support::row_with};
    let three_seconds = 3_000_000_000_000u64;
    let row = row_with(2, "Sleep", false, &[("seconds", 9u64.into()), ("elapsed_ps", three_seconds.into())]);
    let session = bind_mysql_activity_point(decode(&row, "shop", true).unwrap().unwrap());
    let ended = session.session_context.as_ref().unwrap().last_request_end_age_ms;
    assert_eq!([session.last_request_age_ms, ended].map(|age| age.map(|age| age.get())), [Some(9_000), Some(6_000)]);
}
