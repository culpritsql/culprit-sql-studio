use super::*;
use crate::{
    conflict_losers::{CONFLICT_LOSERS_SOURCE, ConflictRequest, test_support::given_up_writes},
    diagnostic_incident::MysqlDiagnosticIncident,
    incidents::MysqlIncidentFamily,
    member_log::{MEMBER_LOG_SOURCE, MemberLogRequest},
    member_loss::test_support::lost_member,
    reads::Flavor,
    replica_writers::{REPLICA_WRITERS_SOURCE, ReplicaClientWrites, ReplicaWriters},
    session_memory::tests::observation,
    thread_pool::sessions::{self, GroupSessions},
};
use culprit_check_kit::own_incidents::{IncidentRead, IncidentRow, OwnIncidents, Recorded};
use culprit_model::{
    ErrorCode, MeasurementScope, NativeIdentity, SharedResourceIdentity, SharedResourceKind, SourceContinuity,
    SourceState, StateSourceCoverage, native_counters::NativeCounterSet,
};
use culprit_protocol::{
    CollectionTarget, NativeReadContext, ObservedSample, ObservedSourceId, SamplePayload, SourcePartition,
    StateSnapshotDescription,
    own_rows::test_support::{SavedRead, SavedRow},
};

type Fact = MysqlFact<(), (), ()>;

#[test]
fn an_allocation_belongs_to_a_plain_read_of_the_sessions_memory() {
    let point = observation("native-thread-1");
    let row = SavedRow {
        source: ObservedSourceId::new(point.source.clone()),
        key: point.key().unwrap(),
        scope: MeasurementScope::Server,
        identity: None,
    };
    let read = SavedRead {
        target: CollectionTarget::Shared(SharedResourceIdentity {
            engine: crate::ID,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("server-uuid"),
            native: NativeIdentity::new("native-server"),
        }),
        partition: SourcePartition::Target,
        source: point.source.clone(),
        snapshot: StateSnapshotDescription {
            dataset: DatasetFields::Native(MysqlCaptureDataset::SessionMemory),
            observed_from: "2020-01-01T12:00:00Z".into(),
            observed_until: "2020-01-01T12:00:01Z".into(),
            records: 1,
            sources: vec![StateSourceCoverage::collected(point.source.clone(), 1)],
        },
        continuity: SourceContinuity::Unverified,
        bare: true,
    };
    let fact = Fact::SessionMemory(Box::new(point));
    let holds = |read: &SavedRead<MysqlCaptureDataset>, row: &SavedRow| {
        Fact::row_fits(read, RowsOf::Dataset(read.snapshot.dataset), RowView { own: Some(&fact), row }).unwrap()
    };
    assert_eq!(holds(&read, &row), RowFits::Yes);
    let followed = SavedRead { bare: false, ..read.clone() };
    assert_eq!(holds(&followed, &row), RowFits::No, "a read that followed one request");
    let named_twice = SavedRow { identity: Some(NativeIdentity::new("another thread")), ..row };
    assert_eq!(holds(&read, &named_twice), RowFits::No, "the envelope names another session than the row");
}

/// A row with counters, from the part of the read that its envelope names.
struct CounterRow {
    source: ObservedSourceId,
    key: String,
    counters: NativeCounterSet,
}

impl StoredRow for CounterRow {
    fn sample(&self) -> ObservedSample<'_> {
        ObservedSample::plain(&self.source, &self.key, self.counters.scope)
    }
    fn is_valid(&self) -> bool {
        self.sample().is_valid()
    }
    fn shared_body(&self) -> Option<SharedBody<'_>> {
        Some(SharedBody::Counters(&self.counters))
    }
}

impl CounterRow {
    fn of(source: &str, counters: NativeCounterSet) -> Self {
        Self { source: ObservedSourceId::new(source), key: counters.key().unwrap(), counters }
    }
}

fn thread_pool(sources: Vec<StateSourceCoverage>) -> SavedRead<MysqlCaptureDataset> {
    SavedRead {
        target: CollectionTarget::Shared(SharedResourceIdentity {
            engine: crate::ID,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("server-uid"),
            native: NativeIdentity::new("native-server"),
        }),
        partition: SourcePartition::Target,
        source: "mariadb.thread-pool".into(),
        snapshot: StateSnapshotDescription {
            dataset: DatasetFields::Native(MysqlCaptureDataset::ThreadPool),
            observed_from: "2020-01-01T12:00:00Z".into(),
            observed_until: "2020-01-01T12:00:01Z".into(),
            records: 1,
            sources,
        },
        continuity: SourceContinuity::Unverified,
        bare: true,
    }
}

/// Whether a saved row belongs to the read and whether it opens an incident are two rules, and both ask which part of the
/// read the row is from.
#[test]
fn a_group_that_stands_still_is_saved_and_opens_its_incident_only_from_the_list_of_the_groups() {
    let read = thread_pool(vec![StateSourceCoverage::collected(MARIADB_THREAD_POOL_GROUPS.into(), 1)]);
    let group = MariadbThreadGroup { group: 2, active: 2, standby: 1, queued: 4, stalled: true };
    let whole = group.counters().unwrap();
    let mut without_a_gauge = whole.clone();
    without_a_gauge.counters.pop();
    for (source, counters, is_right) in [
        (MARIADB_THREAD_POOL_GROUPS, whole.clone(), true),
        ("information_schema.thread_pool_queues", whole, false),
        (MARIADB_THREAD_POOL_GROUPS, without_a_gauge, false),
    ] {
        let row = CounterRow::of(source, counters);
        let view = || RowView { own: None::<&Fact>, row: &row };
        let fits = Fact::row_fits(&read, RowsOf::Dataset(read.snapshot.dataset), view()).unwrap();
        assert_eq!(fits, RowFits::from(is_right), "{source}: {:?}", row.counters);
        let of = IncidentRead { source: &read, dataset: read.snapshot.dataset, recorded: Recorded::Nothing };
        let opened = Fact::incidents_of_all(MysqlIncidentFamily::ThreadPool, &of, &[Some(view())]).unwrap();
        assert_eq!(!opened.is_empty(), is_right, "{source}: {:?}", row.counters);
    }
}

/// The list of the groups is whole, and the login may not see the sessions.
#[test]
fn an_incident_says_what_happened_to_the_list_of_the_sessions_and_lasts_as_long_as_its_own_group_stands_still() {
    let denied = StateSourceCoverage::unavailable(sessions::SOURCE.into(), ErrorCode::PermissionDenied, None);
    let read = thread_pool(vec![StateSourceCoverage::collected(MARIADB_THREAD_POOL_GROUPS.into(), 1), denied.clone()]);
    let of = IncidentRead { source: &read, dataset: read.snapshot.dataset, recorded: Recorded::Nothing };
    let group = MariadbThreadGroup { group: 2, active: 2, standby: 1, queued: 4, stalled: true };
    let saved = |group: MariadbThreadGroup| CounterRow::of(MARIADB_THREAD_POOL_GROUPS, group.counters().unwrap());
    let row = saved(group);
    let view = RowView { own: None::<&Fact>, row: &row };
    let opened = Fact::incidents_of_all(MysqlIncidentFamily::ThreadPool, &of, &[Some(view)]).unwrap();
    let [(0, incident)] = opened.as_slice() else { panic!("{opened:?}") };
    let MysqlDiagnosticIncident::ThreadPoolGroupStalled(case) = incident else { panic!("{incident:?}") };
    assert_eq!(case.running, GroupSessions::Unseen { gap: Some(Box::new(denied)) });
    let still_says = |group| {
        let row = saved(group);
        Fact::still_says(incident, &of, &IncidentRow::Operational(RowView { own: None, row: &row }))
    };
    assert_eq!(still_says(group), Some(true));
    assert_eq!(still_says(MariadbThreadGroup { group: 3, ..group }), Some(false), "another group stands still");
    assert_eq!(still_says(MariadbThreadGroup { queued: 0, ..group }), Some(false), "nobody waits in it any more");
}

/// The questions with one row, each with the row that it finds and the source that the row is from.
fn answers() -> [(MysqlQuestion, Fact, &'static str); 3] {
    const AT: &str = "2026-12-31T07:10:02Z";
    let started = || "2026-12-25T07:00:00Z".to_owned();
    let log = MemberLogRequest::about(&lost_member()).unwrap().answer(AT.into(), vec![]).unwrap();
    let (logins, may_write) = (vec!["app".into()], ReplicaClientWrites::Everybody);
    let writers = ReplicaWriters { observed_at: AT.into(), started_at: started(), logins, may_write };
    let losers = ConflictRequest::about(&given_up_writes(Flavor::Mysql)).unwrap();
    let losers = losers.answer(AT.into(), started(), vec![]).unwrap();
    [
        (MysqlQuestion::GroupMemberLog, Fact::GroupMemberLog(Box::new(log)), MEMBER_LOG_SOURCE),
        (MysqlQuestion::ReplicaWriters, Fact::ReplicaWriters(Box::new(writers)), REPLICA_WRITERS_SOURCE),
        (MysqlQuestion::ConflictLosers, Fact::ConflictLosers(Box::new(losers)), CONFLICT_LOSERS_SOURCE),
    ]
}

/// The report says what the row says. So a row of another read, or one of several, would answer something that nobody asked.
#[test]
fn an_answer_is_the_only_row_of_its_own_read() {
    let read = thread_pool(vec![]);
    let row = SavedRow {
        source: ObservedSourceId::new("answer"),
        key: "answer".into(),
        scope: MeasurementScope::Server,
        identity: None,
    };
    let execution = NativeReadContext {
        target: read.target.clone(),
        partition: SourcePartition::Target,
        observed_from: "2026-12-31T07:10:02Z".into(),
        observed_until: "2026-12-31T07:10:03Z".into(),
        database_writable: None,
    };
    let later = NativeReadContext { observed_from: "2026-12-31T07:10:03Z".into(), ..execution.clone() };
    let mut elsewhere = execution.clone();
    let CollectionTarget::Shared(server) = &mut elsewhere.target else { unreachable!() };
    server.native = NativeIdentity::new("another server");
    let (whole, answers) = (Some(SourceState::Collected), answers());
    for (question, own, _) in &answers {
        let fits = |own, execution, single| {
            let rows = RowsOf::Question(*question, Answered { execution, single });
            Fact::row_fits(&read, rows, RowView { own, row: &row }).unwrap() == RowFits::Yes
        };
        assert!(fits(Some(own), &execution, whole), "{question:?}");
        assert!(!fits(Some(own), &execution, None), "{question:?} has more than one row");
        assert!(!fits(Some(own), &later, whole), "{question:?} was asked before this read");
        assert!(!fits(Some(own), &elsewhere, whole), "{question:?} was asked on another server");
        assert!(!fits(None, &execution, whole), "{question:?}");
        for (other, found, _) in &answers {
            assert_eq!(fits(Some(found), &execution, whole), other == question, "{question:?} with {other:?}");
        }
    }
}

#[test]
fn an_answer_is_saved_only_from_its_own_source_and_if_it_holds_together() {
    for (question, own, source) in answers() {
        for (_, _, other) in answers() {
            assert_eq!(own.valid_sample_from(other), other == source, "{question:?} from {other}");
        }
        let mut broken = own;
        match &mut broken {
            Fact::GroupMemberLog(log) => log.address.clear(),
            Fact::ReplicaWriters(found) => found.logins.push(String::new()),
            Fact::ConflictLosers(found) => found.started_at = "2027-01-01T00:00:00Z".into(),
            _ => unreachable!(),
        }
        assert!(!broken.valid_sample_from(source), "{question:?}");
    }
}
