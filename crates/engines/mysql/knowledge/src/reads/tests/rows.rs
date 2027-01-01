//! What a row and its capture can't say. Each example has one place of a valid one changed into something that no server
//! answers.
use super::super::{
    CHECKED, DECLARED, Flavor, PointRead, ReadRow, RowsFrame, UNASKED,
    capture::instance::InstanceQuery,
    native::{
        self,
        operational::counter_set_fits,
        session_memory::{SessionMemory, tests as memory},
    },
    point::{Captured, Point, Proof, capture, keeps},
    sources::SESSION_MEMORY,
    testing::{Read, complete},
    that_collects,
};
use crate::{
    capture_dataset::MysqlCaptureDataset,
    facts::MysqlFact,
    galera::{ClusterHealth, MARIADB_GALERA_FIELDS, MariadbGaleraPoint},
    group_replication::{MysqlGroupMember, MysqlGroupReplicationMetadata, MysqlGroupReplicationPoint},
    instance::resource,
    jobs::{MysqlEventStatus, MysqlEventType, MysqlScheduledEvent},
    operations::{FILES, GLOBAL_STATUS},
    saved_cluster::tests::node,
    session_memory::SessionMemoryObservation,
};
use culprit_check_kit::{own_checks::OwnChecks, test_support::ScanFixture};
use culprit_model::{
    DatabaseIdentity, Error, ErrorCode, MeasurementScope, NativeIdentity, SharedResourceIdentity, SharedResourceKind,
    StateSourceCoverage,
    native_counters::{CounterUnit, NativeCounterSample, NativeCounterSet},
};
use culprit_protocol::{
    CollectionStop, CollectionSubject, CollectionTarget, DatasetFields, StateSnapshotDescription, TelemetryCollection,
    own_datasets::OwnDatasets, saved_scan::SavedSource,
};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, json};

/// The same row with something else at this place.
fn with<Row: Serialize + DeserializeOwned>(row: &Row, place: &str, value: &Value) -> Row {
    let mut row = serde_json::to_value(row).unwrap();
    *row.pointer_mut(place).unwrap_or_else(|| panic!("there is no {place}")) = value.clone();
    serde_json::from_value(row).unwrap_or_else(|error| panic!("{place}: {error}"))
}

#[test]
fn a_galera_node_says_only_what_the_server_has_a_variable_for() {
    let uuid = || Some("a1b2c3d4-0001-11f0-8000-000000000001".to_owned());
    let whole = MariadbGaleraPoint {
        available_variables: MARIADB_GALERA_FIELDS.map(String::from).into(),
        node_name: Some("east".into()),
        cluster_state_uuid: uuid(),
        local_state_uuid: uuid(),
        node_uuid: uuid(),
        ..node("12:00", 0, true)
    };
    assert!(whole.is_valid());
    let and = |name: &str| json!([&MARIADB_GALERA_FIELDS[..], &[name]].concat());
    let without_the_last = json!(MARIADB_GALERA_FIELDS[..17]);
    assert!(with(&whole, "/available_variables", &without_the_last).is_valid(), "it has no value either");
    for (place, value) in [
        ("/observed_from", json!("yesterday")),
        ("/observed_from", json!("2026-10-11T12:00:02Z")),
        ("/observed_until", json!("tomorrow")),
        ("/available_variables", json!(MARIADB_GALERA_FIELDS[1..])),
        ("/available_variables", and("wsrep_ready")),
        ("/available_variables", and("wsrep_provider_version")),
        ("/node_name", json!("n".repeat(1025))),
        ("/component_status", json!("P".repeat(1025))),
        ("/local_state_comment", json!("S".repeat(1025))),
        ("/cluster_state_uuid", json!("a".repeat(129))),
        ("/local_state_uuid", json!("a".repeat(129))),
        ("/node_uuid", json!("a".repeat(129))),
        ("/local_state", json!("04")),
        ("/local_state", json!("Synced")),
        ("/paused_fraction", json!("1.5")),
        ("/paused_fraction", json!("half")),
        ("/paused_fraction", json!(format!("0.{}", "5".repeat(63)))),
    ] {
        assert!(!with(&whole, place, &value).is_valid(), "{place}: {value}");
    }
}

#[test]
fn a_member_of_a_group_is_from_its_capture_if_everything_about_it_fits() {
    const GROUP: &str = "aaaaaaaa-0000-4000-8000-000000000001";
    const TIMES: [&str; 2] = ["2026-10-11T12:00:00Z", "2026-10-11T12:00:02Z"];
    let member = MysqlGroupReplicationPoint::Member(Box::new(MysqlGroupMember {
        group_id: GROUP.into(),
        member_id: "aaaaaaaa-0000-4000-8000-000000000002".into(),
        channel: "group_replication_applier".into(),
        observed_at: "2026-10-11T12:00:01Z".into(),
        address: Some("east:3306".into()),
        state: "ONLINE".into(),
        role: Some("PRIMARY".into()),
        version: Some("8.4.6".into()),
    }));
    let metadata = MysqlGroupReplicationMetadata {
        observed_at: TIMES[0].into(),
        group_id: Some(GROUP.into()),
        plugin_status: Some("ACTIVE".into()),
        members_layout: true,
        statistics_layout: false,
    };
    let [from, until] = TIMES;
    assert!(member.fits_capture(&metadata, from, until));
    for (place, value) in [
        ("/members_layout", json!(false)),
        ("/plugin_status", json!("DISABLED")),
        ("/group_id", json!("aaaaaaaa-0000-4000-8000-000000000009")),
    ] {
        assert!(!member.fits_capture(&with(&metadata, place, &value), from, until), "{place}: {value}");
    }
    assert!(!member.fits_capture(&metadata, until, until), "it was seen before the capture");
    let MysqlGroupReplicationPoint::Member(row) = member else { unreachable!() };
    let unknown = MysqlGroupReplicationPoint::Member(Box::new(with(&*row, "/state", &json!(""))));
    assert!(!unknown.fits_capture(&metadata, from, until));
}

/// A release can add a word that Culprit doesn't know yet. Then the list of the events isn't whole.
#[test]
fn an_event_is_understood_if_its_state_and_its_kind_are() {
    use {MysqlEventStatus as Status, MysqlEventType as Kind};
    let is_understood = |status, event_type| {
        let none = || None::<String>;
        let event = MysqlScheduledEvent {
            observed_at: culprit_model::UtcInstant::parse("2026-10-11T12:00:00Z").unwrap(),
            schema: "shop".into(),
            name: "nightly".into(),
            status,
            event_type,
            time_zone: none(),
            interval_value: none(),
            interval_field: none(),
            execute_at_without_offset: none(),
            starts_without_offset: none(),
            ends_without_offset: none(),
            last_started_without_offset: none(),
            created_without_offset: none(),
            altered_without_offset: none(),
        };
        event.understood()
    };
    assert!(is_understood(Some(Status::Enabled), Some(Kind::Recurring)));
    for (status, kind) in [
        (Some(Status::Unknown), Some(Kind::Recurring)),
        (Some(Status::Enabled), Some(Kind::Unknown)),
        (None, Some(Kind::Recurring)),
        (Some(Status::Enabled), None),
    ] {
        assert!(!is_understood(status, kind), "{status:?} {kind:?}");
    }
}

const SERVER: &str = "3e11fa47-71ca-11e1-9e33-c80aa9429562";
const OTHER: &str = "3e11fa47-71ca-11e1-9e33-c80aa9429563";

/// Two sessions, and what one of them runs. The server proves itself before and after them.
fn memory_answers() -> Vec<culprit_model::Result<Vec<super::Rec>>> {
    use super::Value::{Null, UInt};
    let mut answers = memory::context_rows_at("2026-11-13T10:00:00Z");
    answers.push(Ok([(120, 75), (121, 76)].map(|(id, of)| memory::thread_row(id, UInt(of), true, UInt(64))).into()));
    answers.push(Ok(vec![memory::event_row(120, 5, Null, UInt(999), false)]));
    answers.extend(memory::context_rows_at("2026-11-13T10:00:02Z"));
    answers
}

async fn read_memory() -> Captured<SessionMemory> {
    capture::<SessionMemory>(&mut Read::with(memory_answers()), 10, None).await.unwrap()
}

#[test]
fn a_frame_is_whole_if_each_row_is_from_its_server_and_its_time_and_there_once() {
    type Frame = RowsFrame<SessionMemoryObservation>;
    type Change = fn(&mut Frame);
    let wrong: [(&str, Change); 8] = [
        ("another source", |frame| frame.coverage.source = "processlist".into()),
        ("one row is missing", |frame| frame.coverage.records = 3),
        ("another product", |frame| {
            frame.owner.member = resource(Flavor::Mariadb, "abcdefghijklmnopqrstuvwxyzA=").unwrap();
        }),
        ("the same row twice", |frame| frame.rows[1] = frame.rows[0].clone()),
        ("a row from before", |frame| frame.rows[1].observed_at = "2026-11-13T09:59:59Z".into()),
        ("a row of another server", |frame| {
            frame.rows[1].identity.qualifiers.insert("server_uuid".into(), OTHER.into());
        }),
        ("a number that isn't one", |frame| frame.rows[1].current_bytes = Some("much".into())),
        ("it ended before it began", |frame| frame.owner.observed_until = "2026-11-13T09:00:00Z".into()),
    ];
    complete(async {
        assert!(read_memory().await.frame.is_whole::<SessionMemory>());
        for (what, change) in wrong {
            let mut frame = read_memory().await.frame;
            change(&mut frame);
            assert!(!frame.is_whole::<SessionMemory>(), "{what}");
        }
    });
}

#[test]
fn a_saved_capture_keeps_only_rows_of_its_own_server_source_and_time() {
    type Snapshot = StateSnapshotDescription<MysqlCaptureDataset>;
    type Saved = (SessionMemoryObservation, SharedResourceIdentity, Snapshot);
    type Change = fn(&mut Saved);
    let wrong: [(&str, Change); 7] = [
        ("a pool", |(_, server, _)| server.kind = SharedResourceKind::Pool),
        ("a name that says another server", |(_, server, _)| {
            server.namespace.qualifiers.insert("server_uuid".into(), OTHER.into());
        }),
        ("another source of the capture", |(.., saved)| saved.sources[0].source = "processlist".into()),
        ("a source without an answer", |(.., saved)| {
            saved.sources[0] =
                StateSourceCoverage::unavailable(SESSION_MEMORY.name.into(), ErrorCode::QueryFailed, None);
        }),
        ("two sources", |(.., saved)| saved.sources.push(saved.sources[0].clone())),
        ("a later capture", |(.., saved)| saved.observed_from = "2026-11-13T10:00:01Z".into()),
        ("another source of the row", |(row, ..)| row.source = "processlist".into()),
    ];
    complete(async {
        let RowsFrame { owner, coverage, rows } = read_memory().await.frame;
        let snapshot = StateSnapshotDescription {
            dataset: MysqlCaptureDataset::SessionMemory,
            observed_from: owner.observed_from,
            observed_until: owner.observed_until,
            records: 2,
            sources: vec![coverage],
        };
        let saved: Saved = (rows[0].clone(), owner.member, snapshot);
        let is_kept = |(row, server, snapshot): &Saved| {
            keeps::<SessionMemory, _>(row, &CollectionTarget::Shared(server.clone()), snapshot)
        };
        assert!(is_kept(&saved));
        for (what, change) in wrong {
            let mut saved = saved.clone();
            change(&mut saved);
            assert!(!is_kept(&saved), "{what}");
        }
        let database = CollectionTarget::Database(DatabaseIdentity::server(crate::ID, "app", "db.invalid", 3306, None));
        assert!(!keeps::<SessionMemory, _>(&saved.0, &database, &saved.2));
    });
}

/// No check looks at the memory of a session as it is. An attached capture of it can be about another server.
#[test]
fn the_checks_see_the_health_of_the_cluster_and_no_row_that_none_of_them_asks_for() {
    type Fact = MysqlFact<(), (), ()>;
    let scan = ScanFixture::shipped(&culprit_mysql_portable::PROFILE).admit();
    let is_seen = |fact: Fact| fact.is_about(&scan.base().fields().server, None);
    assert!(is_seen(ClusterHealth::default().into()));
    complete(async {
        let row = read_memory().await.frame.rows.remove(0);
        assert!(!is_seen(Fact::SessionMemory(Box::new(row))));
    });
}

/// The host keeps the rows only if the same server answers once more, and later.
#[test]
fn the_last_proof_is_the_same_one_at_a_later_time() {
    complete(async {
        let proven = |answers| async {
            let (proof, _) = <SessionMemory as PointRead>::Proof::read(
                &mut Read::with(memory::context_rows_at("2026-11-13T10:00:02Z")),
                <SessionMemory as PointRead>::require,
            )
            .await
            .unwrap();
            let before = (proof, "2026-11-13T10:00:02Z".to_owned());
            Point::<SessionMemory>::verify(&mut Read::with(answers), &before).await.unwrap()
        };
        let mut switched = memory::context_rows_at("2026-11-13T10:00:03Z");
        *switched.last_mut().unwrap() = Ok(memory::consumer_rows(true, false, true));
        assert!(proven(memory::context_rows_at("2026-11-13T10:00:03Z")).await);
        assert!(!proven(memory::context_rows_at("2026-11-13T10:00:01Z")).await, "its clock went back");
        assert!(!proven(switched).await, "somebody switched what it measures");
    });
}

/// Without the consumers of the server, an instrumented thread has no memory either.
#[test]
fn only_a_refusal_leaves_out_what_the_sessions_run_and_only_a_measuring_server_tracks_them() {
    complete(async {
        let refused = || Error::new(ErrorCode::PermissionDenied, "SELECT command denied");
        let mut answers = memory_answers();
        answers[5] = Err(refused());
        let found = capture::<SessionMemory>(&mut Read::with(answers), 10, None).await.unwrap();
        assert!(found.frame.rows.iter().all(|row| row.tracking_enabled && row.current_context.is_none()));
        assert_eq!(found.gap.unwrap().code, ErrorCode::PermissionDenied);
        for other in [CollectionStop::TimedOut.error(), Error::new(ErrorCode::QueryFailed, "gone")] {
            let (code, mut answers) = (other.code, memory_answers());
            answers[5] = Err(other);
            let error = capture::<SessionMemory>(&mut Read::with(answers), 10, None).await.err().unwrap();
            assert_eq!(error.code, code);
        }
        let mut answers = memory_answers();
        for at in [3, 9] {
            answers[at] = Ok(memory::consumer_rows(false, true, true));
        }
        _ = answers.remove(5);
        let rows = capture::<SessionMemory>(&mut Read::with(answers), 10, None).await.unwrap().frame.rows;
        assert!(rows.len() == 2 && rows.iter().all(|row| !row.tracking_enabled));
    });
}

#[test]
fn a_login_learns_what_it_needs_only_if_it_lacks_a_right() {
    let hint =
        |error| native::with_hint(error, || culprit_model::message!("provider.mysql.session_memory.permissions"));
    assert!(hint(Error::new(ErrorCode::PermissionDenied, "denied")).hint.is_some());
    assert!(hint(Error::new(ErrorCode::QueryFailed, "gone")).hint.is_none());
    assert!(hint(CollectionStop::SourceChanged.error()).hint.is_none());
}

/// What a collector repeats by itself names its server. A read for an incident needs the incident.
#[test]
fn a_capture_names_what_it_is_about() {
    use MysqlCaptureDataset::*;
    let server = resource(Flavor::Mysql, SERVER).unwrap();
    let pool = SharedResourceIdentity { kind: SharedResourceKind::Pool, ..server.clone() };
    let subjects = [
        CollectionSubject::Database,
        CollectionSubject::Shared { resource: server },
        CollectionSubject::Shared { resource: pool },
    ];
    let (everywhere, only_a_server, never) = ([true; 3], [false, true, false], [false; 3]);
    for (dataset, expected) in [
        (SessionMemory, everywhere),
        (GroupReplication, only_a_server),
        (Galera, only_a_server),
        (ThreadPool, only_a_server),
        (GroupMemberLog, never),
        (ReplicaWriters, never),
        (ConflictLosers, never),
    ] {
        let accepts =
            |subject| <MysqlFact<(), (), ()> as OwnDatasets>::validate_plain_subject(dataset, subject).is_ok();
        assert_eq!(subjects.each_ref().map(accepts), expected, "{dataset:?}");
        let is_plain = <MysqlFact<(), (), ()> as OwnDatasets>::permits_plain_capture(dataset);
        assert_eq!(is_plain, expected != never, "{dataset:?}");
    }
}

#[test]
fn what_follows_from_the_table_has_its_reads_and_no_others() {
    for read in DECLARED {
        let Some(source) = SavedSource::of(read.collects) else { continue };
        assert_eq!(that_collects(source).map(|found| found.collects), Some(read.collects), "{}", read.id);
    }
    assert!(UNASKED.iter().copied().eq(DECLARED.iter().filter_map(|read| read.unasked)) && !UNASKED.is_empty());
    assert!(CHECKED.iter().map(Option::is_some).eq(DECLARED.iter().map(|read| read.checked.is_some())));
}

/// Another view can have the same names of counters. So its rows never count as those of this one.
#[test]
fn a_set_of_counters_belongs_to_the_view_that_has_them_and_to_the_read_of_that_view() {
    let scope = MeasurementScope::Server;
    let set = NativeCounterSet {
        identity: NativeIdentity::new("Threads_running"),
        scope,
        counters: vec![NativeCounterSample::gauge(
            "Threads_running",
            3,
            CounterUnit::Count,
            scope,
            GLOBAL_STATUS,
            "Threads_running",
        )],
        ratios: vec![],
        ratio_gaps: vec![],
        properties: Default::default(),
    };
    let server = CollectionTarget::Shared(resource(Flavor::Mysql, SERVER).unwrap());
    let fits = |dataset: DatasetFields<MysqlCaptureDataset>, source| {
        counter_set_fits(&server, TelemetryCollection::Snapshot(dataset), source, &set)
    };
    assert!(fits(DatasetFields::Operational, GLOBAL_STATUS));
    for (dataset, source) in [
        (DatasetFields::Cleanup, GLOBAL_STATUS),
        (DatasetFields::Replication, GLOBAL_STATUS),
        (DatasetFields::Operational, FILES),
        (DatasetFields::Operational, "a view that Culprit doesn't read"),
    ] {
        assert!(!fits(dataset, source), "{dataset:?} {source}");
    }
}

/// An old MariaDB puts this in front of its version for replicas that know only MySQL's.
#[test]
fn a_version_is_compared_as_its_product_writes_it() {
    for (flavor, version, is_later) in [
        (Flavor::Mariadb, "5.5.5-10.11.6-MariaDB-log", true),
        (Flavor::Mariadb, "10.6.18-MariaDB", false),
        (Flavor::Mysql, "8.4.6", false),
        (Flavor::Mysql, "5.5.5-10.11.6", false),
    ] {
        assert_eq!(flavor.version_at_least(version, [10, 11, 0]), is_later, "{version}");
    }
}
