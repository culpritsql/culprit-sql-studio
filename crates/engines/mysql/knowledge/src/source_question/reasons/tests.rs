use super::*;
use crate::{
    conflict_losers::test_support::{MEMBER, given_up_writes},
    incidents::MysqlChannelFailure,
    instance::resource,
    member_history::ReplicationMemberCondition,
    member_loss::test_support::lost_member,
    reads::Flavor,
    replica_writers::{DUPLICATE_KEY, MISSING_ROW},
    replication_trends::{CHANNEL_SOURCE, channel_identity},
};
use culprit_model::{DatabaseIdentity, EngineId};
use culprit_protocol::{NativeRecordIdentity, TelemetryStream};

type Reason = MysqlPrerequisite<()>;

const QUESTIONS: [MysqlQuestion; 3] =
    [MysqlQuestion::GroupMemberLog, MysqlQuestion::ReplicaWriters, MysqlQuestion::ConflictLosers];

fn stopped_with(applier: u32) -> MysqlDiagnosticIncident {
    MysqlDiagnosticIncident::ChannelStopped(MysqlChannelFailure {
        channel: "east".into(),
        receiver: None,
        applier: Some(applier),
        refused_login: None,
        source_purged: false,
    })
}

fn gave_up_changes() -> MysqlDiagnosticIncident {
    MysqlDiagnosticIncident::ReplicationMemberChange { interval: Box::new(given_up_writes(Flavor::Mysql)) }
}

/// The incident of each question, in the same order.
fn incidents() -> [MysqlDiagnosticIncident; 3] {
    let lost = MysqlDiagnosticIncident::GroupMemberGone { loss: Box::new(lost_member()) };
    [lost, stopped_with(DUPLICATE_KEY), gave_up_changes()]
}

fn reason(place: usize) -> Reason {
    Reason::in_incident(QUESTIONS[place], &incidents()[place]).unwrap()
}

#[test]
fn each_question_has_one_kind_of_incident() {
    for (question, of) in QUESTIONS.into_iter().zip(0..) {
        for (incident, place) in incidents().iter().zip(0..) {
            let asked = Reason::in_incident(question, incident).map(|reason| reason.question());
            assert_eq!(asked, (place == of).then_some(question), "{incident:?}");
        }
    }
    for incident in incidents() {
        assert_eq!(Reason::in_incident(MysqlQuestion::MetadataLockContext, &incident), None);
    }
}

#[test]
fn an_incident_that_lacks_what_the_question_needs_is_no_reason() {
    let mut nameless = lost_member();
    nameless.member.address = None;
    let mut paused = given_up_writes(Flavor::Mariadb);
    paused.condition = ReplicationMemberCondition::FlowControl;
    let without = [
        MysqlDiagnosticIncident::GroupMemberGone { loss: Box::new(nameless) },
        stopped_with(1146),
        MysqlDiagnosticIncident::ReplicationMemberChange { interval: Box::new(paused) },
    ];
    for (question, incident) in QUESTIONS.into_iter().zip(&without) {
        assert_eq!(Reason::in_incident(question, incident), None, "{incident:?}");
    }
}

#[test]
fn a_reason_belongs_to_the_incident_that_it_is_from() {
    for place in 0..QUESTIONS.len() {
        let from = incidents().map(|incident| reason(place).is_from(&incident));
        assert_eq!(from, [0, 1, 2].map(|other| other == place));
    }
    assert!(!reason(1).is_from(&stopped_with(MISSING_ROW)), "the channel stopped again with another error");
    assert!(!Reason::ObservedMetadataLockWait { request: Box::new(()) }.is_from(&gave_up_changes()));
}

/// Another row of the same read, or the same row on another server, would send the question to somebody who can't answer it.
#[test]
fn only_the_row_that_showed_the_trouble_on_its_own_server_is_a_reason() {
    let server =
        |engine| CollectionTarget::Database(DatabaseIdentity::server(engine, "orders", "db.example", 3306, None));
    let (replica, foreign) = (server(crate::ID), server(EngineId::from_static("other")));
    let member = resource(Flavor::Mysql, MEMBER).unwrap();
    let another = CollectionTarget::Shared(culprit_model::SharedResourceIdentity {
        engine: EngineId::from_static("other"),
        ..member.clone()
    });
    let member = CollectionTarget::Shared(member);
    let (lost, given_up) = (lost_member(), given_up_writes(Flavor::Mysql));
    let channel = |name: &str| DiagnosticEvidenceRef {
        stream: TelemetryStream::ReplicationSamples,
        native_key: NativeRecordIdentity::Replication {
            source: CHANNEL_SOURCE.into(),
            key: channel_identity(name).unwrap().key().unwrap(),
        },
        ..lost.listed.reference.clone()
    };
    for (place, row, other_row, right, wrong) in [
        (0, &lost.still_missing.reference, &lost.missing.reference, &member, [&replica, &another]),
        (1, &channel("east"), &channel("west"), &replica, [&member, &foreign]),
        (2, &given_up.after.reference, &given_up.before.reference, &member, [&replica, &another]),
    ] {
        let reason = reason(place);
        assert!(reason.is_shown_by(row, right), "{reason:?}");
        assert!(!reason.is_shown_by(other_row, right), "{reason:?}");
        assert!(wrong.iter().all(|target| !reason.is_shown_by(row, target)), "{reason:?}");
    }
    let MysqlDiagnosticIncident::ChannelStopped(failure) = stopped_with(1146) else { unreachable!() };
    let without_a_question = Reason::ReplicaDiffers { failure: Box::new(failure) };
    assert!(!without_a_question.is_shown_by(&channel("east"), &replica), "a missing table is another trouble");
    let waits = Reason::ObservedMetadataLockWait { request: Box::new(()) };
    assert!(!waits.is_shown_by(&lost.still_missing.reference, &member));
}
