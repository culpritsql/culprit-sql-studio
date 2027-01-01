//! A member that had to give up ten changes in five minutes.
use super::*;
use crate::{
    galera::MARIADB_GALERA_SOURCE,
    group_replication::{MYSQL_GROUP_STATISTICS_SOURCE, mysql_group_point_key},
    member_history::{ReplicationMemberCounters, ReplicationMemberReading},
    member_loss::test_support::lost_member,
};
use culprit_model::Counter;
use culprit_protocol::{CollectionTarget, DiagnosticEvidenceRef, NativeRecordIdentity, SourcePartition, batch_id};

pub const MEMBER: &str = "bbbbbbbb-0000-4000-8000-000000000002";
const GROUP: &str = "aaaaaaaa-0000-4000-8000-000000000001";

fn reading(flavor: Flavor, read: u32, given_up: u64) -> ReplicationMemberReading {
    let (channel, view) = ("group_replication_applier".to_owned(), "view-1".to_owned());
    let (member, native_key, counters) = match flavor {
        Flavor::Mysql => {
            let key = mysql_group_point_key(MYSQL_GROUP_STATISTICS_SOURCE, GROUP, &channel, MEMBER).unwrap();
            (
                ReplicationMemberIdentity::MysqlGroup { member: MEMBER.into(), group: GROUP.into(), channel, view },
                NativeRecordIdentity::Operational { source: MYSQL_GROUP_STATISTICS_SOURCE.into(), key },
                ReplicationMemberCounters::MysqlGroup { local_rollbacks: Counter::new(given_up) },
            )
        }
        Flavor::Mariadb => (
            ReplicationMemberIdentity::Galera { node: MEMBER.into(), cluster: GROUP.into() },
            NativeRecordIdentity::Operational {
                source: MARIADB_GALERA_SOURCE.into(),
                key: MARIADB_GALERA_SOURCE.into(),
            },
            ReplicationMemberCounters::Galera {
                certification_failures: Some(Counter::new(given_up)),
                applier_aborts: None,
                paused_nanoseconds: None,
                pauses_sent: None,
                receive_queue: None,
            },
        ),
    };
    let mut reference = lost_member().still_missing.reference;
    reference.capture.observation_id = format!("read-{read}");
    let reference = DiagnosticEvidenceRef {
        batch_id: batch_id(&reference.capture.observation_id, reference.stream).unwrap(),
        native_key,
        ..reference
    };
    let [observed_from, observed_until] = [0, 1].map(|second| format!("2026-12-26T07:{:02}:0{second}Z", read * 5));
    ReplicationMemberReading { reference, observed_from, observed_until, member, name: None, counters }
}

pub fn given_up_writes(flavor: Flavor) -> ReplicationMemberInterval {
    let [before, after] = [(0, 5), (1, 15)].map(|(read, given_up)| reading(flavor, read, given_up));
    ReplicationMemberInterval::between(ReplicationMemberCondition::WriteConflicts, &before, &after).unwrap()
}

/// A read of that member.
pub fn read_between(from: &str, until: &str) -> NativeReadContext {
    let server = crate::instance::resource(Flavor::Mysql, MEMBER).unwrap();
    NativeReadContext {
        target: CollectionTarget::Shared(server),
        partition: SourcePartition::Target,
        observed_from: from.into(),
        observed_until: until.into(),
        database_writable: None,
    }
}
