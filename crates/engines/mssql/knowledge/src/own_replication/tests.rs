use super::*;
use crate::{
    own_scopes::tests::{Own, REPLICA, Read, replication},
    replication::{
        hyperscale::MssqlReplicationScope,
        reads::{availability_replica, fixture::availability},
        samples::{MssqlAzureReplicaState, MssqlReplicaDatabaseProgress},
    },
};
use culprit_model::DatabaseIdentity;

/// What a replica says about its own copy of the database.
fn local_state(replica: &str) -> OwnedSample {
    OwnedSample::AzureLocal(Box::new(MssqlAzureReplicaState {
        database_id: 5,
        replica_id: replica.into(),
        is_local: true,
        database_writable: true,
        observed_at: "2020-01-01T00:00:02Z".into(),
        group_id: None,
        group_database_id: None,
        progress: MssqlReplicaDatabaseProgress { state: Some(2), ..Default::default() },
    }))
}

fn group_state() -> OwnedSample {
    availability_replica(&availability()).unwrap()
}

fn context(read: &Read, writable: Option<bool>) -> NativeReadContext {
    read.snapshot.read_context(&read.target, &read.partition, writable)
}

#[test]
fn the_name_of_the_member_belongs_to_the_read_that_recorded_it() {
    let (member, read) = replication();
    assert_eq!(member.names_member_of(&read, &read.snapshot), Some(true));
    let mut elsewhere = read.clone();
    elsewhere.target = DatabaseIdentity::server(crate::ID, "stock", "recorded-server", 1433, None).into();
    assert_eq!(member.names_member_of(&elsewhere, &elsewhere.snapshot), Some(false));
    let row = Own::from(local_state(REPLICA));
    assert_eq!(row.names_member_of(&read, &read.snapshot), None, "a row names no member");

    assert!(member.names_member_at(&context(&read, Some(true))));
    for (writable, other) in [(Some(false), &read), (None, &read), (Some(true), &elsewhere)] {
        assert!(!member.names_member_at(&context(other, writable)), "{writable:?}");
    }
    assert!(!row.names_member_at(&context(&read, Some(true))));
}

#[test]
fn a_replica_speaks_only_for_itself() {
    let (member, read) = replication();
    let here = context(&read, Some(true));
    let own = Own::from(local_state(REPLICA));
    assert!(own.replication_row().unwrap().needs_member() && own.was_given_by(&member, &here));
    let other = Own::from(local_state("44444444-4444-4444-4444-444444444444"));
    assert!(other.replication_row().unwrap().is_valid() && !other.was_given_by(&member, &here));
    assert!(!own.was_given_by(&own, &here), "a row is no member");
    let stranger = MssqlReplicationScope { database_id: 6, replica_id: REPLICA.into() };
    let stranger = Own::MssqlReplicationScope { scope: Box::new(stranger), database_writable: true };
    assert!(!own.was_given_by(&stranger, &here), "another database of the same server");
}

#[test]
fn a_row_of_a_reader_keeps_its_key_as_a_fact() {
    for sample in [local_state(REPLICA), group_state()] {
        let key = sample.as_sample().key();
        assert_eq!(Own::from(sample).replication_row().unwrap().key(), key);
    }
    let group = Own::from(group_state());
    let row = group.replication_row().unwrap();
    assert!(!row.needs_member() && ReplicationRow::accepts_source(&row, "a name of the embedding program"));
    assert!(replication().0.replication_row().is_none());
}

#[test]
fn a_shared_copy_keeps_the_member_and_refuses_what_is_no_part_of_a_replication() {
    let (mut member, read) = replication();
    member.redact_replication_for_sharing().unwrap();
    assert_eq!(member.names_member_of(&read, &read.snapshot), Some(true));
    assert!(Own::ReadableSecondaryRecoveryScope.redact_replication_for_sharing().is_err());
}
