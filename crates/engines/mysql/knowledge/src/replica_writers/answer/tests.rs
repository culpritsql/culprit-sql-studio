use super::*;
use crate::{instance::resource, member_loss::test_support::lost_member, reads::Flavor};
use culprit_model::{CaptureIdentity, CaptureRevision, DatabaseIdentity, plan::digest};
use culprit_protocol::{CollectionTarget, NativeRecordIdentity, SourcePartition, batch_id};

const OBSERVED: &str = "2026-12-31T07:10:02Z";

fn context(epoch: &str, from: &str, until: &str) -> NativeReadContext {
    let server = resource(Flavor::Mysql, "bbbbbbbb-0000-4000-8000-000000000002").unwrap();
    NativeReadContext {
        target: CollectionTarget::Database(DatabaseIdentity::server(crate::ID, "orders", "db.example", 3306, None)),
        partition: SourcePartition::InstanceLocal { member: Some(server), epoch: Some(epoch.into()) },
        observed_from: from.into(),
        observed_until: until.into(),
        database_writable: Some(false),
    }
}

fn answer_of(
    epoch: &str,
    logins: &[&str],
    may_write: ReplicaClientWrites,
    source_state: SourceState,
) -> Result<ReplicaWritersAnswer> {
    let found = ReplicaWriters {
        observed_at: OBSERVED.into(),
        started_at: "2026-12-30T07:00:00Z".into(),
        logins: logins.iter().map(|login| (*login).into()).collect(),
        may_write,
    };
    let basis = lost_member().still_missing.reference;
    let revision = CaptureRevision { outbox_id: "box".into(), owner_epoch: "1".into(), sequence: "9".into() };
    let capture = CaptureIdentity { observation_id: "writers".into(), revision: Some(revision) };
    let observation = DiagnosticEvidenceRef {
        batch_id: batch_id(&capture.observation_id, basis.stream).unwrap(),
        capture,
        source_scope_id: digest(b"writers scope"),
        native_key: NativeRecordIdentity::Operational {
            source: REPLICA_WRITERS_SOURCE.into(),
            key: found.key().unwrap(),
        },
        row_ordinal: 0,
        ..basis.clone()
    };
    let read = SnapshotReceipts {
        basis,
        basis_context: context("start", "2026-12-31T07:10:00Z", "2026-12-31T07:10:01Z"),
        result: observation.capture_ref(),
        result_context: context(epoch, OBSERVED, "2026-12-31T07:10:03Z"),
        source_state,
    };
    ReplicaWritersAnswer::from_row(read, (&observation, &found))
}

use ReplicaClientWrites::{Administrators, Everybody, Nobody};

fn said(logins: &[&str], may_write: ReplicaClientWrites, state: SourceState) -> Vec<String> {
    let answer = answer_of("start", logins, may_write, state).unwrap();
    answer.words().iter().map(Message::render).collect()
}

/// The counters don't say which rows somebody changed. A login that writes to the replica for a good reason is among them.
#[test]
fn a_login_that_changed_rows_is_named_as_likely_and_not_as_the_one_who_did_it() {
    let answer = answer_of("start", &["app", "report"], Everybody, SourceState::Collected).unwrap();
    let parts = answer.retained_explanation().unwrap().participants;
    let named: Vec<_> = parts.parts.iter().map(|part| (part.kind(), part.name(), part.proof().clone())).collect();
    let likely = |name| (DerivedPartKind::Login, name, DerivedPartProof::Likely);
    assert_eq!(named, [likely("app"), likely("report")]);
    let [who, may_write] = said(&["app", "report"], Everybody, SourceState::Collected).try_into().unwrap();
    assert!(who.contains("these logins have changed rows on this server: app, report."), "{who}");
    assert!(who.contains("doesn't say which rows, so they only likely had a part"), "{who}");
    assert!(may_write.starts_with("read_only is off on this replica"), "{may_write}");
}

/// The counters run on through a switchover, so they still hold what the application wrote while this server was the source.
#[test]
fn a_replica_that_was_the_source_before_says_that_its_changes_from_then_count_too() {
    for state in [SourceState::Collected, SourceState::Partial] {
        let who = said(&["app"], Nobody, state).remove(0);
        let end = "If this server was the source for part of that time, the changes made on it then count too.";
        assert!(who.ends_with(end), "{who}");
    }
}

/// Somebody can have emptied the counters, and what a login did before the server started is in none of them.
#[test]
fn an_empty_answer_says_since_when_and_never_that_nobody_did_it() {
    let answer = answer_of("start", &[], Nobody, SourceState::Collected).unwrap();
    let explanation = answer.retained_explanation().unwrap();
    assert!(explanation.participants.parts.is_empty());
    assert_eq!((explanation.claims.len(), explanation.limitations.len()), (1, 1), "only who may write was seen");
    let [who, may_write] = said(&[], Nobody, SourceState::Collected).try_into().unwrap();
    assert!(who.contains("since") && who.contains("or since somebody last emptied its counters"), "{who}");
    assert!(who.ends_with("Whether one did before that isn't known."), "{who}");
    assert!(may_write.ends_with("Whether it did before isn't known."), "{may_write}");
}

#[test]
fn a_list_with_more_logins_than_were_read_says_so() {
    let [who, may_write] = said(&["app"], Administrators, SourceState::Partial).try_into().unwrap();
    assert!(who.contains("have changed the most rows") && who.contains("More logins have changed some."), "{who}");
    assert!(may_write.contains("doesn't stop logins with an administrator's rights"), "{may_write}");
}

/// Another process counts from another start.
#[test]
fn the_answer_comes_from_the_process_whose_channel_stopped() {
    assert!(answer_of("start", &["app"], Everybody, SourceState::Collected).is_ok());
    assert!(answer_of("later start", &["app"], Everybody, SourceState::Collected).is_err());
    let mut answer = answer_of("start", &["app"], Everybody, SourceState::Collected).unwrap();
    answer.found.started_at = "2026-12-29T07:00:00Z".into();
    assert!(!answer.is_valid(), "its row was another one");
}
