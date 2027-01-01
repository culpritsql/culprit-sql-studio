use super::*;
use crate::{
    member_log::{MemberLogEntry, MemberLogEvent, MemberLogRequest},
    member_loss::test_support::lost_member,
    reads::Flavor,
    source_question::{MysqlAnswer, MysqlPrerequisite},
};
use culprit_model::{CaptureIdentity, CaptureRevision, plan::digest};
use culprit_protocol::{CollectionTarget, NativeRecordIdentity, SourcePartition, batch_id};

const OBSERVED: &str = "2026-12-26T07:10:02Z";

fn context(epoch: &str, from: &str, until: &str) -> NativeReadContext {
    let server = crate::instance::resource(Flavor::Mysql, "bbbbbbbb-0000-4000-8000-000000000002").unwrap();
    NativeReadContext {
        target: CollectionTarget::Shared(server.clone()),
        partition: SourcePartition::InstanceLocal { member: Some(server), epoch: Some(epoch.into()) },
        observed_from: from.into(),
        observed_until: until.into(),
        database_writable: None,
    }
}

fn answer_of(epoch: &str, entries: &[(MemberLogEvent, u32)], source_state: SourceState) -> Result<MemberLogAnswer> {
    let loss = lost_member();
    let entry = |&(event, second): &(MemberLogEvent, u32)| MemberLogEntry {
        logged_at: format!("2026-12-26T07:01:{second:02}.000000Z"),
        event,
    };
    let log = MemberLogRequest::about(&loss).unwrap();
    let log = log.answer(OBSERVED.into(), entries.iter().map(entry).collect()).unwrap();
    let basis = loss.still_missing.reference;
    let revision = CaptureRevision { outbox_id: "box".into(), owner_epoch: "1".into(), sequence: "9".into() };
    let capture = CaptureIdentity { observation_id: "log".into(), revision: Some(revision) };
    let observation = DiagnosticEvidenceRef {
        batch_id: batch_id(&capture.observation_id, basis.stream).unwrap(),
        capture: capture.clone(),
        source_scope_id: digest(b"log scope"),
        native_key: NativeRecordIdentity::Operational { source: MEMBER_LOG_SOURCE.into(), key: log.key().unwrap() },
        row_ordinal: 0,
        ..basis.clone()
    };
    let read = SnapshotReceipts {
        basis,
        basis_context: context("start", "2026-12-26T07:10:00Z", "2026-12-26T07:10:01Z"),
        result: observation.capture_ref(),
        result_context: context(epoch, OBSERVED, "2026-12-26T07:10:03Z"),
        source_state,
    };
    MemberLogAnswer::from_row(read, (&observation, &log))
}

use MemberLogEvent::{Reachable, Removed, Unreachable};

fn said(entries: &[(MemberLogEvent, u32)], state: SourceState) -> String {
    answer_of("start", entries, state).unwrap().words().render()
}

#[test]
fn the_answer_says_what_the_log_shows_first_and_nothing_about_the_reason() {
    let both = said(&[(Removed, 20), (Unreachable, 5)], SourceState::Collected);
    assert!(both.starts_with("c.example:3306 became unreachable first, at"), "{both}");
    assert!(both.contains("The group took it out at"), "{both}");
    let alone = said(&[(Removed, 20)], SourceState::Collected);
    assert!(
        alone.contains("has no entry since") && alone.contains("leaves by itself is logged the same way"),
        "{alone}"
    );
    let lost = said(&[(Unreachable, 5)], SourceState::Collected);
    assert!(lost.starts_with("c.example:3306 became unreachable at"), "{lost}");
    for text in [&both, &alone, &lost] {
        assert!(!text.contains("crash") && !text.contains("stopped"), "the log doesn't say it: {text}");
    }
}

/// Seen on MySQL 8.4: a member was away for four seconds, came back, and somebody stopped it seven seconds later.
#[test]
fn a_member_that_was_back_before_it_went_did_not_become_unreachable_first() {
    let back = said(&[(Removed, 49), (Reachable, 42), (Unreachable, 38)], SourceState::Collected);
    assert!(back.starts_with("c.example:3306 was unreachable for a time and reachable again at"), "{back}");
    assert!(back.contains("The group took it out at") && back.contains("leaves by itself"), "{back}");
    let again = said(&[(Removed, 59), (Unreachable, 54), (Reachable, 42), (Unreachable, 38)], SourceState::Collected);
    assert!(again.starts_with("c.example:3306 became unreachable first, at"), "{again}");
    let there = said(&[(Reachable, 42), (Unreachable, 38)], SourceState::Collected);
    assert!(there.contains("reachable again at") && there.contains("no entry about it between then and"), "{there}");
}

#[test]
fn an_earlier_removal_has_nothing_to_do_with_the_last_one() {
    let twice = said(&[(Removed, 40), (Removed, 20), (Unreachable, 5)], SourceState::Collected);
    assert!(twice.starts_with("The group took c.example:3306 out at"), "{twice}");
    assert!(!twice.contains("became unreachable") && !twice.contains("no entry"), "an older entry has it: {twice}");
}

/// The newest entries were read, and an older one can still say that the member became unreachable.
#[test]
fn a_log_that_was_not_read_whole_does_not_say_what_is_missing_in_it() {
    let part = said(&[(Removed, 20)], SourceState::Partial);
    assert!(part.starts_with("The group took c.example:3306 out at"), "{part}");
    assert!(!part.contains("no entry"), "{part}");
}

#[test]
fn a_log_without_an_entry_proves_nothing_and_says_when_mysql_writes_one() {
    let answer = answer_of("start", &[], SourceState::Collected).unwrap();
    assert!(answer.words().render().contains("only if log_error_verbosity is 2 or more"));
    let explanation = answer.retained_explanation();
    assert!(explanation.claims.is_empty(), "nothing was seen");
    assert_eq!(explanation.limitations.len(), 1);
    let found = answer_of("start", &[(Removed, 20)], SourceState::Collected).unwrap();
    assert_eq!(found.retained_explanation().claims.len(), 1);
}

/// A restarted server has another log, and what it says is about another time.
#[test]
fn the_answer_comes_from_the_process_that_made_the_lists() {
    assert!(answer_of("start", &[], SourceState::Collected).is_ok());
    assert!(answer_of("later start", &[], SourceState::Collected).is_err());
    let mut answer = answer_of("start", &[], SourceState::Collected).unwrap();
    answer.log.address = "b.example:3306".into();
    assert!(!answer.is_valid(), "its row was about another member");
}

#[test]
fn an_answer_is_about_the_member_that_was_asked_about() {
    let answered = |loss| {
        let answer = answer_of("start", &[], SourceState::Collected).unwrap();
        MysqlPrerequisite::<()>::MemberGone { loss: Box::new(loss) }.is_answered_by(&MysqlAnswer::from(answer))
    };
    assert!(answered(lost_member()));
    let mut another = lost_member();
    another.member.address = Some("d.example:3306".into());
    assert!(!answered(another));
}
