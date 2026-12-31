use super::*;
use crate::{
    conflict_losers::{ConflictLoser, ConflictRequest, MAX_LOSERS, test_support},
    instance::resource,
    reads::Flavor,
    source_question::{MysqlAnswer, MysqlPrerequisite},
};
use culprit_model::{
    plan::digest,
    redact::{redact_message_values, redact_message_with},
};
use culprit_protocol::{CollectionTarget, NativeRecordIdentity, SourcePartition, batch_id};

const OBSERVED: &str = "2026-12-26T07:05:02Z";

fn context(epoch: &str, from: &str, until: &str) -> NativeReadContext {
    let server = resource(Flavor::Mysql, test_support::MEMBER).unwrap();
    NativeReadContext {
        target: CollectionTarget::Shared(server.clone()),
        partition: SourcePartition::InstanceLocal { member: Some(server), epoch: Some(epoch.into()) },
        observed_from: from.into(),
        observed_until: until.into(),
        database_writable: None,
    }
}

fn answer_of(
    flavor: Flavor,
    epoch: &str,
    accounts: &[(&str, &str)],
    source_state: SourceState,
) -> Result<ConflictLosersAnswer> {
    let interval = test_support::given_up_writes(flavor);
    let losers = accounts.iter().map(|&(login, host)| ConflictLoser { login: login.into(), host: host.into() });
    let asked = ConflictRequest::about(&interval).unwrap();
    let found = asked.answer(OBSERVED.into(), "2026-12-25T07:00:00Z".into(), losers.collect())?;
    let basis = interval.after.reference;
    let mut capture = basis.capture.clone();
    capture.observation_id = "losers".into();
    let observation = DiagnosticEvidenceRef {
        batch_id: batch_id(&capture.observation_id, basis.stream).unwrap(),
        capture,
        source_scope_id: digest(b"losers scope"),
        native_key: NativeRecordIdentity::Operational {
            source: CONFLICT_LOSERS_SOURCE.into(),
            key: found.key().unwrap(),
        },
        record_id: digest(b"losers").into(),
        row_ordinal: 0,
        ..basis.clone()
    };
    let read = SnapshotReceipts {
        basis,
        basis_context: context("start", "2026-12-26T07:05:00Z", "2026-12-26T07:05:01Z"),
        result: observation.capture_ref(),
        result_context: context(epoch, OBSERVED, "2026-12-26T07:05:03Z"),
        source_state,
    };
    ConflictLosersAnswer::from_row(read, (&observation, &found))
}

fn said(flavor: Flavor, accounts: &[(&str, &str)], state: SourceState) -> Vec<String> {
    answer_of(flavor, "start", accounts, state).unwrap().words().iter().map(Message::render).collect()
}

/// The one whose change was given up isn't responsible for that. Whoever wrote the same row on the other member had a part
/// as well, and nobody knows who that was.
#[test]
fn who_lost_is_likely_and_the_winner_stays_unknown() {
    let accounts = [("app", "10.0.0.7"), ("app", "10.0.0.8"), ("report", "10.0.0.9")];
    for flavor in [Flavor::Mysql, Flavor::Mariadb] {
        let answer = answer_of(flavor, "start", &accounts, SourceState::Collected).unwrap();
        let parts = answer.retained_explanation().unwrap().participants;
        let named: Vec<_> = parts.parts.iter().map(|part| (part.kind(), part.name(), part.proof().clone())).collect();
        let likely = |name| (DerivedPartKind::Login, name, DerivedPartProof::Likely);
        assert_eq!(named, [likely("app"), likely("report")], "each login once");
        let [who] = said(flavor, &accounts, SourceState::Collected).try_into().unwrap();
        assert!(who.contains("app@10.0.0.7, app@10.0.0.8 and report@10.0.0.9"), "{who}");
        assert!(who.ends_with("doesn't record whose change won."), "{who}");
    }
}

/// Without its address, nobody finds the client.
#[test]
fn a_stored_and_a_shared_report_show_the_whole_account() {
    for flavor in [Flavor::Mysql, Flavor::Mariadb] {
        let said = answer_of(flavor, "start", &[("app", "10.0.0.7")], SourceState::Collected).unwrap().words();
        let (mut stored, mut shared) = (said.clone(), said.clone());
        stored.iter_mut().for_each(|words| redact_message_values(words, &|_| "?".to_owned()));
        shared.iter_mut().for_each(|words| redact_message_with(words, &mut |_, _| "?".to_owned()));
        assert_eq!((stored, shared), (said.clone(), said));
    }
}

#[test]
fn only_the_row_of_a_saved_answer_can_disprove_it() {
    let read = |login| {
        let answer = answer_of(Flavor::Mysql, "start", &[(login, "10.0.0.7")], SourceState::Collected);
        MysqlAnswer::from(answer.unwrap())
    };
    let saved = read("app");
    assert!(saved.still_holds(Some(&read("app"))));
    assert!(!saved.still_holds(Some(&read("report"))), "the archive names somebody else");
    assert!(saved.still_holds(None), "the row has left the archive, and the answer has kept it");
}

/// MariaDB counts every COMMIT that failed since it started, so the report must not say more than that.
#[test]
fn each_product_says_what_it_knows_and_since_when() {
    let accounts = [("app", "10.0.0.7")];
    let [refused] = said(Flavor::Mysql, &accounts, SourceState::Collected).try_into().unwrap();
    assert!(refused.contains("2026-12-26") && refused.contains("because another member had changed"), "{refused}");
    let [failed] = said(Flavor::Mariadb, &accounts, SourceState::Collected).try_into().unwrap();
    assert!(failed.contains("2026-12-25") && failed.contains("only likely lost"), "{failed}");
}

#[test]
fn an_empty_answer_never_says_that_nobody_lost() {
    for (flavor, why) in [(Flavor::Mysql, "emptied"), (Flavor::Mariadb, "before its COMMIT")] {
        let answer = answer_of(flavor, "start", &[], SourceState::Collected).unwrap();
        let explanation = answer.retained_explanation().unwrap();
        assert!(explanation.participants.parts.is_empty());
        assert_eq!((explanation.claims.len(), explanation.limitations.len()), (0, 1));
        let [who] = said(flavor, &[], SourceState::Collected).try_into().unwrap();
        assert!(who.contains(why), "{who}");
    }
}

#[test]
fn a_list_with_more_accounts_than_were_read_says_so() {
    let hosts: Vec<String> = (0..MAX_LOSERS).map(|number| format!("10.0.0.{number}")).collect();
    let accounts: Vec<_> = hosts.iter().map(|host| ("app", host.as_str())).collect();
    let [_, more] = said(Flavor::Mysql, &accounts, SourceState::Partial).try_into().unwrap();
    assert!(more.starts_with("More accounts"), "{more}");
}

/// A member can give up changes twice, and each time has an answer of its own.
#[test]
fn an_answer_is_about_the_time_that_was_asked_about() {
    let answered = |interval| {
        let answer = answer_of(Flavor::Mysql, "start", &[], SourceState::Collected).unwrap();
        MysqlPrerequisite::<()>::WritesGivenUp { interval: Box::new(interval) }
            .is_answered_by(&MysqlAnswer::from(answer))
    };
    let asked = test_support::given_up_writes(Flavor::Mysql);
    assert!(answered(asked.clone()));
    let mut later = asked;
    later.after.observed_until = "2026-12-26T07:05:02Z".into();
    assert!(!answered(later));
}

/// Another process counts from another start.
#[test]
fn the_answer_comes_from_the_process_that_gave_up_the_changes() {
    let accounts = [("app", "10.0.0.7")];
    assert!(answer_of(Flavor::Mysql, "start", &accounts, SourceState::Collected).is_ok());
    assert!(answer_of(Flavor::Mysql, "later start", &accounts, SourceState::Collected).is_err());
    let mut answer = answer_of(Flavor::Mysql, "start", &accounts, SourceState::Collected).unwrap();
    answer.found.until = "2026-12-26T07:04:00Z".into();
    assert!(!answer.is_valid(), "its row was another one");
}
