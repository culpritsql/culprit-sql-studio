//! The question about a member that is missing from its group, and what the server's log answers.
use super::*;
use culprit_core::telemetry::{CollectionSelection, SourceObservation, SourceReadExecutionScope};
use culprit_model::{SourceState, StateSourceCoverage, error_detail::CollectionStop};
use culprit_mysql_knowledge::{
    frozen_capture::InstanceCapture,
    member_log::{MEMBER_LOG_SOURCE, MemberLogEntry, MemberLogEvent, MemberLogRequest},
    member_loss::{GroupMemberLoss, test_support::lost_member},
    reads::Flavor,
};
use culprit_protocol::{CollectionBudget, CollectionSubject, CollectionTarget};

/// Its lists end at 07:10.
const ASKED: [&str; 2] = ["2026-12-26T07:10:02Z", "2026-12-26T07:10:03Z"];

/// The process that made the lists, while it's asked about its log.
fn server(epoch: &str) -> InstanceCapture {
    let member =
        culprit_mysql_knowledge::instance::resource(Flavor::Mysql, "bbbbbbbb-0000-4000-8000-000000000002").unwrap();
    let [observed_from, observed_until] = ASKED.map(String::from);
    InstanceCapture { member, process_epoch: epoch.into(), observed_from, observed_until }
}

pub(crate) fn member_log_question() -> CollectionRequest {
    asked_about(lost_member())
}

fn asked_about(loss: GroupMemberLoss) -> CollectionRequest {
    let context = server("start").context();
    let CollectionTarget::Shared(resource) = context.target.clone() else { unreachable!() };
    let focus = SourceReadFocus {
        basis: Box::new(loss.still_missing.reference.clone()),
        target: context.target.clone(),
        question: MEMBER_LOG,
        prerequisite: SourceReadPrerequisite::Mysql(MysqlPrerequisite::MemberGone { loss: Box::new(loss) }),
    };
    let execution = SourceReadExecutionScope::from_context(MEMBER_LOG, &context).unwrap();
    let declared = DECLARED.iter().find(|read| matches!(read.kind, ReadKind::GroupMemberLog)).unwrap();
    CollectionRequest {
        subject: CollectionSubject::Shared { resource },
        selection: CollectionSelection::SourceRead { focus: Box::new(focus), execution: Box::new(execution) },
        budget: declared.bounded(&CollectionBudget::default()),
    }
}

/// The group took the member out a minute after the last list that had it.
pub(crate) fn member_log_capture(epoch: &str) -> FrozenCapture {
    let asked = MemberLogRequest::about(&lost_member()).unwrap();
    let removed = MemberLogEntry { logged_at: "2026-12-26T07:01:00.000000Z".into(), event: MemberLogEvent::Removed };
    let coverage = StateSourceCoverage::observed(MEMBER_LOG_SOURCE.into(), 1, true);
    let log = Box::new(asked.answer(ASKED[0].into(), vec![removed]).unwrap());
    FrozenCapture::MemberLog { owner: server(epoch), log, coverage }
}

#[test]
fn the_read_gets_the_member_and_the_time_from_the_incident() {
    let request = member_log_question();
    let (selection, _) = prepare_mysql_capture(&request).unwrap();
    let CaptureSelection::GroupMemberLog(read) = selection else { panic!("the log of the server") };
    assert_eq!(CollectionSubject::Shared { resource: read.server }, request.subject);
    assert_eq!(read.asked, MemberLogRequest::about(&lost_member()).unwrap());
}

/// Nobody could find such a member in the log.
#[test]
fn a_member_without_an_address_is_not_asked_about() {
    let mut nameless = lost_member();
    nameless.member.address = None;
    let refused = prepare_mysql_capture(&asked_about(nameless)).err().unwrap();
    assert_eq!(CollectionStop::from_error(&refused), CollectionStop::InvalidPage);
}

#[test]
fn the_answer_is_one_row_from_the_process_that_made_the_lists() {
    let request = member_log_question();
    let FrozenObservation { description, records } = bind_mysql_frozen(member_log_capture("start"), &request).unwrap();
    description.matches_request(&request).unwrap();
    assert!(description.observation.covers_request());
    assert_eq!(description.source, MEMBER_LOG_SOURCE);
    let [TelemetryRecord::Operational(row)] = records.as_slice() else { panic!("one row, not {records:?}") };
    assert_eq!(row.source, MEMBER_LOG_SOURCE);
    let [read] = description.observation.snapshot().unwrap().sources.as_slice() else { panic!("one source") };
    assert_eq!(read.state, SourceState::Collected);
    let snapshot = description.observation.snapshot().unwrap().clone();
    let observation = SourceObservation::Snapshot { snapshot, header: None, scope: None };
    let without_its_question = CollectionDescription { observation, ..description };
    assert!(!without_its_question.partition_is_consistent(), "nobody knows what was asked");
    assert!(
        bind_mysql_frozen(member_log_capture("restarted"), &request).is_err(),
        "a restarted server has another log"
    );
}
