//! The question about changes that a group or a cluster gave up, and what its member keeps of them.
use super::*;
use culprit_core::telemetry::{CollectionSelection, SourceReadExecutionScope};
use culprit_model::{StateSourceCoverage, error_detail::CollectionStop};
use culprit_mysql_knowledge::{
    conflict_losers::{
        CONFLICT_LOSERS_SOURCE, ConflictLoser, ConflictRequest,
        test_support::{MEMBER, given_up_writes},
    },
    frozen_capture::InstanceCapture,
    member_history::{ReplicationMemberCondition, ReplicationMemberInterval},
    reads::Flavor,
};
use culprit_protocol::{CollectionBudget, CollectionSubject, CollectionTarget};

/// The conflicts were counted at 07:05.
const ASKED: [&str; 2] = ["2026-12-26T07:05:02Z", "2026-12-26T07:05:03Z"];

/// The process that counted the conflicts, while it's asked.
fn server(flavor: Flavor, epoch: &str) -> InstanceCapture {
    // A member of a group is called like its server. A node of a cluster has a name of its own.
    let name = if flavor == Flavor::Mysql { MEMBER } else { "iFL88RG7XPipmQ5HOnA9iLqJw6w=" };
    let member = culprit_mysql_knowledge::instance::resource(flavor, name).unwrap();
    let [observed_from, observed_until] = ASKED.map(String::from);
    InstanceCapture { member, process_epoch: epoch.into(), observed_from, observed_until }
}

pub(crate) fn conflict_losers_question(flavor: Flavor) -> CollectionRequest {
    asked_about(flavor, given_up_writes(flavor))
}

fn asked_about(flavor: Flavor, interval: ReplicationMemberInterval) -> CollectionRequest {
    let context = server(flavor, "start").context();
    let CollectionTarget::Shared(resource) = context.target.clone() else { unreachable!() };
    let focus = SourceReadFocus {
        basis: Box::new(interval.after.reference.clone()),
        target: context.target.clone(),
        question: CONFLICT_LOSERS,
        prerequisite: SourceReadPrerequisite::Mysql(MysqlPrerequisite::WritesGivenUp { interval: Box::new(interval) }),
    };
    let execution = SourceReadExecutionScope::from_context(CONFLICT_LOSERS, &context).unwrap();
    let declared = DECLARED.iter().find(|read| matches!(read.kind, ReadKind::ConflictLosers)).unwrap();
    CollectionRequest {
        subject: CollectionSubject::Shared { resource },
        selection: CollectionSelection::SourceRead { focus: Box::new(focus), execution: Box::new(execution) },
        budget: declared.bounded(&CollectionBudget::default()),
    }
}

pub(crate) fn conflict_losers_capture(flavor: Flavor, epoch: &str) -> FrozenCapture {
    let asked = ConflictRequest::about(&given_up_writes(flavor)).unwrap();
    let losers = vec![ConflictLoser { login: "app".into(), host: "10.0.0.7".into() }];
    let found = asked.answer(ASKED[0].into(), "2026-12-25T07:00:00Z".into(), losers).unwrap();
    let coverage = StateSourceCoverage::collected(CONFLICT_LOSERS_SOURCE.into(), 1);
    FrozenCapture::ConflictLosers { owner: server(flavor, epoch), found: Box::new(found), coverage }
}

#[test]
fn the_read_gets_the_member_and_the_time_from_the_incident() {
    for flavor in [Flavor::Mysql, Flavor::Mariadb] {
        let request = conflict_losers_question(flavor);
        let CaptureSelection::ConflictLosers(read) = prepare_mysql_capture(&request).unwrap().0 else { panic!() };
        assert_eq!(CollectionSubject::Shared { resource: read.server }, request.subject);
        assert_eq!(read.asked, ConflictRequest::about(&given_up_writes(flavor)).unwrap());
    }
}

/// A pause of the cluster has a slow member, and nobody lost a change.
#[test]
fn a_pause_of_the_cluster_is_not_asked_about() {
    let paused = ReplicationMemberInterval {
        condition: ReplicationMemberCondition::FlowControl,
        ..given_up_writes(Flavor::Mariadb)
    };
    let refused = prepare_mysql_capture(&asked_about(Flavor::Mariadb, paused)).err().unwrap();
    assert_eq!(CollectionStop::from_error(&refused), CollectionStop::InvalidPage);
}

#[test]
fn the_answer_is_one_row_from_the_process_that_counted_the_conflicts() {
    for flavor in [Flavor::Mysql, Flavor::Mariadb] {
        let request = conflict_losers_question(flavor);
        let FrozenObservation { description, records } =
            bind_mysql_frozen(conflict_losers_capture(flavor, "start"), &request).unwrap();
        description.matches_request(&request).unwrap();
        assert!(description.observation.covers_request());
        let [TelemetryRecord::Operational(row)] = records.as_slice() else { panic!("one row, not {records:?}") };
        assert_eq!(
            (row.source.as_str(), description.source.as_str()),
            (CONFLICT_LOSERS_SOURCE, CONFLICT_LOSERS_SOURCE)
        );
        let restarted = bind_mysql_frozen(conflict_losers_capture(flavor, "restarted"), &request);
        assert!(restarted.is_err(), "a restarted server counts from its new start");
    }
}
