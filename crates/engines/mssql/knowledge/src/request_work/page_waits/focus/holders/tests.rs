//! The holder of a page is what the server names for one task at one moment, not whoever held the latch before or after.
use super::*;
use crate::request_work::page_waits::holders::{NativeHolderObservation, PageTaskHolderRelation};
use crate::test_support::page_waits::{holder as fixture, holder_in_tempdb, holder_of_a_server, shared_target, target};
use culprit_model::plan::{DefinitionPayload, PayloadUnavailable};

type PageTaskHolderObservation = NativeHolderObservation;

mod resources;

#[test]
fn a_holder_focus_cannot_reuse_the_page_receipt_for_another_task() {
    let (mut focus, _, _) = fixture();
    focus.task.execution_context_id += 1;
    assert!(focus.task.is_valid());
    assert!(focus.page.is_valid());
    assert!(!focus.is_valid());
    assert!(focus.key().is_err());
}

#[test]
fn task_holder_keeps_native_task_and_exact_request_generations_without_replacing_the_waiter() {
    let (focus, context, value) = fixture();
    let decoded: PageTaskHolderObservation = serde_json::from_slice(&serde_json::to_vec(&value).unwrap()).unwrap();
    assert!(focus.accepts_observation(&context, &decoded));
    assert_ne!(decoded.before.holder.request.as_ref().unwrap().key, focus.participant.original.key);
    assert_eq!(decoded.page.as_ref().unwrap().task_wait.as_ref().unwrap().task_address, focus.task.task_address);
    assert_ne!(decoded.before.observed_at, decoded.after.observed_at);
    assert_eq!(decoded.after_task.as_ref().unwrap().observed_at, decoded.after.observed_at);
}

#[test]
fn point_holders_can_change_without_rewriting_the_first_native_holder() {
    let (focus, context, mut value) = fixture();
    let holder = &mut value.after.holder;
    holder.task.as_mut().unwrap().task_address = "0000000000000045".into();
    holder.task.as_mut().unwrap().session_id = Some(45);
    holder.request.as_mut().unwrap().key.session.id = "45".into();
    value.after_task.as_mut().unwrap().blocking_task_address = Some("0000000000000045".into());
    value.after_task.as_mut().unwrap().blocking_session_id = Some(45);
    assert!(focus.accepts_observation(&context, &value));
    assert_eq!(value.before.holder.request.as_ref().unwrap().key.session.id, "43");
    assert_eq!(value.after.holder.request.as_ref().unwrap().key.session.id, "45");
}

#[test]
fn pointer_only_pid_only_ambiguous_and_sentinel_evidence_never_acquire_a_request() {
    let (focus, context, value) = fixture();
    for relation in [
        PageTaskHolderRelation::TaskOnly,
        PageTaskHolderRelation::Sentinel,
        PageTaskHolderRelation::Ambiguous,
        PageTaskHolderRelation::NotReported,
        PageTaskHolderRelation::SelfReference,
        PageTaskHolderRelation::Changed,
    ] {
        let mut changed = value.clone();
        let holder = &mut changed.after.holder;
        holder.relation = relation;
        holder.request = None;
        match relation {
            PageTaskHolderRelation::Ambiguous => {
                holder.matching_owner_rows = 2;
                holder.task = None;
            }
            PageTaskHolderRelation::Sentinel => {
                holder.matching_owner_rows = 0;
                holder.task = None;
                changed.after_task.as_mut().unwrap().blocking_session_id = Some(-4);
            }
            PageTaskHolderRelation::NotReported => {
                holder.matching_owner_rows = 0;
                holder.task = None;
                changed.after_task.as_mut().unwrap().blocking_task_address = None;
            }
            PageTaskHolderRelation::SelfReference => {
                holder.matching_owner_rows = 0;
                holder.task = None;
                changed.after_task.as_mut().unwrap().blocking_task_address = Some(focus.task.task_address.clone());
            }
            _ => {}
        }
        assert!(focus.accepts_observation(&context, &changed), "{relation:?}");
        changed.after.holder.request = value.after.holder.request.clone();
        assert!(!changed.is_valid(), "{relation:?} must not attach a current request");
    }
}

#[test]
fn task_request_member_role_database_mapping_and_clock_tampering_cannot_borrow_original_authority() {
    let (focus, context, value) = fixture();
    for field in ["owner-session", "owner-request", "owner-task", "waiter-task", "clock", "role", "target"] {
        let mut changed = value.clone();
        match field {
            "owner-session" => changed.after.holder.request.as_mut().unwrap().key.session.id = "99".into(),
            "owner-request" => {
                changed.after.holder.request.as_mut().unwrap().key.request.as_mut().unwrap().id = "99".into()
            }
            "owner-task" => changed.after.holder.task.as_mut().unwrap().task_address = "0000000000000099".into(),
            "waiter-task" => changed.after_task.as_mut().unwrap().task_address = "0000000000000099".into(),
            "clock" => changed.after.observed_at = "2026-11-13T09:00:00Z".into(),
            "role" => changed.after.database_writable = Some(false),
            _ => changed
                .page
                .as_mut()
                .unwrap()
                .target
                .as_mut()
                .unwrap()
                .object
                .as_mut()
                .unwrap()
                .native
                .qualifiers
                .insert("modified_without_offset".into(), "2020-02-01T00:00:00".into())
                .map(|_| ())
                .unwrap_or(()),
        }
        assert!(!focus.accepts_observation(&context, &changed), "{field}");
    }
    for field in ["member", "epoch", "role", "database"] {
        let mut changed = context.clone();
        match field {
            "member" => {
                if let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut changed.partition {
                    member.native.id = "other".into();
                }
            }
            "epoch" => {
                if let SourcePartition::InstanceLocal { epoch, .. } = &mut changed.partition {
                    *epoch = Some("other".into());
                }
            }
            "role" => changed.database_writable = None,
            _ => {
                changed.target =
                    culprit_model::identity::DatabaseIdentity::server(crate::ID, "other", "fixture.invalid", 1433, None)
                        .into()
            }
        }
        assert!(!focus.accepts_observation(&changed, &value), "{field}");
    }
}

#[test]
fn task_request_identity_is_independent_of_sql_payload_availability_and_coordinator_wait() {
    let (mut focus, context, mut value) = fixture();
    focus.participant.original.wait = None;
    value.focus_key = focus.key().unwrap();
    for point in [&mut value.before, &mut value.after] {
        point.holder.request.as_mut().unwrap().statement =
            DefinitionPayload::Unavailable { reason: PayloadUnavailable::Restricted };
    }
    assert!(focus.accepts_observation(&context, &value));
    value.after.request = PageWaitRequestState::Changed;
    value.after.wait = PageWaitRelation::Unqualified;
    assert!(!focus.accepts_observation(&context, &value));
}

#[test]
fn the_page_a_holder_was_asked_for_is_the_one_from_that_moment_and_task() {
    let (focus, _, _) = fixture();
    let mut original = *crate::test_support::page_waits::writer().2.page.unwrap();
    original.resource = focus.task.resource.clone();
    original.task_wait = Some(focus.task.clone());
    let selected = focus.native_selection().unwrap();
    assert!(selected.matches_page(&original));

    let mut later = original.clone();
    later.observed_until = "2026-11-13T10:00:00.9Z".into();
    assert!(!selected.matches_page(&later));
    let mut another_task = original.clone();
    another_task.task_wait.as_mut().unwrap().execution_context_id += 1;
    assert!(!selected.matches_page(&another_task));
    let mut another_table = original.clone();
    let object = another_table.target.as_mut().unwrap().object.as_mut().unwrap();
    object.native.qualifiers.insert("modified_without_offset".into(), "2020-02-01T00:00:00".into());
    assert!(!selected.matches_page(&another_table));
    original.task_wait = None;
    assert!(!selected.matches_page(&original));
}

#[test]
fn a_holder_is_asked_for_only_while_a_task_waits_for_a_known_page_of_a_database() {
    let (_, context, value) = fixture();
    let page = *value.page.unwrap();
    assert!(page.supports_task_holders(&context.target));
    let shared = shared_target(page.target.as_ref().unwrap(), "2026-11-13T10:00:00Z", "2026-11-13T10:00:01Z");
    let PageTargetScope::SharedResource { context: server } = &shared.scope else { panic!("{:?}", shared.scope) };
    assert!(!page.supports_task_holders(&server.target), "the request was looked for in one database");
    let mut of_a_server = page.clone();
    of_a_server.request.scope = ActivityScopeBasis::InstanceMember;
    (of_a_server.target, of_a_server.resolution) = (None, PageWaitResolution::ReadOnce);
    assert!(of_a_server.supports_task_holders(&server.target), "a server needs no name of the page");
    assert!(!of_a_server.supports_task_holders(&context.target));
    of_a_server.statement_identity = None;
    assert!(!of_a_server.supports_task_holders(&server.target), "nobody saw the task wait twice");
    let without = |change: fn(&mut NativePageWait)| {
        let mut page = page.clone();
        change(&mut page);
        page.supports_task_holders(&context.target)
    };
    assert!(!without(|page| page.task_wait = None));
    assert!(!without(|page| page.task_wait.as_mut().unwrap().resource.kind = WaitResourceKind::PageIo));
    assert!(!without(|page| page.resolution = PageWaitResolution::PermissionDenied));
    assert!(!without(|page| page.target = None));
    assert!(!without(|page| page.target.as_mut().unwrap().header.object_id = None), "nobody can tell it again");
}

/// Only a question that goes without the page's table has an answer that says that nobody compared it.
#[test]
fn an_answer_without_the_table_of_the_page_is_only_for_a_question_without_it() {
    for (focus, context, value) in [holder_of_a_server(), holder_in_tempdb()] {
        let mut with_a_table = focus.clone();
        with_a_table.target = Some(Box::new(target()));
        assert!(focus.is_valid() && !with_a_table.is_valid());
        for state in [PageWriterTargetState::CurrentMapped, PageWriterTargetState::ChangedTarget] {
            let changed = PageTaskHolderObservation { target_state: state, ..value.clone() };
            assert!(!focus.accepts_observation(&context, &changed), "{state:?}");
        }
    }

    let (mut focus, context, mut value) = fixture();
    (value.target_state, value.final_target) = (PageWriterTargetState::NotCompared, None);
    assert!(!value.is_valid() && !focus.accepts_observation(&context, &value), "the answer has the table");
    let key = focus.key().unwrap();
    focus.target = None;
    assert_ne!(focus.key().unwrap(), key, "that would be another question");
}

/// SQL Server says who holds a page without saying what the page is. So a task can be asked about wherever nobody could have
/// known that, and nowhere where the answer only came too late.
#[test]
fn a_task_can_be_asked_about_wherever_nobody_can_say_what_its_page_is() {
    use PageWaitResolution::{OutsideDatabase, PermissionDenied, ReadOnce, Unavailable, Unsupported};
    let page = |(focus, _, value): (PageTaskHolderFocus<_>, NativeReadContext, PageTaskHolderObservation),
                resolution| {
        let mut page = *value.page.unwrap();
        if resolution != ReadOnce {
            (page.resolution, page.target, page.read_once) = (resolution, None, None);
            (page.statement_identity, page.plan_identity) = (None, None);
            (page.before_check, page.after_check) = (None, None);
        }
        assert!(page.is_valid(), "{resolution:?}");
        let is_asked = page.supports_task_holders(&focus.participant.target);
        let names_its_statement = is_asked || page.hides_task_page();
        assert_eq!(page.waiting_statement().is_some(), names_its_statement, "{resolution:?}");
        let original = focus.participant.request_origin();
        assert_eq!(page.continues(original.work()), names_its_statement, "{resolution:?}");
        is_asked
    };
    for (resolution, of_its_database, in_tempdb, of_a_server) in [
        (Unsupported, true, true, true),
        (PermissionDenied, false, true, true),
        (OutsideDatabase, false, false, false),
        (Unavailable, false, false, false),
    ] {
        let asked = [fixture(), holder_in_tempdb(), holder_of_a_server()].map(|holder| page(holder, resolution));
        assert_eq!(asked, [of_its_database, in_tempdb, of_a_server], "{resolution:?}");
    }
    assert!([holder_in_tempdb(), holder_of_a_server()].into_iter().all(|holder| page(holder, ReadOnce)));
}

#[test]
fn a_page_changed_hands_only_if_one_of_the_two_looks_shows_it() {
    let (focus, context, mut value) = fixture();
    value.target_state = PageWriterTargetState::ChangedTarget;
    assert!(value.is_valid() && !focus.accepts_observation(&context, &value), "both looks show the same page");
    let rebuilt = |target: &mut MappedPageTarget| {
        let object = target.object.as_mut().unwrap();
        object.native.qualifiers.insert("modified_without_offset".into(), "2020-02-01T00:00:00".into());
    };
    let mut at_the_end = value.clone();
    rebuilt(&mut at_the_end.final_target.as_mut().unwrap().target);
    assert!(focus.accepts_observation(&context, &at_the_end));
    let mut at_once = value;
    rebuilt(at_once.page.as_mut().unwrap().target.as_mut().unwrap());
    assert!(focus.accepts_observation(&context, &at_once));
}

/// After a failover the same numbers can stand for something else.
#[test]
fn a_question_about_a_page_of_a_database_says_whether_that_took_writes() {
    let (mut focus, _, _) = fixture();
    assert!(focus.is_valid());
    focus.participant.database_writable = None;
    assert!(!focus.is_valid());
}

#[test]
fn a_holder_is_asked_for_only_for_a_request_that_a_poll_saw_at_work_there() {
    let (focus, _, _) = fixture();
    let asked = |change: fn(&mut ActivityRequestFocus<_>)| {
        let mut focus = focus.clone();
        change(&mut focus.participant);
        assert!(focus.participant.is_valid());
        focus.is_valid()
    };
    assert!(asked(|_| ()));
    assert!(!asked(|request| request.source = "another-read".into()));
    assert!(
        !asked(|request| request.original.scope = ActivityScopeBasis::SessionDatabase),
        "only its session was there"
    );
}
