//! The task that holds the page a parallel worker waits for.
use super::{source, writers};
use crate::request_work::page_waits::{
    MssqlPageTaskWait, PageWaitRelation, PageWaitRequestState,
    focus::holders::PageTaskHolderFocus,
    holders::{
        MssqlPageTaskHolder, MssqlPageTaskHolderPoint, MssqlPageTaskIdentity, NativeHolderObservation,
        PageTaskHolderRelation, PageTaskHolderTargetCheck,
    },
    report::{holders::explain_task_holders, incident},
    writers::PageWriterTargetState,
};
use crate::{
    activity::MssqlActivityPoint,
    test_support::page_waits::{hide_object, holder_of_a_server, reference},
};
use culprit_model::{
    NativeIdentity, SourceState,
    derived_diagnosis::DerivedParticipantRole as Role,
    plan::{DefinitionPayload, PayloadUnavailable},
    t,
    wait_resources::{ObservedWaitResource, WaitResourceKind},
};
use culprit_mssql_portable::reports::page_holders::PageTaskHolderBound;
use culprit_protocol::{
    NativeReadContext, NativeRecordIdentity,
    derived_diagnosis::{
        explanation::{Doubt, IncidentExplanation},
        participants::{
            DerivedParticipant, DerivedParticipantStatement, DerivedStatementProof, DerivedWaitEdge,
            DerivedWaitResource,
        },
        responsibility::StatementEvidence,
    },
};

fn fixture() -> (PageTaskHolderFocus<MssqlActivityPoint>, NativeReadContext, NativeHolderObservation) {
    let (writer, mut context, value) = writers::fixture();
    let mut page = *value.page.unwrap();
    let task = MssqlPageTaskWait {
        observed_at: page.observed_from.clone(),
        session_id: 61,
        request_id: 0,
        execution_context_id: 2,
        task_address: "0000000000000061".into(),
        wait_type: "PAGELATCH_EX".into(),
        wait_duration_ms: Some(culprit_model::Counter::new(9_007_199_254_740_993)),
        resource: ObservedWaitResource {
            kind: WaitResourceKind::MemoryPage,
            native: NativeIdentity::new("7:1:4144").qualified("source", "sys.dm_os_waiting_tasks.resource_description"),
        },
        resource_address: Some("0000000000000044".into()),
        blocking_task_address: Some("0000000000000062".into()),
        blocking_session_id: Some(62),
        blocking_execution_context_id: Some(0),
    };
    page.task_wait = Some(task.clone());
    page.resource = task.resource.clone();
    let mut reference = writer.page;
    reference.native_key = NativeRecordIdentity::Operational { source: page.source.clone(), key: page.key().unwrap() };
    let focus = PageTaskHolderFocus {
        participant: writer.waiter.participant,
        page: reference,
        address: page.observed_address.unwrap(),
        task: task.clone(),
        target: page.target.clone(),
        original_observed_until: page.observed_until.clone(),
    };
    context.observed_from = "2026-11-13T10:01:00Z".into();
    context.observed_until = "2026-11-13T10:01:01Z".into();
    page.observed_from = "2026-11-13T10:01:00.1Z".into();
    page.observed_until = "2026-11-13T10:01:00.9Z".into();
    page.before_check.as_mut().unwrap().observed_at = "2026-11-13T10:01:00.2Z".into();
    page.after_check.as_mut().unwrap().observed_at = "2026-11-13T10:01:00.8Z".into();
    page.task_wait.as_mut().unwrap().observed_at = page.observed_from.clone();
    let holder = MssqlPageTaskHolder {
        relation: PageTaskHolderRelation::QualifiedRequest,
        matching_owner_rows: 1,
        task: Some(MssqlPageTaskIdentity {
            task_address: "0000000000000062".into(),
            session_id: Some(62),
            request_id: Some(0),
            execution_context_id: 0,
        }),
        request: Some(Box::new(value.candidates[0].request.clone().unwrap())),
    };
    let before = MssqlPageTaskHolderPoint {
        observed_at: page.observed_from.clone(),
        database_writable: Some(true),
        request: PageWaitRequestState::SameStatement,
        wait: PageWaitRelation::OriginalObserved,
        holder,
    };
    let mut after = before.clone();
    after.observed_at = "2026-11-13T10:01:00.95Z".into();
    let mut after_task = task;
    after_task.observed_at = after.observed_at.clone();
    let row = NativeHolderObservation {
        observed_from: context.observed_from.clone(),
        observed_until: context.observed_until.clone(),
        focus_key: focus.key().unwrap(),
        target_state: PageWriterTargetState::CurrentMapped,
        final_target: Some(Box::new(PageTaskHolderTargetCheck {
            observed_at: "2026-11-13T10:01:00.92Z".into(),
            target: page.target.clone().unwrap(),
        })),
        page: Some(Box::new(page)),
        before,
        after_task: Some(after_task),
        after,
    };
    assert!(focus.accepts_observation(&context, &row));
    (focus, context, row)
}

fn explained(
    focus: &PageTaskHolderFocus<MssqlActivityPoint>,
    context: &NativeReadContext,
    row: &NativeHolderObservation,
) -> IncidentExplanation {
    let read = NativeRecordIdentity::Operational { source: "page-holders".into(), key: focus.key().unwrap() };
    incident::holders(focus, context, row, &source(SourceState::Partial), &reference(read, 0)).unwrap()
}

fn holders(incident: &IncidentExplanation) -> Vec<&DerivedParticipant> {
    incident.participants.entries.iter().filter(|entry| entry.is(Role::Holder)).collect()
}

fn is_responsible(entry: &DerivedParticipant) -> bool {
    entry.statements.iter().any(|known| match known {
        DerivedParticipantStatement::Responsible { statement } => {
            *statement.proof() == DerivedStatementProof::RunningTask
        }
        _ => false,
    })
}

/// The poll and the read of the writers can't tell who had the page. This read can, so what they say about that goes.
#[test]
fn the_read_that_names_the_holder_takes_back_that_nobody_knows_it() {
    let (focus, context, row) = fixture();
    let incident = explained(&focus, &context, &row);
    assert!(incident.doubts.iter().all(|doubt| doubt.until == StatementEvidence::RunningTask));
    let is_own = |doubt: &&Doubt| incident.limitations.contains(&doubt.text);
    let (own, others): (Vec<_>, Vec<_>) = incident.doubts.iter().partition(is_own);
    let [own] = own[..] else { panic!("{incident:?}") };
    assert!(own.text.render().ends_with("or the cause of the incident."), "{own:?}");
    let then = own.then.as_ref().unwrap().render();
    assert!(then.starts_with("The read doesn't show how much of the waiting this task caused"), "{then}");
    let texts: Vec<_> = others.iter().map(|doubt| (doubt.text.render(), &doubt.then)).collect();
    let gone = [t!("view.page_waits.limit.ownership"), t!("view.page_writers.limit.ownership")];
    assert_eq!(texts, gone.map(|text| (text, &None)));
}

/// A page is held only while a statement works on it. So one statement at both looks is proven, and nothing less is. Each
/// look says for itself whom it saw, and the case joins them.
#[test]
fn a_statement_is_responsible_only_if_both_looks_found_it_with_the_page() {
    let (focus, context, row) = fixture();
    let incident = explained(&focus, &context, &row);
    let [before, after] = holders(&incident)[..] else { panic!("{incident:?}") };
    assert!(is_responsible(before) && is_responsible(after) && before.actor == after.actor);
    for (holder, look, task) in [(before, &row.before, None), (after, &row.after, row.after_task.as_ref())] {
        let task = task.or(row.page.as_ref().unwrap().task_wait.as_ref()).unwrap();
        let shown = holder.statements.iter().find_map(|known| match known {
            DerivedParticipantStatement::Responsible { statement } => Some(statement.relations()),
            _ => None,
        });
        let [shown] = shown.unwrap() else { panic!("{holder:?}") };
        assert!(shown.when.is_look_at(&look.observed_at), "each look proves it for itself");
        let held = Some(DerivedWaitResource::Identified { resource: task.resource.clone() });
        assert_eq!(shown.held, held, "and only for the page that the other one waited for");
    }
    assert_eq!(incident.participants.entries.len(), 3, "the request that waited, and who had the page at each look");

    let mut seen_once = row.clone();
    seen_once.before.holder.relation = PageTaskHolderRelation::TaskOnly;
    seen_once.before.holder.request = None;
    let mut next_statement = row.clone();
    let request = next_statement.after.holder.request.as_mut().unwrap();
    request.statement_identity = Some(NativeIdentity::new("next").qualified("statement_start_offset", "0"));
    for (changed, looks) in [(seen_once, 1), (next_statement, 2)] {
        let incident = explained(&focus, &context, &changed);
        let holders = holders(&incident);
        assert_eq!(holders.len(), looks);
        assert!(holders.iter().all(|holder| !is_responsible(holder) && !holder.statements.is_empty()));
    }

    let incident = explained(&focus, &context, &without_a_mapped_page(row));
    assert!(holders(&incident).is_empty(), "nothing says any more which object the page belongs to");
    assert_eq!(incident.participants.entries.len(), 2, "the session is shown nevertheless");
}

/// The poll of a whole server saw the wait. Nobody compares what the page belongs to then, but the server names its holder.
#[test]
fn a_statement_is_responsible_for_a_page_in_any_database_of_a_server() {
    let (focus, context, row) = holder_of_a_server();
    let incident = explained(&focus, &context, &row);
    let [before, after] = holders(&incident)[..] else { panic!("{incident:?}") };
    assert!(is_responsible(before) && is_responsible(after) && before.actor == after.actor);
    assert!(incident.claims.iter().any(|claim| claim.1.render().contains("dbo.orders")), "{incident:?}");
    let names_the_table = |edge: &DerivedWaitEdge| edge.object.is_some() || edge.index.is_some();
    assert!(!incident.participants.edges.iter().any(names_the_table), "the page could have got another owner");

    let mut gone = row.clone();
    gone.target_state = PageWriterTargetState::NoLongerObserved;
    (gone.after.wait, gone.after_task) = (PageWaitRelation::NoLongerObserved, None);
    gone.after.holder = nobody_known();
    assert!(focus.accepts_observation(&context, &gone));
    let incident = explained(&focus, &context, &gone);
    assert!(holders(&incident).is_empty(), "nobody waited any more at the second look");
}

/// The server didn't show the task that waits, so it didn't say who has its page either.
fn nobody_known<Request>() -> MssqlPageTaskHolder<Request> {
    MssqlPageTaskHolder {
        relation: PageTaskHolderRelation::Unavailable,
        matching_owner_rows: 0,
        task: None,
        request: None,
    }
}

/// The second look names the task that has the page, and the first one found neither the page nor its holder.
fn without_a_mapped_page(mut row: NativeHolderObservation) -> NativeHolderObservation {
    row.page = None;
    row.final_target = None;
    row.before.wait = PageWaitRelation::NoLongerObserved;
    row.before.holder = nobody_known();
    row.target_state = PageWriterTargetState::Unavailable;
    row
}

#[test]
fn native_task_holder_is_an_exact_point_request_without_contribution_or_continuous_ownership() {
    let (focus, context, row) = fixture();
    let report = explain_task_holders(&focus, &context, Some(&row), Some(&source(SourceState::Partial))).unwrap();
    assert_eq!(report.original_page, focus.page);
    assert_eq!(report.entries.len(), 2);
    assert_eq!(report.entries[0].bound, PageTaskHolderBound::Before);
    assert_eq!(report.entries[1].bound, PageTaskHolderBound::After);
    assert_eq!(report.entries[0].request.as_ref().unwrap().session.id, "62");
    assert_eq!(report.summary, t!("view.page_holders.summary.same"));
    for key in ["view.page_holders.limit.point", "view.page_holders.limit.contribution", "view.page_holders.limit.task"]
    {
        assert!(report.limitations.iter().any(|text| text.as_str() == culprit_model::i18n::t(key, &[])));
    }
    assert_eq!(report.entries[0].investigation, t!("view.page_holders.investigate.request"));
    assert!(!serde_json::to_string(&report).unwrap().contains("private-writer-value"));
}

/// Without the right nobody can say how the table is called, but who holds its page is known all the same.
#[test]
fn a_login_that_sees_no_names_learns_who_held_the_page_and_which_right_names_the_table() {
    let (mut focus, context, mut row) = fixture();
    hide_object(focus.target.as_mut().unwrap());
    hide_object(row.page.as_mut().unwrap().target.as_mut().unwrap());
    hide_object(&mut row.final_target.as_mut().unwrap().target);
    row.focus_key = focus.key().unwrap();
    let explained = |row: &NativeHolderObservation| {
        explain_task_holders(&focus, &context, Some(row), Some(&source(SourceState::Partial))).unwrap()
    };
    let report = explained(&row);
    assert_eq!(report.summary, t!("view.page_holders.summary.same"));
    let limits: Vec<_> = report.limitations.iter().map(|text| text.as_str()).collect();
    let [.., numbers, lookup] = limits[..] else { panic!("{limits:?}") };
    assert!(numbers.starts_with("Culprit recognized the page by its numbers"), "{numbers}");
    assert!(lookup.contains("VIEW DEFINITION"), "{lookup}");
    assert!(limits.len() <= crate::presentation::page_task_holders::MAX_HOLDER_LIMITATIONS);
    row.target_state = PageWriterTargetState::Unavailable;
    assert!(!explained(&row).limitations.iter().any(|text| text.as_str() == numbers), "it wasn't recognized");
}

/// Who held the page and for how long somebody had waited for it are measured. Since when it was held isn't.
#[test]
fn a_named_holder_is_told_with_its_session_and_the_time_that_the_task_had_waited() {
    let (focus, context, mut row) = fixture();
    let waited = |row: &NativeHolderObservation| {
        let report = explain_task_holders(&focus, &context, Some(row), Some(&source(SourceState::Partial))).unwrap();
        report.entries.iter().map(|entry| entry.explanation.to_string()).collect::<Vec<_>>()
    };
    row.page.as_mut().unwrap().task_wait.as_mut().unwrap().wait_duration_ms = Some(culprit_model::Counter::new(1_500));
    row.after_task.as_mut().unwrap().wait_duration_ms = None;
    let [before, after] = waited(&row).try_into().unwrap();
    assert_eq!(
        before,
        "A task of session 61 had waited 1.5 s for page 7:1:4144 (PAGELATCH_EX) when SQL Server named session 62 as \
         the one that held it. SQL Server doesn't say since when it held the page."
    );
    assert_eq!(after, t!("view.page_holders.relation.request"), "without a measured time");
    row.before.holder.relation = PageTaskHolderRelation::TaskOnly;
    row.before.holder.request = None;
    assert_eq!(waited(&row)[0], t!("view.page_holders.relation.task"));
}

#[test]
fn an_owner_change_preserves_both_exact_generations_instead_of_summing_or_deduplicating_pids() {
    let (focus, context, mut row) = fixture();
    row.after.holder.request.as_mut().unwrap().key.request.as_mut().unwrap().generation = "native-request-2".into();
    let report = explain_task_holders(&focus, &context, Some(&row), Some(&source(SourceState::Partial))).unwrap();
    let incident = explained(&focus, &context, &row);
    let holders = holders(&incident);
    assert_eq!(holders.len(), 2);
    for (holder, entry) in holders.iter().zip(&report.entries) {
        assert_eq!(holder.actor.as_ref().and_then(|actor| actor.key()), entry.request.as_ref());
        assert!(!is_responsible(holder), "each look found another request, so neither statement is proven");
        assert!(incident.participants.edges.iter().any(|edge| edge.blocker_id() == Some(holder.id())));
    }
    assert_eq!(report.summary, t!("view.page_holders.summary.different"));
    assert_ne!(report.entries[0].request, report.entries[1].request);
    assert_eq!(
        report.entries[0].request.as_ref().unwrap().session,
        report.entries[1].request.as_ref().unwrap().session
    );
}

#[test]
fn sentinel_pointer_and_ambiguous_owners_remain_useful_unknowns_and_never_healthy_absence() {
    let (focus, context, mut row) = fixture();
    row.before.holder = MssqlPageTaskHolder {
        relation: PageTaskHolderRelation::Sentinel,
        matching_owner_rows: 0,
        task: None,
        request: None,
    };
    row.page.as_mut().unwrap().task_wait.as_mut().unwrap().blocking_session_id = Some(-4);
    row.after.holder = MssqlPageTaskHolder {
        relation: PageTaskHolderRelation::Ambiguous,
        matching_owner_rows: 2,
        task: None,
        request: None,
    };
    let report = explain_task_holders(&focus, &context, Some(&row), Some(&source(SourceState::Partial))).unwrap();
    assert_eq!(report.summary, t!("view.page_holders.summary.unresolved"));
    assert_eq!(report.entries[0].explanation, t!("view.page_holders.relation.sentinel"));
    assert_eq!(report.entries[1].explanation, t!("view.page_holders.relation.ambiguous"));
    assert!(report.entries.iter().all(|entry| entry.request.is_none() && entry.statement.is_none()));
}

#[test]
fn missing_row_body_and_unavailable_sql_are_explicitly_distinct() {
    let (focus, context, mut row) = fixture();
    let missing = explain_task_holders(&focus, &context, None, Some(&source(SourceState::Collected))).unwrap();
    assert_eq!(missing.source_state, Some(SourceState::Partial));
    assert!(missing.entries.is_empty());
    assert_eq!(missing.summary, t!("view.page_holders.summary.unavailable"));
    row.before.holder.request.as_mut().unwrap().statement =
        DefinitionPayload::Unavailable { reason: PayloadUnavailable::Restricted };
    let unavailable = explain_task_holders(&focus, &context, Some(&row), Some(&source(SourceState::Partial))).unwrap();
    assert_eq!(unavailable.entries[0].relation, PageTaskHolderRelation::QualifiedRequest);
    assert!(unavailable.entries[0].explanation.ends_with(&t!("view.page_holders.sql.unavailable")));
    assert!(!unavailable.entries[0].statement.as_ref().unwrap().is_available());
}

#[test]
fn foreign_source_scope_or_mutated_pointer_cannot_become_a_holder_report() {
    let (focus, mut context, mut row) = fixture();
    let mut wrong = source(SourceState::Partial);
    wrong.source = culprit_model::SourceId::parse("another-source").expect("valid fixture identifier");
    assert!(explain_task_holders(&focus, &context, Some(&row), Some(&wrong)).is_err());
    row.after_task.as_mut().unwrap().blocking_session_id = Some(99);
    assert!(explain_task_holders(&focus, &context, Some(&row), Some(&source(SourceState::Partial))).is_err());
    context.database_writable = Some(false);
    assert!(explain_task_holders(&focus, &context, None, Some(&source(SourceState::Partial))).is_err());
}

#[test]
fn a_positive_final_task_without_an_initial_mapping_cannot_be_reported_as_a_disappeared_wait() {
    let (focus, context, row) = fixture();
    let mut row = without_a_mapped_page(row);
    let report = explain_task_holders(&focus, &context, Some(&row), Some(&source(SourceState::Partial))).unwrap();
    assert_eq!(report.summary, t!("view.page_holders.summary.mapping_unavailable"));
    assert_eq!(report.entries[1].relation, PageTaskHolderRelation::QualifiedRequest);
    row.target_state = PageWriterTargetState::NoLongerObserved;
    assert!(explain_task_holders(&focus, &context, Some(&row), Some(&source(SourceState::Partial))).is_err());
}

#[test]
fn a_report_says_when_the_outcome_of_its_read_is_missing() {
    let (focus, context, row) = fixture();
    let says = |state: Option<SourceState>| {
        let source = state.map(source);
        let report = explain_task_holders(&focus, &context, Some(&row), source.as_ref()).unwrap();
        report.limitations.iter().any(|text| text.as_str() == t!("view.page_holders.limit.source"))
    };
    assert!(says(None));
    assert!(!says(Some(SourceState::Collected)));
}
