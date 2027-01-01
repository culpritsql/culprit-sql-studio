//! What the report of tempdb allocations says, and what it withholds.
use crate::{
    activity::MssqlActivityPoint,
    request_work::{
        memory::ExecutionGrantState,
        task_space::{NativeTaskSpace, TaskRequestCheck, TaskRequestState, TaskSpaceObservation, report::explain},
    },
    test_support::request_memory,
};
use culprit_model::{
    Counter, GrammarProfile, SourceId, SourceOutcome, SourceState,
    plan::{DefinitionPayload, PayloadUnavailable},
    t,
};
use culprit_mssql_portable::{
    PROFILE,
    reports::task_space::{TaskAllocationActivity, TaskSpaceExplanation, TaskSpaceIdentity},
};
use culprit_protocol::CollectionTarget;
mod request_context;

fn grammar() -> &'static GrammarProfile {
    PROFILE.grammar()
}

fn observation() -> NativeTaskSpace {
    NativeTaskSpace {
        source: "native-task-space".into(),
        observed_at: "2026-11-13T10:00:00.2Z".into(),
        task: TaskSpaceIdentity { session_id: "42".into(), request_id: "0".into(), execution_context_id: "1".into() },
        native_database_id: "2".into(),
        bytes_per_page: 8192,
        user_allocated_pages: Some(Counter::new(u64::MAX)),
        user_deallocated_pages: Some(Counter::new(0)),
        internal_allocated_pages: None,
        internal_deallocated_pages: Some(Counter::new(9_007_199_254_740_993)),
        request: None,
        before_check: None,
        after_check: None,
        statement_identity: None,
        plan_identity: None,
    }
}
fn source(state: SourceState) -> SourceOutcome {
    SourceOutcome {
        source: culprit_model::SourceId::parse("native-task-space").expect("a valid source identifier"),
        state,
        reason: None,
    }
}

#[test]
fn task_explanation_references_original_rows_without_net_footprint_timing_or_allocator_claims() {
    let row = observation();
    let report = explain(&[&row], Some(&source(SourceState::Partial)), grammar()).unwrap();
    assert_eq!(report.entries[0].task, row.task);
    assert_eq!(report.entries[0].observation_key, row.key().unwrap());
    assert_eq!(report.entries[0].activity, TaskAllocationActivity::Mixed);
    assert!(report.entries[0].explanation.contains("does not identify"));
    assert!(report.limitations.iter().any(|text| text.contains("not an atomic snapshot")));
    assert!(report.limitations.iter().any(|text| text.contains("no generation timestamp")));
    assert!(report.entries[0].verify.contains("do not subtract"));
    assert_eq!(row.user_allocated_pages, Some(Counter::new(u64::MAX)));
    assert_eq!(row.user_deallocated_pages, Some(Counter::new(0)));
    assert_eq!(row.internal_allocated_pages, None);
}

#[test]
fn of_hundreds_the_task_that_allocated_most_comes_first() {
    let rows: Vec<_> = (0..200_u64)
        .map(|task| {
            let mut row = observation();
            row.task.execution_context_id = task.to_string();
            row.user_allocated_pages = (task != 0).then_some(Counter::new(task));
            row.internal_allocated_pages = (task == 70).then_some(Counter::new(5_000));
            row
        })
        .collect();
    let report = explain(&rows.iter().collect::<Vec<_>>(), None, grammar()).unwrap();
    let named: Vec<_> = report.entries.iter().map(|entry| entry.task.execution_context_id.as_str()).collect();
    assert_eq!(named[..3], ["70", "199", "198"]);
    assert_eq!((named.len(), named[199]), (200, "0"), "a task whose counters are missing is still named");
}

fn measured_zero() -> NativeTaskSpace {
    NativeTaskSpace {
        user_allocated_pages: Some(Counter::new(0)),
        user_deallocated_pages: Some(Counter::new(0)),
        internal_allocated_pages: Some(Counter::new(0)),
        internal_deallocated_pages: Some(Counter::new(0)),
        ..observation()
    }
}

fn entry(row: &NativeTaskSpace) -> TaskSpaceExplanation {
    explain(&[row], Some(&source(SourceState::Partial)), grammar()).unwrap().entries.remove(0)
}

#[test]
fn user_internal_and_overlapping_activity_choose_different_investigations_without_summing_counters() {
    let mut row = measured_zero();
    row.user_allocated_pages = Some(Counter::new(9_007_199_254_740_993));
    let original = row.clone();
    let user = entry(&row);
    assert_eq!(user.activity, TaskAllocationActivity::UserObjects);
    assert_eq!(user.investigation, t!("view.task_space.investigate.user"));

    row.user_allocated_pages = Some(Counter::new(0));
    row.internal_allocated_pages = Some(Counter::new(9_007_199_254_740_993));
    let internal = entry(&row);
    assert_eq!(internal.activity, TaskAllocationActivity::InternalObjects);
    assert_eq!(internal.investigation, t!("view.task_space.investigate.internal"));
    assert!(internal.investigation.contains("index rebuild"));
    assert!(internal.explanation.contains("do not establish a spill"));

    row.user_allocated_pages = original.user_allocated_pages;
    let mixed = entry(&row);
    assert_eq!(mixed.activity, TaskAllocationActivity::Mixed);
    assert_eq!(mixed.investigation, t!("view.task_space.investigate.mixed"));
    assert_eq!(mixed.observation_key, original.key().unwrap());
    assert_eq!(original.user_allocated_pages, Some(Counter::new(9_007_199_254_740_993)));
    assert!(!serde_json::to_string(&mixed).unwrap().contains("18014398509481986"));
}

#[test]
fn deallocation_only_counts_remain_positive_activity_without_an_allocated_minus_deallocated_footprint() {
    let mut row = measured_zero();
    row.user_deallocated_pages = Some(Counter::new(u64::MAX));
    assert_eq!(entry(&row).activity, TaskAllocationActivity::UserObjects);
    row.user_deallocated_pages = Some(Counter::new(0));
    row.internal_deallocated_pages = Some(Counter::new(9_007_199_254_740_993));
    assert_eq!(entry(&row).activity, TaskAllocationActivity::InternalObjects);
    assert_eq!(row.internal_allocated_pages, Some(Counter::new(0)));
    assert_eq!(row.internal_deallocated_pages, Some(Counter::new(9_007_199_254_740_993)));
}

#[test]
fn measured_zero_missing_and_positive_partial_counters_never_invent_a_healthy_or_exclusive_population() {
    let mut row = measured_zero();
    let zero = entry(&row);
    assert_eq!(zero.activity, TaskAllocationActivity::NoRecordedActivity);
    assert!(zero.explanation.starts_with(&t!("view.task_space.activity.zero")));
    row.internal_deallocated_pages = None;
    let partial = explain(&[&row], Some(&source(SourceState::Partial)), grammar()).unwrap();
    assert_eq!(partial.entries[0].activity, TaskAllocationActivity::Unknown);
    assert_eq!(partial.source_state, Some(SourceState::Partial));
    assert!(partial.limitations.iter().any(|text| text.as_str() == t!("view.task_space.limit.incomplete_counters")));

    row.user_allocated_pages = Some(Counter::new(1));
    let positive = explain(&[&row], Some(&source(SourceState::Partial)), grammar()).unwrap();
    assert_eq!(positive.entries[0].activity, TaskAllocationActivity::UserObjects);
    assert!(positive.limitations.iter().any(|text| text.as_str() == t!("view.task_space.limit.incomplete_counters")));
    row.user_allocated_pages = None;
    row.user_deallocated_pages = None;
    row.internal_allocated_pages = None;
    assert_eq!(entry(&row).activity, TaskAllocationActivity::Unknown);
}

fn checked_context(row: &mut NativeTaskSpace) {
    let mut grant = request_memory::observation::<MssqlActivityPoint>("61", ExecutionGrantState::Granted);
    request_memory::associated(&mut grant);
    let mut request = grant.request.unwrap();
    request.statement = culprit_model::plan::DefinitionPayload::sql_with_grammar(
        "SELECT unrelated_context FROM dbo.orders",
        PROFILE.grammar(),
    );
    row.task.session_id = request.key.session.id.clone();
    row.statement_identity = request.statement_identity.clone();
    row.request = Some(request);
    row.before_check =
        Some(TaskRequestCheck { observed_at: "2026-11-13T10:00:00.1Z".into(), state: TaskRequestState::SameStatement });
    row.after_check =
        Some(TaskRequestCheck { observed_at: "2026-11-13T10:00:00.3Z".into(), state: TaskRequestState::SameStatement });
    assert!(row.is_valid());
}

#[test]
fn a_task_belongs_to_the_database_and_the_read_that_saw_its_request() {
    let mut row = measured_zero();
    checked_context(&mut row);
    let read = |database: &str, from: &str| {
        let mut context = request_memory::context();
        let CollectionTarget::Database(target) = &mut context.target else { unreachable!() };
        target.database = database.into();
        (context.observed_from, context.observed_until) = (from.into(), "2026-11-13T10:00:01Z".into());
        row.fits_context(&context)
    };
    assert!(read("db", "2026-11-13T10:00:00Z"));
    assert!(!read("another", "2026-11-13T10:00:00Z"));
    assert!(!read("db", "2026-11-13T10:00:00.5Z"), "a later read");
}

#[test]
fn checked_or_changed_current_sql_never_selects_the_allocating_mechanism_or_a_maintenance_owner() {
    let mut row = measured_zero();
    row.internal_allocated_pages = Some(Counter::new(10));
    checked_context(&mut row);
    let checked = entry(&row);
    assert_eq!(checked.activity, TaskAllocationActivity::InternalObjects);
    assert!(checked.explanation.contains(&t!("view.task_space.context.checked")));
    assert!(
        matches!(&checked.current_request.as_ref().unwrap().statement, DefinitionPayload::Available { text, .. } if text.contains("unrelated_context"))
    );

    row.request.as_mut().unwrap().statement = culprit_model::plan::DefinitionPayload::sql_with_grammar(
        "ALTER INDEX ix_orders ON dbo.orders REBUILD",
        PROFILE.grammar(),
    );
    let maintenance = entry(&row);
    assert_eq!(maintenance.activity, checked.activity);
    assert_eq!(maintenance.investigation, checked.investigation);
    row.after_check.as_mut().unwrap().state = TaskRequestState::Changed;
    row.request.as_mut().unwrap().statement = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing };
    row.statement_identity = None;
    assert!(row.is_valid());
    let changed = entry(&row);
    assert_eq!(changed.activity, checked.activity);
    assert!(changed.explanation.contains(&t!("view.task_space.context.changed")));
    assert_eq!(changed.observation_key, checked.observation_key);
}

#[test]
fn reused_task_tuple_cannot_borrow_request_generation_or_become_two_independent_allocation_populations() {
    let mut first = measured_zero();
    first.user_allocated_pages = Some(Counter::new(5));
    checked_context(&mut first);
    let mut reused = first.clone();
    reused.request.as_mut().unwrap().key.session.generation = "new-login".into();
    reused.request.as_mut().unwrap().key.request.as_mut().unwrap().generation = "new-request".into();
    reused.user_allocated_pages = Some(Counter::new(1));
    assert!(reused.is_valid());
    assert_eq!(entry(&first).activity, entry(&reused).activity);
    assert_eq!(first.key().unwrap(), reused.key().unwrap());
    assert!(explain(&[&first, &reused], Some(&source(SourceState::Partial)), grammar()).is_err());
}

#[test]
fn empty_unknown_and_unavailable_reads_remain_distinct_from_absent_tempdb_work() {
    let empty = explain::<MssqlActivityPoint>(&[], Some(&source(SourceState::Empty)), grammar()).unwrap();
    assert!(empty.summary.contains("bounded read"));
    let unavailable = explain::<MssqlActivityPoint>(&[], Some(&source(SourceState::Unavailable)), grammar()).unwrap();
    assert_eq!(unavailable.source_state, Some(SourceState::Unavailable));
    assert!(unavailable.limitations.iter().any(|text| text.contains("does not establish absent")));
    let unknown = explain::<MssqlActivityPoint>(&[], None, grammar()).unwrap();
    assert!(unknown.limitations.iter().any(|text| text.contains("coverage was not established")));
    assert!(explain::<MssqlActivityPoint>(&[], Some(&source(SourceState::Collected)), grammar()).is_err());
}

#[test]
fn duplicate_identity_or_conflicting_source_is_rejected() {
    let row = observation();
    assert!(explain(&[&row, &row], Some(&source(SourceState::Partial)), grammar()).is_err());
    assert!(explain(&[&row], Some(&source(SourceState::Unavailable)), grammar()).is_err());
    let mut wrong = row.clone();
    wrong.source = "other-source".into();
    assert!(explain(&[&wrong], Some(&source(SourceState::Collected)), grammar()).is_err());
}

fn row() -> NativeTaskSpace {
    TaskSpaceObservation {
        source: "native-task-space".into(),
        observed_at: "2026-11-13T10:00:00.2Z".into(),
        task: TaskSpaceIdentity { session_id: "42".into(), request_id: "0".into(), execution_context_id: "1".into() },
        native_database_id: "2".into(),
        bytes_per_page: 8192,
        user_allocated_pages: Some(Counter::new(10)),
        user_deallocated_pages: Some(Counter::new(0)),
        internal_allocated_pages: None,
        internal_deallocated_pages: Some(Counter::new(5)),
        request: None,
        before_check: None,
        after_check: None,
        statement_identity: None,
        plan_identity: None,
    }
}

#[test]
fn classifies_allocation_activity_and_source_limitations() {
    let obs = row();
    let outcome = SourceOutcome {
        source: SourceId::parse("native-task-space").unwrap(),
        state: SourceState::Collected,
        reason: None,
    };
    let report = explain(&[&obs], Some(&outcome), grammar()).unwrap();
    assert_eq!(report.entries[0].activity, TaskAllocationActivity::Mixed);
    assert!(report.limitations.iter().any(|text| text == &t!("view.task_space.limit.incomplete_counters")));

    let mut zero = row();
    zero.user_allocated_pages = Some(Counter::new(0));
    zero.internal_allocated_pages = Some(Counter::new(0));
    zero.internal_deallocated_pages = Some(Counter::new(0));
    let zero_report = explain(&[&zero], None, grammar()).unwrap();
    assert_eq!(zero_report.entries[0].activity, TaskAllocationActivity::NoRecordedActivity);
    assert!(zero_report.limitations.iter().any(|text| text == &t!("view.task_space.limit.source_unknown")));
}
