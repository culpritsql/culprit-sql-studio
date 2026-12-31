use super::*;
use crate::plan_cache::definitions::MssqlRetainedPlanDefinition;
use crate::plan_cache::reads::cached_definitions::fixture::row;
use crate::plan_cache::reads::cached_statements;
use crate::plan_cache::reads::relational_inputs::fixture::binding_row;
use crate::plan_cache::reads::retained_definitions::fixture::{feature, tvp_row};
use crate::plan_capture::DefinitionRead;
use crate::row::{Val, replace};
use crate::session::scripted::FakeRead;

/// A server that keeps the last plan of each statement.
fn server() -> FakeRead {
    FakeRead::new(vec![Ok(vec![feature(1, 1)]), Ok(vec![NativeRow::of(&[("value", Val::Int(1))])])])
}

async fn layout(selected: Option<&CacheSelection>) -> Layout {
    RetainedPlans.layout(&mut server(), &CollectionBudget::default(), selected).await.unwrap().unwrap()
}

fn decode(row: &NativeRow, layout: &Layout) -> Result<DefinitionRead<MssqlRetainedPlanDefinition>, RowError> {
    let context = crate::plan_capture::fixture::test_read_context("app");
    let origin = PlanInputOrigin::OriginalCapture { target: &context.target, partition: &context.partition };
    match RetainedPlans.decode(row, layout, origin)? {
        CacheRow::Retained(read) => Ok(*read),
        _ => panic!("the read of the retained plans brings nothing else"),
    }
}

#[tokio::test]
async fn a_question_about_one_plan_names_it_to_the_server_and_takes_no_other() {
    let context = cached_statements::context(&row()).unwrap();
    let one = layout(Some(&CacheSelection::Plan(Box::new(context.clone())))).await;
    let named = |handle: &Handle| SqlParameter::Text(handle.for_the_server().unwrap().into());
    assert_eq!(
        RetainedPlans.parameters(&one, 2).unwrap(),
        [
            SqlParameter::Integer(2),
            named(&context.identity.plan_handle),
            named(&context.identity.sql_handle),
            SqlParameter::Integer(context.identity.statement_start_bytes.into()),
            SqlParameter::Integer(context.identity.statement_end_bytes.into()),
            SqlParameter::Integer(context.database_id.into()),
        ]
    );
    assert!(decode(&row(), &one).is_ok());
    let other = replace(&row(), &[("plan_handle", Val::Text("0x9999".into()))]);
    let Err(RowError::Other(refused)) = decode(&other, &one) else { panic!("another plan") };
    assert_eq!(CollectionStop::from_error(&refused), CollectionStop::SourceChanged);

    let all = layout(None).await;
    assert_eq!(RetainedPlans.parameters(&all, 64).unwrap(), [SqlParameter::Integer(64)]);
    assert_ne!(RetainedPlans.query(&all), RetainedPlans.query(&one));
    assert!(decode(&other, &all).is_ok());
}

#[tokio::test]
async fn only_a_plan_whose_text_is_checked_at_the_end_is_kept() {
    let mut layout = layout(None).await;
    let row = tvp_row();
    let unchecked = decode(&row, &layout).unwrap().definition;
    assert_eq!(
        unchecked.batch_plan.payload,
        DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected }
    );
    assert!(unchecked.module_parameters.is_none() && unchecked.current_type_schema.is_none());

    RetainedPlans.observe_batch(std::slice::from_ref(&row), &mut layout).unwrap();
    let checked = decode(&row, &layout).unwrap().definition;
    assert!(checked.batch_plan.payload.is_available() && checked.module_parameters.is_some());

    let before = binding_row(&checked.context);
    let after = replace(&before, &[("sql_handle", Val::Text("0x9999".into()))]);
    assert!(RetainedPlans.recheck(&mut FakeRead::new(vec![Ok(vec![before])]), &layout).await.is_ok());
    assert!(RetainedPlans.recheck(&mut FakeRead::new(vec![Ok(vec![after])]), &layout).await.is_err());
}

#[test]
fn a_caller_can_ask_for_less_and_never_for_more() {
    let most = bounded_budget(&CollectionBudget::upper_limits());
    assert_eq!((most.max_snapshot_rows, most.max_queries, most.total_timeout_ms), (64, 13, 5_000));
    let strict = bounded_budget(&CollectionBudget { max_queries: 9, ..CollectionBudget::upper_limits() });
    assert_eq!((strict.max_snapshot_rows, strict.max_queries), (64, 9));
}
