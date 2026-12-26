use super::fixture::retained_row;
use super::*;
use crate::plan_cache::reads::actual::retained;
use crate::plan_capture as mssql;
use culprit_model::Counter;

#[test]
fn a_kept_plan_says_when_it_last_ran_without_borrowing_the_cache_counters() {
    let row = retained_row();
    assert_eq!(row.executions, Counter::new(9_007_199_254_740_993));
    assert!(row.last_start_without_offset.is_some());
    let plan = plan_from_retained(
        retained::Read { setting_on: Some(false), plan: Some(row) },
        &crate::plan_capture::fixture::test_read_context("app"),
    )
    .unwrap();
    assert_eq!(plan.kind, PlanKind::Actual);
    assert_eq!(plan.root.act_rows, Some(10000.0));
    assert_eq!(plan.facts().last_run_at.as_ref().map(|at| at.as_str()), Some("2020-01-01T08:01:00Z"));
    assert!(!plan.props.contains_key("LastRunAt"));
    assert!(!plan.props.contains_key("CachedExecutions"));
}

#[test]
fn an_unverified_retained_payload_does_not_suggest_enabling_statistics() {
    let mut row = retained_row();
    row.payload = crate::query_store::reads::payload::Payload::Unavailable(
        culprit_model::plan::PayloadUnavailable::SourceUnavailable,
    );
    let error = plan_from_retained(
        retained::Read { setting_on: Some(true), plan: Some(row) },
        &crate::plan_capture::fixture::test_read_context("app"),
    )
    .unwrap_err();
    assert_eq!(error.code, ErrorCode::NotFound);
    assert!(!error.hint.unwrap_or_default().contains(TURN_ON));
}

#[test]
fn retained_type_metadata_keeps_its_point_inside_the_original_native_read() {
    use culprit_mssql_portable::plan::{MssqlCurrentTypeSchema, MssqlCurrentTypeSchemaStatus};
    let context = crate::plan_capture::fixture::test_read_context("app");
    for (clock, accepted) in
        [("2026-11-14T11:59:59Z", false), ("2026-11-14T12:00:00.5Z", true), ("2026-11-14T12:00:02Z", false)]
    {
        let mut row = retained_row();
        row.current_type_schema =
            Some(MssqlCurrentTypeSchema::unavailable(clock.into(), MssqlCurrentTypeSchemaStatus::Restricted));
        let result = plan_from_retained(retained::Read { setting_on: Some(true), plan: Some(row) }, &context);
        if accepted {
            assert_eq!(result.unwrap().native().unwrap().current_type_schema.as_ref().unwrap().observed_at, clock);
        } else {
            assert_eq!(CollectionStop::from_error(&result.unwrap_err()), CollectionStop::SourceChanged);
        }
    }
}

#[test]
fn lightweight_profile_zero_times_withdraw_typed_placeholders_and_keep_non_zero_times() {
    let mut plan = plan_from_retained(
        retained::Read { setting_on: Some(true), plan: Some(retained_row()) },
        &crate::plan_capture::fixture::test_read_context("app"),
    )
    .unwrap();
    plan.edit_portable(|plan| {
        plan.facts.elapsed_ms = Some(0.0);
        plan.facts.cpu_ms = Some(0.0);
        plan.props.insert("ElapsedMs".into(), "0".into());
        plan.props.insert("CpuMs".into(), "0".into());
        Ok(())
    })
    .unwrap();
    mssql::clear_unrecorded_times(&mut plan).unwrap();
    assert_eq!((plan.facts().elapsed_ms, plan.facts().cpu_ms), (None, None));
    assert!(!plan.props.contains_key("ElapsedMs") && !plan.props.contains_key("CpuMs"));
    plan.edit_portable(|plan| {
        plan.facts.elapsed_ms = Some(8.0);
        plan.facts.cpu_ms = Some(3.0);
        Ok(())
    })
    .unwrap();
    mssql::clear_unrecorded_times(&mut plan).unwrap();
    assert_eq!((plan.facts().elapsed_ms, plan.facts().cpu_ms), (Some(8.0), Some(3.0)));
}
