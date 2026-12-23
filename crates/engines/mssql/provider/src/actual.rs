//! Interactive retained plans keep their transport and application budget in the driver.
use crate::conn::Pool;
use culprit_model::Result;
use culprit_mssql_knowledge::plan_capture::RetainedActualPlan;
use culprit_protocol::RetainedActualPlanRequest;
use std::sync::Arc;
pub(crate) mod progress;
pub(crate) use culprit_mssql_knowledge::plan_cache::reads::actual::*;
pub(crate) use progress::query_progress;
#[cfg(test)]
mod layout;
#[cfg(test)]
mod native_tests;
#[cfg(test)]
pub(crate) mod retained;
#[cfg(test)]
use culprit_model::{ErrorCode, plan::PlanKind};
#[cfg(test)]
use culprit_mssql_knowledge::plan_capture as mssql;
#[cfg(test)]
use culprit_protocol::CollectionStop;
/// Read the retained actual plan independently of Query Store's runtime population or observation window.
pub(crate) async fn last_actual_plan(
    pool: &Arc<Pool>,
    host: &str,
    port: u16,
    request: &RetainedActualPlanRequest,
) -> Result<RetainedActualPlan> {
    retained::validate_request(request)?;
    let maximum = crate::read::ReadSession::application_budget().max_plan_bytes as usize;
    let host = host.to_owned();
    let request = request.clone();
    pool.observe(|reader| Box::pin(async move { read_retained_plan(reader, &host, port, &request, maximum).await }))
        .await
}

/// Why a running statement shows no per-operator progress.
#[cfg(test)]
pub(crate) use culprit_mssql_knowledge::request_work::progress::reads::no_profiling;

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::Counter;

    pub(in crate::actual) fn retained_row() -> retained::RetainedPlan {
        let xml = r#"<ShowPlanXML><BatchSequence><Batch><Statements><StmtSimple StatementText="SELECT id FROM @Rows" QueryHash="0x0123456789ABCDEF" StatementSubTreeCost="1"><QueryPlan><RelOp NodeId="0" PhysicalOp="Table Scan" LogicalOp="Table Scan" EstimateRows="100" EstimatedTotalSubtreeCost="1"><RunTimeInformation><RunTimeCountersPerThread Thread="0" ActualRows="10000" ActualExecutions="1" /></RunTimeInformation><TableScan><Object Table="[@Rows]" /></TableScan></RelOp></QueryPlan></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>"#;
        retained::RetainedPlan {
            context: crate::cached_statements::context(&crate::grants::tests::row()).unwrap(),
            query: None,
            native_plan: None,
            statement: crate::query_store::payload::Payload::Unavailable(
                culprit_model::plan::PayloadUnavailable::NotCollected,
            ),
            statement_utf16_bytes: None,
            module_parameters: None,
            current_type_schema: None,
            source_utf16_bytes: Some(xml.encode_utf16().count() * 2),
            payload: crate::query_store::payload::Payload::Text(xml.into()),
            executions: Counter::new(9_007_199_254_740_993),
            last_start_without_offset: Some("2020-01-01T10:01:00.0070000".into()),
        }
    }

    #[test]
    fn retained_runtime_rows_do_not_borrow_the_cache_counters_or_last_start_as_their_execution_identity() {
        let row = retained_row();
        assert_eq!(row.executions, Counter::new(9_007_199_254_740_993));
        assert!(row.last_start_without_offset.is_some());
        let plan = plan_from_retained(
            retained::Read { setting_on: Some(false), plan: Some(row) },
            &crate::plan_fixture::test_read_context("app"),
        )
        .unwrap();
        assert_eq!(plan.kind, PlanKind::Actual);
        assert_eq!(plan.root.act_rows, Some(10000.0));
        assert!(plan.facts().last_run_at.is_none());
        assert!(!plan.props.contains_key("LastRunAt"));
        assert!(!plan.props.contains_key("CachedExecutions"));
    }

    #[test]
    fn an_unverified_retained_payload_does_not_suggest_enabling_statistics() {
        let mut row = retained_row();
        row.payload = crate::query_store::payload::Payload::Unavailable(
            culprit_model::plan::PayloadUnavailable::SourceUnavailable,
        );
        let error = plan_from_retained(
            retained::Read { setting_on: Some(true), plan: Some(row) },
            &crate::plan_fixture::test_read_context("app"),
        )
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::NotFound);
        assert!(!error.hint.unwrap_or_default().contains(TURN_ON));
    }

    #[test]
    fn retained_type_metadata_keeps_its_point_inside_the_original_native_read() {
        use culprit_mssql_portable::plan::{MssqlCurrentTypeSchema, MssqlCurrentTypeSchemaStatus};
        let context = crate::plan_fixture::test_read_context("app");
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
            &crate::plan_fixture::test_read_context("app"),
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
}
