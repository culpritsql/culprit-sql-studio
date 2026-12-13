use super::{
    MssqlCurrentExecutionProfilePoint, MssqlReadableSecondaryRecoveryPoint, MssqlWorkerStarvationPoint, Result,
    SourceReadExecutionScope, SourceReadQuestion, Value, invalid, json,
};
use crate::facts::MssqlFact;
use crate::telemetry::publication::mssql::page_target_contexts;
use culprit_model::locate_error;
use culprit_mssql::request_work::page_waits::PageTargetScope;
use culprit_mssql_portable::capture::MssqlQuestion;
pub(crate) trait MssqlPreparedFact {
    fn prepare_publication(&self, input: &mut super::PreparedNative) -> Result<()>;
}

impl MssqlPreparedFact for MssqlFact {
    fn prepare_publication(&self, input: &mut super::PreparedNative) -> Result<()> {
        match self {
            MssqlFact::ReadableSecondaryRecovery(point) => project_mssql_recovery(input, point)?,
            MssqlFact::MssqlCurrentExecutionProfile(point) => project_execution_profile(input, point)?,
            MssqlFact::MssqlWorkerStarvation(point) => project(
                input
                    .document
                    .pointer_mut("/record/data/body/data/fact/data")
                    .ok_or_else(|| locate_error!(invalid(), "evidence.mssql_preparation.worker_details"))?,
                point,
            )?,
            MssqlFact::PageWait(page) => {
                if let Some(target) = &page.target
                    && let PageTargetScope::SharedResource { context } = &target.scope
                {
                    *input
                        .document
                        .pointer_mut("/record/data/body/data/fact/data/target/scope/context")
                        .ok_or_else(|| locate_error!(invalid(), "evidence.mssql_preparation.page_target_context"))? =
                        page_target_contexts::project(context)?;
                }
            }
            _ => {}
        }
        Ok(())
    }
}

fn project(details: &mut Value, point: &MssqlWorkerStarvationPoint) -> Result<()> {
    if !point.is_valid() {
        return Err(locate_error!(invalid(), "evidence.mssql_preparation.worker_point"));
    }
    let execution = SourceReadExecutionScope::from_context(
        SourceReadQuestion::Mssql(MssqlQuestion::WorkerStarvation),
        &point.context,
    )?;
    *details
        .get_mut("context")
        .ok_or_else(|| locate_error!(invalid(), "evidence.mssql_preparation.worker_context"))? = json!({"key":execution.key()?,"observed_from":point.context.observed_from,"observed_until":point.context.observed_until});
    *details
        .get_mut("worker_scope")
        .ok_or_else(|| locate_error!(invalid(), "evidence.mssql_preparation.worker_scope"))? =
        json!({"key":point.worker_scope.telemetry_id()?});
    Ok(())
}
fn project_execution_profile(
    input: &mut super::PreparedNative,
    point: &MssqlCurrentExecutionProfilePoint,
) -> Result<()> {
    if !point.is_valid() {
        return Err(locate_error!(invalid(), "evidence.mssql_preparation.execution_profile"));
    }
    crate::telemetry::publication::worker_contexts::project_request(
        input,
        "/record/data/body/data/fact/data",
        SourceReadQuestion::Mssql(MssqlQuestion::CurrentExecutionProfile),
        &point.context,
        &point.focus,
    )
}
fn project_mssql_recovery(
    input: &mut super::PreparedNative,
    point: &MssqlReadableSecondaryRecoveryPoint,
) -> Result<()> {
    if !point.is_valid() {
        return Err(locate_error!(invalid(), "evidence.mssql_preparation.secondary_recovery"));
    }
    crate::telemetry::publication::worker_contexts::project_request(
        input,
        "/record/data/body/data/fact/data",
        SourceReadQuestion::ReadableSecondaryRecovery,
        &point.context,
        &point.focus,
    )
}
