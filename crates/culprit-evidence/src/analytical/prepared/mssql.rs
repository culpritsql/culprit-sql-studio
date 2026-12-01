use super::*;
use crate::analytical::page_target_contexts;
use culprit_core::facts::MssqlFact;
pub(super) fn prepare(input: &mut Value, fact: &MssqlFact) -> Result<()> {
    match fact {
        MssqlFact::ReadableSecondaryRecovery(point) => project_mssql_recovery(input, point)?,
        MssqlFact::MssqlCurrentExecutionProfile(point) => project_execution_profile(input, point)?,
        MssqlFact::MssqlWorkerStarvation(point) => {
            project(input.pointer_mut("/record/data/body/data/fact/data").ok_or_else(invalid)?, point)?
        }
        MssqlFact::PageWait(page) => {
            if let Some(target) = &page.target
                && let PageTargetScope::SharedResource { context } = &target.scope
            {
                *input.pointer_mut("/record/data/body/data/fact/data/target/scope/context").ok_or_else(invalid)? =
                    page_target_contexts::project(context)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn project(details: &mut Value, point: &MssqlWorkerStarvationPoint) -> Result<()> {
    if !point.is_valid() {
        return Err(invalid());
    }
    let execution = SourceReadExecutionScope::from_context(
        SourceReadQuestion::Mssql(MssqlQuestion::WorkerStarvation),
        &point.context,
    )?;
    *details.get_mut("context").ok_or_else(invalid)? = json!({"key":execution.key()?,"observed_from":point.context.observed_from,"observed_until":point.context.observed_until});
    *details.get_mut("worker_scope").ok_or_else(invalid)? = json!({"key":point.worker_scope.telemetry_id()?});
    Ok(())
}
fn project_execution_profile(input: &mut Value, point: &MssqlCurrentExecutionProfilePoint) -> Result<()> {
    if !point.is_valid() {
        return Err(invalid());
    }
    crate::analytical::worker_contexts::project_request(
        input,
        "/record/data/body/data/fact/data",
        SourceReadQuestion::Mssql(MssqlQuestion::CurrentExecutionProfile),
        &point.context,
        &point.focus,
    )
}
fn project_mssql_recovery(input: &mut Value, point: &MssqlReadableSecondaryRecoveryPoint) -> Result<()> {
    if !point.is_valid() {
        return Err(invalid());
    }
    crate::analytical::worker_contexts::project_request(
        input,
        "/record/data/body/data/fact/data",
        SourceReadQuestion::ReadableSecondaryRecovery,
        &point.context,
        &point.focus,
    )
}
