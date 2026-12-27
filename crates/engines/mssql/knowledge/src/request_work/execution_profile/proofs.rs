//! Current-execution input classifications share the existing proof owner and authenticate their own inputs.
//! This does not authenticate raw caller data: the original canonical receipt remains mandatory.
use super::*;

fn invalid() -> culprit_model::Error {
    CollectionStop::InvalidPage.error()
}

pub fn bind_execution_relational_inputs<Focus: ExecutionFocus>(
    point: &MssqlCurrentExecutionProfilePoint<Focus>,
    inputs: &MssqlExecutionRelationalInputs,
    mut bindings: Vec<MssqlRelationalInputBinding>,
) -> Result<MssqlRelationalInputProof> {
    bindings.sort_by_key(|binding| binding.node_id);
    let source_scope = execution_scope(point)?;
    let value = MssqlRelationalInputProof {
        input_sha256: execution_input(&source_scope, point, inputs, &bindings)?.into(),
        source_scope,
        bindings,
    };
    if !execution_relational_inputs_match(&value, point, inputs) {
        return Err(culprit_model::locate_error!(invalid()));
    }
    Ok(value)
}
pub fn execution_relational_inputs_match<Focus: ExecutionFocus>(
    proof: &MssqlRelationalInputProof,
    point: &MssqlCurrentExecutionProfilePoint<Focus>,
    inputs: &MssqlExecutionRelationalInputs,
) -> bool {
    proof.is_valid()
        && execution_inputs_match(point, inputs)
        && execution_scope(point).is_ok_and(|scope| scope == proof.source_scope)
        && (proof.bindings.iter().all(|binding| binding.input.kind != RelationalInputKind::TableValuedParameter)
            || inputs.module_parameters.as_ref().is_some_and(|parameters| !parameters.table_parameters.is_empty()))
        && execution_input(&proof.source_scope, point, inputs, &proof.bindings)
            .is_ok_and(|expected| expected == proof.input_sha256)
}
pub(super) fn execution_inputs_match<Focus: ExecutionFocus>(
    point: &MssqlCurrentExecutionProfilePoint<Focus>,
    inputs: &MssqlExecutionRelationalInputs,
) -> bool {
    execution_payloads(point).is_ok_and(|(context, _)| inputs.is_valid_for(context)) && execution_scope(point).is_ok()
}
fn execution_scope<Focus: ExecutionFocus>(point: &MssqlCurrentExecutionProfilePoint<Focus>) -> Result<String> {
    if !point.context.has_qualified_local_owner()
        || point.context.target.engine() != crate::ID
        || point.context.database_writable.is_none()
        || !point.focus.fits_original_source(&point.context)
        || point.binding != FocusedRequestBinding::Matched
        || point.membership != FocusedRequestMembership::Observed
    {
        return Err(culprit_model::locate_error!(invalid()));
    }
    culprit_protocol::capture_id(&(
        "mssql-current-execution-relational-input-scope-v1",
        &point.context,
        point.focus.parent(),
        point.focus.actor(),
        point.focus.statement_identity(),
    ))
}
fn execution_payloads<Focus: ExecutionFocus>(
    point: &MssqlCurrentExecutionProfilePoint<Focus>,
) -> Result<(&CachedStatementContext, &DefinitionPayload)> {
    let Some(work) = &point.work else { return Err(culprit_model::locate_error!(invalid())) };
    let MssqlCurrentRequestPlan::Observed { context, plan, .. } = &work.current_plan else {
        return Err(culprit_model::locate_error!(invalid()));
    };
    if !context.is_valid()
        || context.origin != StatementOrigin::Application
        || !point.focus.statement_identity().is_some_and(|statement| work.current_plan.matches_statement(statement))
        || !work.fits_context(&point.context)
        || !point.statement.is_valid()
        || !point.statement.is_available()
        || !plan.is_valid()
        || !plan.is_available()
    {
        return Err(culprit_model::locate_error!(invalid()));
    }
    Ok((context, plan))
}
fn execution_input<Focus: ExecutionFocus>(
    scope: &str,
    point: &MssqlCurrentExecutionProfilePoint<Focus>,
    inputs: &MssqlExecutionRelationalInputs,
    bindings: &[MssqlRelationalInputBinding],
) -> Result<String> {
    let (context, plan) = execution_payloads(point)?;
    if !inputs.is_valid_for(context) {
        return Err(culprit_model::locate_error!(invalid()));
    }
    encoded_digest(&(
        "mssql-current-execution-relational-input-v2",
        // The scope is a name, so it leaves out what proves the original poll.
        (scope, point.focus.parent()),
        context,
        &inputs.module_parameters,
        (&inputs.statement_utf16_bytes, &inputs.statement_native_sha256),
        (&inputs.plan_utf16_bytes, &inputs.plan_native_sha256),
        &point.statement,
        plan,
        bindings,
    ))
}

fn encoded_digest(value: &impl Serialize) -> Result<String> {
    culprit_protocol::capture_digest(value)
}
