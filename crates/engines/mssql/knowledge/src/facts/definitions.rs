//! Nested native payload paths in authenticated SQL Server facts.
use crate::request_work::original::MssqlCurrentRequestWork;
use culprit_model::plan::DefinitionPayload;
use culprit_protocol::{
    DefinitionContentKind::{Plan, Sql},
    DefinitionFields, StatementPayload,
};

pub(super) fn request<'a>(fields: &mut DefinitionFields<'a, '_>, request: Option<&'a impl StatementPayload>) {
    if let Some(request) = request {
        fields.add_request("request", request);
    }
}

pub(crate) fn current_work<'a>(
    fields: &mut DefinitionFields<'a, '_>,
    statement: &'a DefinitionPayload,
    work: Option<&'a MssqlCurrentRequestWork>,
) {
    fields.add(Sql, "statement", statement);
    if let Some(work) = work
        && let Some(shown) = work.current_plan.shown()
    {
        fields.add(Plan, "work/current_plan/plan", shown.plan);
    }
}
