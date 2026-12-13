//! Nested native payload paths in authenticated SQL Server facts.
use super::{
    MssqlCurrentExecutionProfilePoint, PageTaskHolderObservation, PageWaitObservation, PageWaitWriterObservation,
};
use crate::request_work::{
    execution_profile::{MssqlExecutionOperators, MssqlExecutionProfiles},
    original::{MssqlCurrentRequestPlan, MssqlCurrentRequestWork},
};
use culprit_model::plan::DefinitionPayload;
use culprit_protocol::{
    DefinitionContentKind::{Expression, Plan, Sql},
    DefinitionFields, RecordedStatement,
};

pub(super) fn request<'a>(fields: &mut DefinitionFields<'a, '_>, request: Option<&'a impl RecordedStatement>) {
    if let Some(request) = request {
        fields.add(Sql, "request/statement", request.recorded_statement());
    }
}

fn page<'a, Request: RecordedStatement>(
    fields: &mut DefinitionFields<'a, '_>,
    page: Option<&'a PageWaitObservation<Request>>,
) {
    if let Some(page) = page {
        fields.add(Sql, "page/request/statement", page.request.recorded_statement());
    }
}

impl<Request: RecordedStatement> PageTaskHolderObservation<Request> {
    pub(super) fn record_definitions<'a>(&'a self, fields: &mut DefinitionFields<'a, '_>) {
        page(fields, self.page.as_deref());
        for (bound, point) in [("before", &self.before), ("after", &self.after)] {
            if let Some(request) = &point.holder.request {
                fields.add(Sql, format_args!("{bound}/holder/request/statement"), request.recorded_statement());
            }
        }
    }
}

impl<Request: RecordedStatement> PageWaitWriterObservation<Request> {
    pub(super) fn record_definitions<'a>(&'a self, fields: &mut DefinitionFields<'a, '_>) {
        page(fields, self.page.as_deref());
        for (index, candidate) in self.candidates.iter().enumerate() {
            fields.add(Plan, format_args!("candidates/{index}/plan"), &candidate.plan);
            if let Some(request) = &candidate.request {
                fields.add(Sql, format_args!("candidates/{index}/request/statement"), request.recorded_statement());
            }
        }
    }
}

pub(super) fn current_work<'a>(
    fields: &mut DefinitionFields<'a, '_>,
    statement: &'a DefinitionPayload,
    work: Option<&'a MssqlCurrentRequestWork>,
) {
    fields.add(Sql, "statement", statement);
    if let Some(work) = work
        && let MssqlCurrentRequestPlan::Observed { plan, .. } = &work.current_plan
    {
        fields.add(Plan, "work/current_plan/plan", plan);
    }
}

impl<Focus> MssqlCurrentExecutionProfilePoint<Focus> {
    pub(super) fn record_definitions<'a>(&'a self, fields: &mut DefinitionFields<'a, '_>) {
        current_work(fields, &self.statement, self.work.as_deref());
        let MssqlExecutionProfiles::Observed { operators: MssqlExecutionOperators::Observed { nodes, .. }, .. } =
            &self.profiles
        else {
            return;
        };
        for (index, node) in nodes.iter().enumerate() {
            fields.add(Expression, format_args!("profiles/operators/nodes/{index}/predicate"), &node.predicate);
            fields.add(
                Expression,
                format_args!("profiles/operators/nodes/{index}/seek_predicate"),
                &node.seek_predicate,
            );
        }
    }
}
