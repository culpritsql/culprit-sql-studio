//! Nested native payload paths in authenticated SQL Server facts.
use super::{PageTaskHolderObservation, PageWaitObservation, PageWaitWriterObservation};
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

fn page<'a, Request: StatementPayload>(
    fields: &mut DefinitionFields<'a, '_>,
    page: Option<&'a PageWaitObservation<Request>>,
) {
    if let Some(page) = page {
        fields.add_request("page/request", &page.request);
    }
}

impl<Request: StatementPayload> PageTaskHolderObservation<Request> {
    pub(crate) fn record_definitions<'a>(&'a self, fields: &mut DefinitionFields<'a, '_>) {
        page(fields, self.page.as_deref());
        for (bound, point) in [("before", &self.before), ("after", &self.after)] {
            if let Some(request) = &point.holder.request {
                fields.add_request(format_args!("{bound}/holder/request"), &**request);
            }
        }
    }
}

impl<Request: StatementPayload> PageWaitWriterObservation<Request> {
    pub(super) fn record_definitions<'a>(&'a self, fields: &mut DefinitionFields<'a, '_>) {
        page(fields, self.page.as_deref());
        for (index, candidate) in self.candidates.iter().enumerate() {
            fields.add(Plan, format_args!("candidates/{index}/plan"), &candidate.plan);
            if let Some(request) = &candidate.request {
                fields.add_request(format_args!("candidates/{index}/request"), request);
            }
        }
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
