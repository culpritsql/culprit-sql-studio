//! Bind Query Store archive receipts and workload plans to the owner's pure page-server-reads interpreter.

use crate::{Workload, page_server_read_report::PageServerReadReport, telemetry::CollectionDescription};
use culprit_model::{Result, coverage::SourceOutcome};
use culprit_mssql::query_store::page_server_reads::report::{self as owner, WorkloadPlanInput};
use culprit_mssql_portable::reports::page_reads::PageServerReadStatistics;
use culprit_protocol::captured_snapshot::history::ReferencedRuntime;

pub type RuntimeEvidence<'a> = ReferencedRuntime<'a, PageServerReadStatistics>;
pub type PageServerReadEvidence<'a> = owner::ArchiveRead<'a, CollectionDescription>;

pub fn explain_snapshot(snapshot: &crate::SnapshotDraft) -> Result<Option<PageServerReadReport>> {
    let Some(workload) = snapshot.workload.as_ref() else { return Ok(None) };
    owner::explain_scan(&workload.source, plans(workload), &snapshot.sources)
}

pub fn explain_workload(workload: &Workload, source: Option<&SourceOutcome>) -> Result<PageServerReadReport> {
    owner::explain_workload_plans(&workload.source, plans(workload), source)
}

fn plans(workload: &Workload) -> impl Iterator<Item = WorkloadPlanInput<'_>> {
    workload.queries.iter().flat_map(|query| {
        query.plans.iter().filter_map(move |plan| {
            let summary = plan.page_server_reads.as_deref()?;
            Some(WorkloadPlanInput {
                query_id: &query.id,
                query_native_identity: query.native_identity.as_ref(),
                plan_id: &plan.id,
                plan_native_identity: plan.native_identity.as_ref(),
                summary,
            })
        })
    })
}

#[cfg(test)]
mod tests;
