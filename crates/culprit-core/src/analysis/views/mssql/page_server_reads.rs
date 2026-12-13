//! Bind Query Store archive receipts and workload plans to the owner's pure page-server-reads interpreter.

use super::query_store_definitions::QueryStoreDefinitionEvidence;
use crate::{
    Workload,
    page_server_read_report::PageServerReadReport,
    telemetry::{CapturedQueryHistoryRead, CollectionDescription, RuntimeMeasurement, TelemetryRecord},
};
use culprit_model::coverage::SourceOutcome;
use culprit_model::{Result, locate_error};
use culprit_mssql::query_store::page_server_reads::report::{
    self as owner, ArchiveRead, ArchiveRuntime, WorkloadPlanInput, invalid,
};
use culprit_protocol::captured_snapshot::{CapturedReadRef, CapturedRecordReference};
use culprit_protocol::{ReferenceCoverage, TelemetryStream};

pub struct RuntimeEvidence<'a> {
    pub reference: CapturedRecordReference,
    pub runtime: &'a RuntimeMeasurement,
}

pub struct PageServerReadEvidence<'a> {
    pub source: &'a CollectionDescription,
    pub read: &'a CapturedReadRef,
    pub reference_coverage: &'a ReferenceCoverage,
    pub rows: &'a [RuntimeEvidence<'a>],
    pub selected_rows: u32,
    pub read_complete: bool,
    pub definitions: Option<QueryStoreDefinitionEvidence<'a>>,
}

pub fn explain_archive(input: PageServerReadEvidence<'_>) -> Result<PageServerReadReport> {
    let PageServerReadEvidence { source, read, reference_coverage, rows, selected_rows, read_complete, definitions } =
        input;
    let selected = CapturedQueryHistoryRead::validate_rows(
        read,
        source,
        TelemetryStream::QueryRuntime,
        reference_coverage,
        read_complete,
        rows,
        |row| (&row.reference, TelemetryRecord::QueryRuntime(row.runtime.clone())),
    )?;
    if selected != selected_rows {
        return Err(locate_error!(invalid()));
    }
    let original = ArchiveRead {
        name: &source.source,
        history: source.query_history().ok_or_else(|| locate_error!(invalid()))?,
        read,
        reference_coverage,
        selected_rows,
        read_complete,
        definitions: definitions.map(|input| input.for_history(source, read)).transpose()?,
    };
    owner::render_archive(
        source,
        original,
        rows.iter().map(|row| ArchiveRuntime {
            reference: &row.reference,
            informational_reference: row.reference.is_informational(),
            runtime: row.runtime,
        }),
    )
}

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
