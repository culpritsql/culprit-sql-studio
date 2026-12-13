//! Bind Query Store archive receipts and workload plans to the owner's pure page-server-reads interpreter.

use culprit_mssql::query_store::page_server_reads::PageServerProperty;
use std::collections::BTreeSet;

use super::query_store_definitions::{
    QueryStoreDefinitionBinding, QueryStoreDefinitionEvidence, QueryStoreDefinitions, QueryStoreStatementScope,
    runtime_query_identity,
};
use crate::{
    Workload,
    page_server_read_report::*,
    telemetry::{CapturedReadRef, CapturedRecordReference, CollectionDescription, RuntimeMeasurement, TelemetryRecord},
};
use culprit_model::coverage::SourceOutcome;
use culprit_model::{Result, locate_error};
use culprit_mssql::query_store::page_server_reads::PageServerReadAvailability;
use culprit_mssql::query_store::page_server_reads::report::{
    self as owner, ArchiveEntryInput, ArchiveRenderInput, MAX_DETAIL_ENTRIES, MAX_RETAINED_ROWS,
    PageServerReadEntryData, PageServerReadEntryIdentityData, PageServerReadReportData, StatementBindingInput,
    WorkloadPlanInput, invalid,
};
use culprit_protocol::{CollectionTarget, ReferenceCoverage, SourcePartition};

mod snapshot;
pub use snapshot::explain_snapshot;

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
    source.captured_range().map_err(|_| locate_error!(invalid()))?;
    let original = read.bind(source)?;
    if !matches!(source.target, CollectionTarget::Database(_))
        || source.partition != SourcePartition::Target
        || source.query_history().is_none_or(|history| !history.is_valid())
        || read.streams.len() != 1
        || read.captured_rows(culprit_protocol::TelemetryStream::QueryRuntime) != Some(selected_rows)
        || !reference_coverage.is_valid()
        || rows.len() > MAX_RETAINED_ROWS
        || rows.len() > selected_rows as usize
        || read_complete && rows.len() != selected_rows as usize
    {
        return Err(locate_error!(invalid()));
    }
    let availability = source
        .query_history()
        .and_then(|history| history.native_properties.get(PageServerReadAvailability::PROPERTY))
        .map(|value| PageServerReadAvailability::from_native_property(value).ok_or_else(|| locate_error!(invalid())))
        .transpose()?;
    let definitions = definitions
        .map(|input| QueryStoreDefinitions::new(QueryStoreStatementScope::CapturedHistory { source, read }, input))
        .transpose()?;
    let mut physical_rows = BTreeSet::new();
    let mut entries = Vec::with_capacity(rows.len().min(MAX_DETAIL_ENTRIES));
    for row in rows {
        original.validate_canonical_record(&row.reference, &TelemetryRecord::QueryRuntime(row.runtime.clone()))?;
        if !physical_rows.insert(row.reference.row_ordinal())
            || row.reference.is_informational() && reference_coverage.complete
        {
            return Err(locate_error!(invalid()));
        }
        let identity =
            definitions.as_ref().map(|_| runtime_query_identity(source, &row.runtime.key)).transpose()?.flatten();
        if entries.len() == MAX_DETAIL_ENTRIES {
            continue;
        }
        let statement = definitions
            .as_ref()
            .map(|definitions| {
                let recorded_id =
                    row.runtime.key.references.query.as_ref().and_then(|query| query.definition_id.as_deref());
                definitions.resolve(identity.as_ref(), recorded_id).map(|binding| {
                    let state = binding.state();
                    let definition = match binding {
                        QueryStoreDefinitionBinding::Captured(row) | QueryStoreDefinitionBinding::Matched(row) => {
                            Some((
                                &row.definition.sql,
                                row.definition.origin,
                                row.definition.monitoring_template_id.as_deref(),
                                &row.reference,
                            ))
                        }
                        _ => None,
                    };
                    owner::render_statement(StatementBindingInput { binding: state, definition })
                })
            })
            .transpose()?;
        entries.push(ArchiveEntryInput {
            informational_reference: row.reference.is_informational(),
            reference: row.reference.clone(),
            native: row.runtime.key.clone(),
            executions: &row.runtime.executions,
            statistics: row.runtime.page_server_reads.as_deref(),
            statement,
        });
    }
    let data = owner::render_archive(ArchiveRenderInput {
        source: source.source.clone(),
        availability,
        reference_coverage: reference_coverage.clone(),
        selected_rows,
        observed_rows: rows.len(),
        read_complete,
        entries,
        definition_read: definitions.as_ref().map(QueryStoreDefinitions::report),
        definition_same_capture: definitions.as_ref().is_some_and(QueryStoreDefinitions::shares_original_capture),
    })?;
    Ok(into_report(data, Some(Box::new(read.clone()))))
}

pub fn explain_workload(workload: &Workload, source: Option<&SourceOutcome>) -> Result<PageServerReadReport> {
    let plans = workload.queries.iter().flat_map(|query| {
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
    });
    owner::explain_workload_plans::<CapturedRecordReference>(&workload.source, plans, source)
        .map(|data| into_report(data, None))
}

fn into_report(
    data: PageServerReadReportData<CapturedRecordReference>,
    runtime_read: Option<Box<CapturedReadRef>>,
) -> PageServerReadReport {
    PageServerReadReport {
        source: data.source,
        availability: data.availability,
        read_complete: data.read_complete,
        selected_rows: data.selected_rows,
        observed_rows: data.observed_rows,
        presentation_limited: data.presentation_limited,
        source_state: data.source_state,
        source_reason: data.source_reason,
        title: data.title,
        summary: data.summary,
        limitations: data.limitations,
        entries: data.entries.into_iter().map(into_entry).collect(),
        runtime_read,
        reference_coverage: data.reference_coverage,
        definition_read: data.definition_read,
    }
}

fn into_entry(entry: PageServerReadEntryData<CapturedRecordReference>) -> PageServerReadEntry {
    let identity = match entry.identity {
        PageServerReadEntryIdentityData::RuntimeFragment { reference, native } => {
            PageServerReadEntryIdentity::RuntimeFragment { reference, native }
        }
        PageServerReadEntryIdentityData::RecordedPlan {
            query_label,
            plan_label,
            native_plan,
            native_fragment,
            native_fragments,
            execution_type,
        } => PageServerReadEntryIdentity::RecordedPlan {
            query_label,
            plan_label,
            native_plan,
            native_fragment,
            native_fragments,
            execution_type,
        },
    };
    PageServerReadEntry {
        identity,
        executions: entry.executions,
        explanation: entry.explanation,
        statement: entry.statement,
    }
}

#[cfg(test)]
mod tests;
