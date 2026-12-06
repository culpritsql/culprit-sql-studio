//! Exact native fragment facts and explicitly derived plan statistics share one explanation policy.
use super::query_store_definitions::{
    QueryStoreDefinitionEvidence, QueryStoreDefinitions, QueryStoreStatementScope, runtime_query_identity,
};
use crate::{
    SourceOutcome, SourceState, Workload,
    page_server_read_report::*,
    telemetry::{
        CapturedReadRef, CapturedRecordReference, CollectionDescription, CollectionTarget, PageServerReadAvailability,
        PageServerReadStatistics, PageServerReadSummary, ReferenceCoverage, RuntimeMeasurement, SourcePartition,
        TelemetryRecord,
    },
};
use culprit_model::{Result, format, locate_error, t};
use culprit_mssql::query_store::page_server_reads::report::{
    self as owner, availability_qualification, common_limitations, invalid,
};
use std::collections::BTreeSet;
mod definitions;
mod snapshot;
pub use snapshot::explain_snapshot;
mod request;
pub use request::explain_request;

const MAX_RETAINED_ROWS: usize = 100_000;
const MAX_DETAIL_ENTRIES: usize = 256;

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
        || read.captured_rows(crate::telemetry::TelemetryStream::QueryRuntime) != Some(selected_rows)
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
                definitions.resolve(identity.as_ref(), recorded_id).map(self::definitions::statement)
            })
            .transpose()?;
        let mut explanation = match row.runtime.page_server_reads.as_deref() {
            Some(statistics) => explain_statistics(statistics, None)?,
            None => explain_statistics(&PageServerReadStatistics::default(), None)?,
        };
        if row.reference.is_informational() {
            explanation.limitations.push(t!("view.page_server_reads.limit.identity"));
        }
        entries.push(PageServerReadEntry {
            identity: PageServerReadEntryIdentity::RuntimeFragment {
                reference: Box::new(row.reference.clone()),
                native: Box::new(row.runtime.key.clone()),
            },
            executions: row.runtime.executions.clone(),
            explanation,
            statement,
        });
    }
    let state = if !read_complete || !reference_coverage.complete {
        SourceState::Partial
    } else if rows.is_empty() {
        SourceState::Empty
    } else {
        SourceState::Collected
    };
    let mut limitations = common_limitations();
    if !reference_coverage.complete {
        limitations.push(t!("view.page_server_reads.limit.references"));
    }
    if let Some(qualification) = availability_qualification(availability) {
        limitations.push(qualification);
    }
    let definition_read = definitions.as_ref().map(|definitions| Box::new(definitions.report()));
    if let Some(read) = &definition_read {
        self::definitions::append_limitations(
            read,
            definitions.as_ref().is_some_and(QueryStoreDefinitions::shares_original_capture),
            &mut limitations,
        );
    }
    let presentation_limited = rows.len() > MAX_DETAIL_ENTRIES;
    if presentation_limited {
        limitations.push(t!(
            "view.page_server_reads.limit.presentation",
            displayed = format::digits(entries.len().to_string())
        ));
    }
    if !read_complete {
        limitations.push(t!("view.page_server_reads.limit.read"));
    }
    Ok(PageServerReadReport {
        source: source.source.clone(),
        availability,
        read_complete,
        selected_rows: Some(selected_rows),
        observed_rows: rows.len() as u32,
        presentation_limited,
        source_state: Some(state),
        source_reason: None,
        title: t!("view.page_server_reads.title"),
        summary: t!(
            "view.page_server_reads.summary.archive",
            observed = format::digits(rows.len().to_string()),
            selected = format::digits(selected_rows.to_string())
        ),
        limitations,
        entries,
        runtime_read: Some(Box::new(read.clone())),
        reference_coverage: Some(Box::new(reference_coverage.clone())),
        definition_read,
    })
}

pub fn explain_workload(workload: &Workload, source: Option<&SourceOutcome>) -> Result<PageServerReadReport> {
    let mut entries = Vec::new();
    let mut observed_rows = 0;
    let mut availability = None;
    let mut mixed_availability = false;
    for query in &workload.queries {
        for plan in &query.plans {
            let Some(summary) = plan.page_server_reads.as_deref() else { continue };
            if !summary.is_valid()
                || plan.native_identity.as_ref().is_some_and(|identity| !identity.is_valid())
                || query
                    .native_identity
                    .as_ref()
                    .zip(plan.native_identity.as_ref())
                    .is_some_and(|(query, plan)| query != &plan.query)
            {
                return Err(locate_error!(invalid()));
            }
            observed_rows += 1;
            match availability {
                None => availability = Some(summary.statistics().availability),
                Some(previous) if previous != summary.statistics().availability => mixed_availability = true,
                _ => (),
            }
            if observed_rows > MAX_RETAINED_ROWS {
                return Err(locate_error!(invalid()));
            }
            let (native_fragment, native_fragments, execution_type, derived) = match summary {
                PageServerReadSummary::NativeFragment { native, .. } => {
                    if native.as_ref().is_some_and(|native| {
                        plan.native_identity
                            .as_ref()
                            .is_none_or(|plan| native.qualifiers.get("plan_id") != Some(&plan.plan_id))
                    }) {
                        return Err(locate_error!(invalid()));
                    }
                    (
                        native.clone(),
                        "1".into(),
                        native.as_ref().and_then(|native| native.qualifiers.get("execution_type").cloned()),
                        None,
                    )
                }
                PageServerReadSummary::Derived { native_fragments, execution_type, .. } => (
                    None,
                    native_fragments.clone(),
                    execution_type.clone(),
                    Some((native_fragments.as_str(), execution_type.is_some())),
                ),
            };
            if entries.len() == MAX_DETAIL_ENTRIES {
                continue;
            }
            entries.push(PageServerReadEntry {
                identity: PageServerReadEntryIdentity::RecordedPlan {
                    query_label: query.id.clone(),
                    plan_label: plan.id.clone(),
                    native_plan: plan.native_identity.clone().map(Box::new),
                    native_fragment: native_fragment.map(Box::new),
                    native_fragments,
                    execution_type,
                },
                executions: summary.executions().into(),
                explanation: explain_statistics(summary.statistics(), derived)?,
                statement: None,
            });
        }
    }
    let read_complete = matches!(source.map(|source| source.state), Some(SourceState::Collected | SourceState::Empty));
    let mut limitations = common_limitations();
    let availability = if mixed_availability { None } else { availability };
    if let Some(qualification) = availability_qualification(availability) {
        limitations.push(qualification);
    }
    let presentation_limited = observed_rows > MAX_DETAIL_ENTRIES;
    if presentation_limited {
        limitations.push(t!(
            "view.page_server_reads.limit.presentation",
            displayed = format::digits(entries.len().to_string())
        ));
    }
    limitations.push(t!("view.page_server_reads.limit.scan"));
    if !read_complete {
        limitations.push(t!("view.page_server_reads.limit.read"));
    }
    Ok(PageServerReadReport {
        source: workload.source.clone(),
        availability,
        read_complete,
        selected_rows: None,
        observed_rows: observed_rows as u32,
        presentation_limited,
        source_state: source.map(|source| source.state),
        source_reason: source.and_then(|source| source.reason_text().map(str::to_owned)),
        title: t!("view.page_server_reads.title"),
        summary: t!("view.page_server_reads.summary.plans", observed = format::digits(observed_rows.to_string())),
        limitations,
        entries,
        runtime_read: None,
        reference_coverage: None,
        definition_read: None,
    })
}

pub(crate) fn explain_statistics(
    statistics: &PageServerReadStatistics,
    derived: Option<(&str, bool)>,
) -> Result<PageServerReadExplanation> {
    let presentation = owner::explain_statistics(statistics, derived)?;
    Ok(PageServerReadExplanation {
        availability: presentation.availability,
        title: presentation.title,
        summary: presentation.summary,
        metrics: presentation.metrics,
        limitations: presentation.limitations,
        investigate: presentation.investigate,
        verify: presentation.verify,
    })
}

#[cfg(test)]
mod tests;
