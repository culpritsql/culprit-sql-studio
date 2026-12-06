//! Pure explanation policy for SQL Server Hyperscale page-server-read statistics and reports.
use culprit_model::{
    Error, Metric, NativeIdentity, Result, SourceOutcome, SourceState, format,
    identity::{NativePlanIdentity, NativeQueryIdentity},
    key, locate_error,
    plan::{DefinitionPayload, PayloadUnavailable},
    runtime_measurement::NativeMeasurementKey,
    t,
    workload::StatementOrigin,
};
use culprit_protocol::{DiagnosticEvidenceRef, ReferenceCoverage};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use super::{PageServerReadAvailability, PageServerReadStatistics, PageServerReadSummary};
use crate::query_store::statement_report::{
    QueryStoreDefinitionNamespace, QueryStoreDefinitionRead, QueryStoreStatementBinding,
    QueryStoreStatementExplanation, StatementEvidence,
};

pub const MAX_RETAINED_ROWS: usize = 100_000;
pub const MAX_DETAIL_ENTRIES: usize = 256;

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct PageServerReadExplanation {
    pub availability: PageServerReadAvailability,
    pub title: String,
    pub summary: String,
    pub metrics: Vec<Metric>,
    pub limitations: Vec<String>,
    pub investigate: String,
    pub verify: String,
}

pub enum PageServerReadEntryIdentityData<Ref> {
    RuntimeFragment {
        reference: Box<Ref>,
        native: Box<NativeMeasurementKey>,
    },
    RecordedPlan {
        query_label: String,
        plan_label: String,
        native_plan: Option<Box<NativePlanIdentity>>,
        native_fragment: Option<Box<NativeIdentity>>,
        native_fragments: String,
        execution_type: Option<String>,
    },
}

pub struct PageServerReadEntryData<Ref> {
    pub identity: PageServerReadEntryIdentityData<Ref>,
    pub executions: String,
    pub explanation: PageServerReadExplanation,
    pub statement: Option<Box<QueryStoreStatementExplanation>>,
}

pub struct PageServerReadReportData<Ref> {
    pub source: String,
    pub availability: Option<PageServerReadAvailability>,
    pub read_complete: bool,
    pub selected_rows: Option<u32>,
    pub observed_rows: u32,
    pub presentation_limited: bool,
    pub source_state: Option<SourceState>,
    pub source_reason: Option<String>,
    pub title: String,
    pub summary: String,
    pub limitations: Vec<String>,
    pub entries: Vec<PageServerReadEntryData<Ref>>,
    pub reference_coverage: Option<Box<ReferenceCoverage>>,
    pub definition_read: Option<Box<QueryStoreDefinitionRead>>,
}

pub struct ArchiveEntryInput<'a, Ref> {
    pub reference: Ref,
    pub informational_reference: bool,
    pub native: NativeMeasurementKey,
    pub executions: &'a str,
    pub statistics: Option<&'a PageServerReadStatistics>,
    pub statement: Option<Box<QueryStoreStatementExplanation>>,
}

pub struct ArchiveRenderInput<'a, Ref> {
    pub source: String,
    pub availability: Option<PageServerReadAvailability>,
    pub reference_coverage: ReferenceCoverage,
    pub selected_rows: u32,
    pub observed_rows: usize,
    pub read_complete: bool,
    pub entries: Vec<ArchiveEntryInput<'a, Ref>>,
    pub definition_read: Option<QueryStoreDefinitionRead>,
    pub definition_same_capture: bool,
}

pub struct WorkloadPlanInput<'a> {
    pub query_id: &'a str,
    pub query_native_identity: Option<&'a NativeQueryIdentity>,
    pub plan_id: &'a str,
    pub plan_native_identity: Option<&'a NativePlanIdentity>,
    pub summary: &'a PageServerReadSummary,
}

pub struct StatementBindingInput<'a> {
    pub binding: QueryStoreStatementBinding,
    pub definition: Option<(&'a DefinitionPayload, StatementOrigin, Option<&'a str>, &'a DiagnosticEvidenceRef)>,
}

pub fn render_statement(input: StatementBindingInput<'_>) -> Box<QueryStoreStatementExplanation> {
    let qualification = match input.binding {
        QueryStoreStatementBinding::Captured => t!("view.page_server_reads.statement.captured"),
        QueryStoreStatementBinding::Matched => t!("view.page_server_reads.statement.matched"),
        QueryStoreStatementBinding::NotObserved => t!("view.page_server_reads.statement.not_observed"),
        QueryStoreStatementBinding::SourceUnverified => t!("view.page_server_reads.statement.unverified"),
        QueryStoreStatementBinding::SourceChanged => t!("view.page_server_reads.statement.changed"),
        QueryStoreStatementBinding::IdentityUnavailable => t!("view.page_server_reads.statement.identity_unavailable"),
    };
    let missing = DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected };
    let evidence = match input.definition {
        Some((payload, origin, monitoring_template_id, reference)) => StatementEvidence {
            binding: input.binding,
            payload,
            origin,
            monitoring_template_id: monitoring_template_id.map(str::to_owned),
            definition: Some(reference.clone()),
        },
        None => StatementEvidence {
            binding: input.binding,
            payload: &missing,
            origin: StatementOrigin::Unknown,
            monitoring_template_id: None,
            definition: None,
        },
    };
    let origin = match evidence.origin {
        StatementOrigin::Application => t!("view.page_server_reads.statement.origin.application"),
        StatementOrigin::Culprit | StatementOrigin::CulpritMonitoring => {
            t!("view.page_server_reads.statement.origin.culprit")
        }
        StatementOrigin::EngineInternal => t!("view.page_server_reads.statement.origin.internal"),
        StatementOrigin::Unknown => t!("view.page_server_reads.statement.origin.unknown"),
    };
    Box::new(evidence.explanation(format!("{qualification} {origin}")))
}

pub fn append_definition_limitations(
    read: &QueryStoreDefinitionRead,
    same_capture: bool,
    limitations: &mut Vec<String>,
) {
    limitations.push(t!("view.page_server_reads.statement.limit.selection"));
    if same_capture {
        limitations.push(t!("view.page_server_reads.statement.limit.captured"));
    } else {
        limitations.push(t!("view.page_server_reads.statement.limit.continuity"));
        match read.namespace {
            QueryStoreDefinitionNamespace::Matched => (),
            QueryStoreDefinitionNamespace::Unverified => {
                limitations.push(t!("view.page_server_reads.statement.unverified"))
            }
            QueryStoreDefinitionNamespace::Changed => limitations.push(t!("view.page_server_reads.statement.changed")),
        }
    }
    if !read.read_complete {
        limitations.push(if same_capture {
            t!("view.page_server_reads.statement.limit.captured_partial")
        } else {
            t!("view.page_server_reads.statement.limit.partial")
        });
    }
}

pub fn render_archive<Ref>(input: ArchiveRenderInput<'_, Ref>) -> Result<PageServerReadReportData<Ref>> {
    let ArchiveRenderInput {
        source,
        availability,
        reference_coverage,
        selected_rows,
        observed_rows,
        read_complete,
        entries: raw_entries,
        definition_read,
        definition_same_capture,
    } = input;
    let mut entries = Vec::with_capacity(raw_entries.len());
    for row in raw_entries {
        let mut explanation = match row.statistics {
            Some(statistics) => explain_statistics(statistics, None)?,
            None => explain_statistics(&PageServerReadStatistics::default(), None)?,
        };
        if row.informational_reference {
            explanation.limitations.push(t!("view.page_server_reads.limit.identity"));
        }
        entries.push(PageServerReadEntryData {
            identity: PageServerReadEntryIdentityData::RuntimeFragment {
                reference: Box::new(row.reference),
                native: Box::new(row.native),
            },
            executions: row.executions.to_owned(),
            explanation,
            statement: row.statement,
        });
    }
    let state = if !read_complete || !reference_coverage.complete {
        SourceState::Partial
    } else if observed_rows == 0 {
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
    let definition_read = definition_read.map(Box::new);
    if let Some(read) = &definition_read {
        append_definition_limitations(read, definition_same_capture, &mut limitations);
    }
    let presentation_limited = observed_rows > MAX_DETAIL_ENTRIES;
    if presentation_limited {
        limitations.push(t!(
            "view.page_server_reads.limit.presentation",
            displayed = format::digits(entries.len().to_string())
        ));
    }
    if !read_complete {
        limitations.push(t!("view.page_server_reads.limit.read"));
    }
    Ok(PageServerReadReportData {
        source,
        availability,
        read_complete,
        selected_rows: Some(selected_rows),
        observed_rows: observed_rows as u32,
        presentation_limited,
        source_state: Some(state),
        source_reason: None,
        title: t!("view.page_server_reads.title"),
        summary: t!(
            "view.page_server_reads.summary.archive",
            observed = format::digits(observed_rows.to_string()),
            selected = format::digits(selected_rows.to_string())
        ),
        limitations,
        entries,
        reference_coverage: Some(Box::new(reference_coverage)),
        definition_read,
    })
}

pub fn explain_workload_plans<'a, Ref>(
    workload_source: &str,
    plans: impl IntoIterator<Item = WorkloadPlanInput<'a>>,
    source: Option<&SourceOutcome>,
) -> Result<PageServerReadReportData<Ref>> {
    let mut entries = Vec::new();
    let mut observed_rows = 0usize;
    let mut availability = None;
    let mut mixed_availability = false;
    for plan in plans {
        if !plan.summary.is_valid()
            || plan.plan_native_identity.is_some_and(|identity| !identity.is_valid())
            || plan
                .query_native_identity
                .zip(plan.plan_native_identity)
                .is_some_and(|(query, plan)| query != &plan.query)
        {
            return Err(locate_error!(invalid()));
        }
        observed_rows += 1;
        match availability {
            None => availability = Some(plan.summary.statistics().availability),
            Some(previous) if previous != plan.summary.statistics().availability => mixed_availability = true,
            _ => (),
        }
        if observed_rows > MAX_RETAINED_ROWS {
            return Err(locate_error!(invalid()));
        }
        let (native_fragment, native_fragments, execution_type, derived) = match plan.summary {
            PageServerReadSummary::NativeFragment { native, .. } => {
                if native.as_ref().is_some_and(|native| {
                    plan.plan_native_identity.is_none_or(|plan| native.qualifiers.get("plan_id") != Some(&plan.plan_id))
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
        entries.push(PageServerReadEntryData {
            identity: PageServerReadEntryIdentityData::RecordedPlan {
                query_label: plan.query_id.to_owned(),
                plan_label: plan.plan_id.to_owned(),
                native_plan: plan.plan_native_identity.cloned().map(Box::new),
                native_fragment: native_fragment.map(Box::new),
                native_fragments,
                execution_type,
            },
            executions: plan.summary.executions().into(),
            explanation: explain_statistics(plan.summary.statistics(), derived)?,
            statement: None,
        });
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
    Ok(PageServerReadReportData {
        source: workload_source.to_owned(),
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
        reference_coverage: None,
        definition_read: None,
    })
}

pub fn explain_statistics(
    statistics: &PageServerReadStatistics,
    derived: Option<(&str, bool)>,
) -> Result<PageServerReadExplanation> {
    if !statistics.is_valid() {
        return Err(locate_error!(invalid()));
    }
    let mut limitations = common_limitations();
    let mut metrics = Vec::new();
    if statistics.availability == PageServerReadAvailability::Available {
        for (label, value) in [
            (
                if derived.is_some() {
                    key!("view.page_server_reads.metric.derived_average")
                } else {
                    key!("view.page_server_reads.metric.average")
                },
                statistics.average_pages.map(|value| value.to_string()),
            ),
            (key!("view.page_server_reads.metric.last"), statistics.last_pages.clone()),
            (key!("view.page_server_reads.metric.minimum"), statistics.minimum_pages.clone()),
            (key!("view.page_server_reads.metric.maximum"), statistics.maximum_pages.clone()),
            (
                key!("view.page_server_reads.metric.deviation"),
                statistics.standard_deviation_pages.map(|value| value.to_string()),
            ),
        ] {
            metrics.push(Metric::said_text(
                label,
                value.map(format::digits).unwrap_or_else(|| t!("view.page_server_reads.unknown")),
            ));
        }
    }
    if let Some((fragments, one_outcome)) = derived {
        limitations.push(t!("view.page_server_reads.limit.derived", fragments = format::digits(fragments.into())));
        if !one_outcome {
            limitations.push(t!("view.page_server_reads.limit.outcomes"));
        }
    }
    Ok(PageServerReadExplanation {
        availability: statistics.availability,
        title: t!("view.page_server_reads.title"),
        summary: match statistics.availability {
            PageServerReadAvailability::Available if statistics.has_values() => t!("view.page_server_reads.observed"),
            PageServerReadAvailability::Available => t!("view.page_server_reads.native_null"),
            PageServerReadAvailability::NotApplicable => t!("view.page_server_reads.not_applicable"),
            PageServerReadAvailability::Unavailable => t!("view.page_server_reads.unavailable"),
            PageServerReadAvailability::Unknown => t!("view.page_server_reads.profile_unknown"),
        },
        metrics,
        limitations,
        investigate: t!("view.page_server_reads.investigate"),
        verify: t!("view.page_server_reads.verify"),
    })
}

pub fn common_limitations() -> Vec<String> {
    vec![
        t!("view.page_server_reads.limit.lifetime"),
        t!("view.page_server_reads.limit.storage"),
        t!("view.page_server_reads.limit.population"),
        t!("view.page_server_reads.limit.precision"),
        t!("view.page_server_reads.limit.origin"),
    ]
}

pub fn availability_qualification(availability: Option<PageServerReadAvailability>) -> Option<String> {
    match availability {
        Some(PageServerReadAvailability::Available) => None,
        Some(PageServerReadAvailability::NotApplicable) => Some(t!("view.page_server_reads.not_applicable")),
        Some(PageServerReadAvailability::Unavailable) => Some(t!("view.page_server_reads.unavailable")),
        Some(PageServerReadAvailability::Unknown) | None => Some(t!("view.page_server_reads.profile_unknown")),
    }
}

pub fn explain_request(pages: &str) -> Result<PageServerReadExplanation> {
    if PageServerReadStatistics::native_count(pages).is_none() {
        return Err(locate_error!(invalid()));
    }
    let pages = format::digits(pages.to_owned());
    Ok(PageServerReadExplanation {
        availability: PageServerReadAvailability::Available,
        title: t!("view.page_server_reads.request.title"),
        summary: t!("view.page_server_reads.request.summary", pages = pages.clone()),
        metrics: vec![Metric::said_text(key!("view.page_server_reads.request.count"), pages)],
        limitations: vec![
            t!("view.page_server_reads.request.limit.lifetime"),
            t!("view.page_server_reads.request.limit.measurement"),
            t!("view.page_server_reads.request.limit.point"),
        ],
        investigate: t!("view.page_server_reads.request.investigate"),
        verify: t!("view.page_server_reads.request.verify"),
    })
}

pub fn invalid() -> Error {
    Error::invalid(t!("view.page_server_reads.invalid"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_lifetime_exact_counts_are_informational_and_never_historical_averages() {
        for pages in ["0", "9007199254740993", "9223372036854775807"] {
            let report = explain_request(pages).unwrap();
            assert_eq!(report.availability, PageServerReadAvailability::Available);
            assert_eq!(report.metrics.len(), 1);
            assert_eq!(report.metrics[0].text.as_deref(), Some(format::digits(pages.into()).as_str()));
            assert!(report.limitations.iter().any(|text| text.contains("request")));
            assert!(report.limitations.iter().any(|text| text.contains("statement")));
            assert!(!report.summary.to_lowercase().contains("cache miss"));
        }
        for invalid in ["-1", "00", "1.5", "9223372036854775808", "18446744073709551615", ""] {
            assert!(explain_request(invalid).is_err(), "{invalid}");
        }
    }
}
