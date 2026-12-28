//! Pure explanation policy for SQL Server Hyperscale page-server-read statistics and reports.
use crate::query_store::{
    RuntimeMeasurement,
    definitions::binding::DefinitionIndex,
    fragments::{self, MAX_FRAGMENT_ENTRIES},
    identity::runtime_query_identity,
};
use culprit_model::{
    Error, Metric, Result, SourceOutcome, SourceState, format,
    i18n::Message,
    identity::NativeQueryIdentity,
    key, locate_error, message,
    plan::{DefinitionPayload, PayloadUnavailable},
    runtime_measurement::NativeMeasurementKey,
    t,
    workload::StatementOrigin,
};
use culprit_protocol::{
    DiagnosticEvidenceRef, ReferenceCoverage, TelemetryStream,
    captured_snapshot::{
        CapturedReadRef, CapturedRecordReference,
        history::{HistorySource, ReferencedRuntime, definitions::QueryDefinitionEvidence},
    },
    own_scan::LentPlan,
    query_definitions::{DefinitionSource, QueryDefinition},
    source_observation::CollectionSource,
};

use crate::query_store::statement_report::{
    QueryStoreDefinitionNamespace, QueryStoreDefinitionRead, QueryStoreStatementBinding,
    QueryStoreStatementExplanation, StatementEvidence,
};
use culprit_mssql_portable::reports::page_reads::{
    PageServerReadAvailability, PageServerReadEntry, PageServerReadEntryIdentity, PageServerReadStatistics,
    PageServerReadSummary,
};

pub const REPORT_TITLE: culprit_check_kit::sections::SectionTitle =
    culprit_check_kit::sections::SectionTitle::new(culprit_model::catalog_key!("view.page_server_reads.title"));

const MAX_RETAINED_ROWS: usize = 100_000;

pub use culprit_mssql_portable::reports::page_reads::PageServerReadExplanation;

pub type PageServerReadReport<Ref, Read> = culprit_mssql_portable::reports::page_reads::PageServerReadReport<
    Ref,
    Read,
    DiagnosticEvidenceRef,
    ReferenceCoverage,
>;

pub type CapturedPageServerReadEntryIdentity = PageServerReadEntryIdentity<CapturedRecordReference>;
pub type CapturedPageServerReadEntry = PageServerReadEntry<CapturedRecordReference, DiagnosticEvidenceRef>;
pub type CapturedPageServerReadReport = PageServerReadReport<CapturedRecordReference, CapturedReadRef>;

#[derive(serde::Serialize, ts_rs::TS, Clone, Debug)]
pub struct CollectedPageServerReadsAnalysis<Context> {
    pub context: Context,
    /// Original definition source, complete native rows, receipts, gaps and archive acquisition bounds.
    pub definition_context: Option<Box<Context>>,
    pub report: CapturedPageServerReadReport,
}

pub struct ArchiveRead<'a, 'rows, S> {
    pub source: &'a S,
    pub read: &'a CapturedReadRef,
    pub reference_coverage: &'a ReferenceCoverage,
    pub rows: &'rows [ReferencedRuntime<'a, PageServerReadStatistics>],
    pub selected_rows: u32,
    pub read_complete: bool,
    pub definitions: Option<QueryDefinitionEvidence<'a, S>>,
}

/// Warehouse and local owners pass the same unchanged canonical records to the one pure renderer.
pub fn original_rows<'a, S: culprit_protocol::captured_snapshot::CapturedSource>(
    source: &S,
    read: &CapturedReadRef,
    records: impl IntoIterator<
        Item = &'a culprit_protocol::CollectedAnalysisRecord<culprit_protocol::ExportedRecord<S::Record>>,
    >,
    runtime_of: impl Fn(&'a S::Record) -> Option<&'a RuntimeMeasurement>,
) -> Result<Vec<ReferencedRuntime<'a, PageServerReadStatistics>>>
where
    S::Record: 'a,
{
    let original = read.bind(source)?;
    records
        .into_iter()
        .map(|record| {
            let runtime = runtime_of(&record.row.record)
                .ok_or_else(|| locate_error!(culprit_model::error_detail::DeliveryProblem::Integrity.error()))?;
            Ok(ReferencedRuntime { reference: original.analysis_reference(record)?, runtime })
        })
        .collect()
}

#[expect(clippy::too_many_arguments, reason = "binds independent archive read, coverage, and definitions")]
pub fn explain_archive<'a, S>(
    source: &'a S,
    read: &'a CapturedReadRef,
    reference_coverage: &'a ReferenceCoverage,
    selected_rows: u32,
    read_complete: bool,
    definitions: Option<QueryDefinitionEvidence<'a, S>>,
    records: impl IntoIterator<
        Item = &'a culprit_protocol::CollectedAnalysisRecord<culprit_protocol::ExportedRecord<S::Record>>,
    >,
    runtime_of: impl Fn(&'a S::Record) -> Option<&'a RuntimeMeasurement>,
) -> Result<CapturedPageServerReadReport>
where
    S: HistorySource + DefinitionSource + CollectionSource + PartialEq,
    S::Record: From<&'a QueryDefinition> + From<&'a RuntimeMeasurement> + 'a,
{
    let rows = original_rows(source, read, records, runtime_of)?;
    ArchiveRead { source, read, reference_coverage, rows: &rows, selected_rows, read_complete, definitions }.explain()
}

fn render_statement(
    index: &DefinitionIndex<'_>,
    key: &NativeMeasurementKey,
    identity: Option<&NativeQueryIdentity>,
) -> Result<Box<QueryStoreStatementExplanation>> {
    let recorded_id = key.references.query.as_ref().and_then(|query| query.definition_id.as_deref());
    let resolved = index.resolve(identity, recorded_id)?;
    let binding = resolved.state();
    let qualification = match binding {
        QueryStoreStatementBinding::Captured => message!("view.page_server_reads.statement.captured"),
        QueryStoreStatementBinding::Matched => message!("view.page_server_reads.statement.matched"),
        QueryStoreStatementBinding::NotObserved => message!("view.page_server_reads.statement.not_observed"),
        QueryStoreStatementBinding::SourceUnverified => message!("view.page_server_reads.statement.unverified"),
        QueryStoreStatementBinding::SourceChanged => message!("view.page_server_reads.statement.changed"),
        QueryStoreStatementBinding::IdentityUnavailable => {
            message!("view.page_server_reads.statement.identity_unavailable")
        }
    };
    let missing = DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected };
    let evidence = match resolved.definition() {
        Some(row) => StatementEvidence {
            binding,
            payload: &row.definition.sql,
            origin: row.definition.origin,
            monitoring_template_id: row.definition.monitoring_template_id.clone(),
            definition: Some(row.reference.clone()),
        },
        None => StatementEvidence {
            binding,
            payload: &missing,
            origin: StatementOrigin::Unknown,
            monitoring_template_id: None,
            definition: None,
        },
    };
    let origin = match evidence.origin {
        StatementOrigin::Application => message!("view.page_server_reads.statement.origin.application"),
        StatementOrigin::Culprit | StatementOrigin::CulpritMonitoring => {
            message!("view.page_server_reads.statement.origin.culprit")
        }
        StatementOrigin::EngineInternal => message!("view.page_server_reads.statement.origin.internal"),
        StatementOrigin::Unknown => message!("view.page_server_reads.statement.origin.unknown"),
    };
    Ok(Box::new(evidence.explanation(Message::append_paragraph(qualification, origin))))
}

fn append_definition_limitations(read: &QueryStoreDefinitionRead, same_capture: bool, limitations: &mut Vec<String>) {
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

impl<'a, S> ArchiveRead<'a, '_, S>
where
    S: HistorySource + DefinitionSource + CollectionSource + PartialEq,
    S::Record: From<&'a QueryDefinition> + From<&'a RuntimeMeasurement>,
{
    pub fn explain(self) -> Result<PageServerReadReport<CapturedRecordReference, CapturedReadRef>> {
        let Self { source, read, reference_coverage, selected_rows, read_complete, definitions, rows } = self;
        let selection = read.validate_history(
            source,
            TelemetryStream::QueryRuntime,
            reference_coverage,
            read_complete,
            rows,
            |row| (&row.reference, row.runtime.into()),
        )?;
        let scope = selection.scope;
        if selection.selected_rows != selected_rows || scope.target.engine() != crate::ID {
            return Err(locate_error!(invalid()));
        }
        let definitions =
            definitions.map(|input| DefinitionIndex::for_history(input, source, read, &scope)).transpose()?;
        let observed_rows = rows.len();
        let state = fragments::source_state(selected_rows, observed_rows, read_complete, reference_coverage.complete)?;
        let availability = super::declared_availability(Some(scope.history))?;
        let entries = runtime_entries(source, rows, definitions.as_ref())?;
        let mut limitations = common_limitations();
        if !reference_coverage.complete {
            limitations.push(t!("view.page_server_reads.limit.references"));
        }
        if let Some(qualification) = availability_qualification(availability) {
            limitations.push(qualification);
        }
        let definition_read = definitions.as_ref().map(|index| {
            let read = index.report();
            append_definition_limitations(&read, index.shares_original_capture(), &mut limitations);
            Box::new(read)
        });
        let presentation_limited = observed_rows > MAX_FRAGMENT_ENTRIES;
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
            source: source.source_name().to_owned(),
            availability,
            read_complete,
            selected_rows: Some(selected_rows),
            observed_rows: observed_rows as u32,
            presentation_limited,
            source_state: Some(state),
            source_reason: None,
            title: REPORT_TITLE.display(),
            summary: t!(
                "view.page_server_reads.summary.archive",
                observed = format::digits(observed_rows.to_string()),
                selected = format::digits(selected_rows.to_string())
            ),
            limitations,
            entries,
            reference_coverage: Some(Box::new(reference_coverage.clone())),
            runtime_read: Some(Box::new(read.clone())),
            definition_read,
        })
    }
}

fn runtime_entries(
    source: &impl DefinitionSource,
    rows: &[ReferencedRuntime<'_, PageServerReadStatistics>],
    definitions: Option<&DefinitionIndex<'_>>,
) -> Result<Vec<PageServerReadEntry<CapturedRecordReference, DiagnosticEvidenceRef>>> {
    let validated = rows.iter().map(|row| {
        let identity = definitions.map(|_| runtime_query_identity(source, &row.runtime.key)).transpose()?.flatten();
        Ok((row, identity))
    });
    fragments::entries(validated, |(row, identity)| {
        let runtime = row.runtime;
        let statement =
            definitions.map(|index| render_statement(index, &runtime.key, identity.as_ref())).transpose()?;
        let mut explanation = match runtime.page_server_reads.as_deref() {
            Some(statistics) => explain_statistics(statistics, None)?,
            None => explain_statistics(&PageServerReadStatistics::default(), None)?,
        };
        if row.reference.is_informational() {
            explanation.limitations.push(t!("view.page_server_reads.limit.identity"));
        }
        Ok(PageServerReadEntry {
            identity: PageServerReadEntryIdentity::RuntimeFragment {
                reference: Box::new(row.reference.clone()),
                native: Box::new(runtime.key.clone()),
            },
            executions: runtime.executions.into(),
            explanation,
            statement,
        })
    })
}

pub fn explain_scan<'a, Ref, Read>(
    workload_source: &str,
    plans: impl Iterator<Item = LentPlan<'a, PageServerReadSummary>>,
    sources: &[SourceOutcome],
) -> Result<Option<PageServerReadReport<Ref, Read>>> {
    let mut plans = plans.peekable();
    if plans.peek().is_none() {
        return Ok(None);
    }
    let source = sources.iter().find(|source| source.source == crate::query_store::QUERY_STORE.name);
    explain_workload_plans(workload_source, plans, source).map(Some)
}

pub fn explain_workload_plans<'a, Ref, Read>(
    workload_source: &str,
    plans: impl IntoIterator<Item = LentPlan<'a, PageServerReadSummary>>,
    source: Option<&SourceOutcome>,
) -> Result<PageServerReadReport<Ref, Read>> {
    let mut entries = Vec::new();
    let mut observed_rows = 0usize;
    let mut availability = None;
    let mut mixed_availability = false;
    for plan in plans {
        if !plan.own.is_valid()
            || plan.plan_identity.is_some_and(|identity| !identity.is_valid())
            || plan.query_identity.zip(plan.plan_identity).is_some_and(|(query, plan)| query != &plan.query)
        {
            return Err(locate_error!(invalid()));
        }
        observed_rows += 1;
        match availability {
            None => availability = Some(plan.own.statistics().availability),
            Some(previous) if previous != plan.own.statistics().availability => mixed_availability = true,
            _ => (),
        }
        if observed_rows > MAX_RETAINED_ROWS {
            return Err(locate_error!(invalid()));
        }
        let (native_fragment, native_fragments, execution_type, derived) = match plan.own {
            PageServerReadSummary::NativeFragment { native, .. } => {
                if native.as_ref().is_some_and(|native| {
                    plan.plan_identity.is_none_or(|plan| native.qualifiers.get("plan_id") != Some(&plan.plan_id))
                }) {
                    return Err(locate_error!(invalid()));
                }
                (
                    native.as_ref(),
                    "1",
                    native.as_ref().and_then(|native| native.qualifiers.get("execution_type").map(String::as_str)),
                    None,
                )
            }
            PageServerReadSummary::Derived { native_fragments, execution_type, .. } => (
                None,
                native_fragments.as_str(),
                execution_type.as_deref(),
                Some((native_fragments.as_str(), execution_type.is_some())),
            ),
        };
        if entries.len() == MAX_FRAGMENT_ENTRIES {
            continue;
        }
        entries.push(PageServerReadEntry {
            identity: PageServerReadEntryIdentity::RecordedPlan {
                query_label: plan.query_id.to_owned(),
                plan_label: plan.plan_id.to_owned(),
                native_plan: plan.plan_identity.cloned().map(Box::new),
                native_fragment: native_fragment.cloned().map(Box::new),
                native_fragments: native_fragments.to_owned(),
                execution_type: execution_type.map(str::to_owned),
            },
            executions: plan.own.executions().into(),
            explanation: explain_statistics(plan.own.statistics(), derived)?,
            statement: None,
        });
    }
    let read_complete = matches!(source.map(|source| source.state), Some(SourceState::Collected | SourceState::Empty));
    let mut limitations = common_limitations();
    let availability = if mixed_availability { None } else { availability };
    if let Some(qualification) = availability_qualification(availability) {
        limitations.push(qualification);
    }
    let presentation_limited = observed_rows > MAX_FRAGMENT_ENTRIES;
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
        source: workload_source.to_owned(),
        availability,
        read_complete,
        selected_rows: None,
        observed_rows: observed_rows as u32,
        presentation_limited,
        source_state: source.map(|source| source.state),
        source_reason: source.and_then(SourceOutcome::report_reason),
        title: REPORT_TITLE.display(),
        summary: t!("view.page_server_reads.summary.plans", observed = format::digits(observed_rows.to_string())),
        limitations,
        entries,
        reference_coverage: None,
        runtime_read: None,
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

fn common_limitations() -> Vec<String> {
    vec![
        t!("view.page_server_reads.limit.lifetime"),
        t!("view.page_server_reads.limit.storage"),
        t!("view.page_server_reads.limit.population"),
        t!("view.page_server_reads.limit.precision"),
        t!("view.page_server_reads.limit.origin"),
    ]
}

fn availability_qualification(availability: Option<PageServerReadAvailability>) -> Option<String> {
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
    use std::collections::BTreeSet;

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

    #[test]
    fn supported_native_null_zero_and_each_unavailable_profile_stay_distinct() {
        let null = explain_statistics(
            &PageServerReadStatistics { availability: PageServerReadAvailability::Available, ..Default::default() },
            None,
        )
        .unwrap();
        assert_eq!(null.metrics.len(), 5);
        assert!(
            null.metrics
                .iter()
                .all(|metric| metric.text.as_deref() == Some(t!("view.page_server_reads.unknown").as_str()))
        );
        let zero = explain_statistics(
            &PageServerReadStatistics {
                availability: PageServerReadAvailability::Available,
                last_pages: Some("0".into()),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        assert_ne!(zero.summary, null.summary);
        assert_eq!(
            zero.metrics.iter().find(|metric| metric.is("view.page_server_reads.metric.last")).unwrap().text.as_deref(),
            Some("0")
        );
        let summaries = [
            PageServerReadAvailability::NotApplicable,
            PageServerReadAvailability::Unavailable,
            PageServerReadAvailability::Unknown,
        ]
        .map(|availability| {
            let explanation =
                explain_statistics(&PageServerReadStatistics { availability, ..Default::default() }, None).unwrap();
            assert!(explanation.metrics.is_empty());
            explanation.summary
        });
        assert_eq!(summaries.iter().collect::<BTreeSet<_>>().len(), 3);
    }
}
