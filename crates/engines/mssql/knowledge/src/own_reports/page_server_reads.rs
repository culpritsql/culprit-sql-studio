//! How often the plans of the scan's statements had to read pages from a page server.
use super::{MssqlReport, explained};
use crate::{
    facts::{
        scan::OwnScan,
        snapshot::{FactIn, RequestIn},
    },
    presentation::page_server_reads::{explanation_json, query_store_preview},
    query_store::{
        RuntimeMeasurement,
        page_server_reads::report::{
            ArchiveRead, CapturedPageServerReadEntry, CapturedPageServerReadEntryIdentity,
            CapturedPageServerReadReport, PageServerReadReport, explain_scan,
        },
    },
    read_sources::query_store::QUERY_STORE,
};
use culprit_check_kit::own_reports::{Explained, ReportContext};
use culprit_model::{
    Digest, Result, SourceOutcome, SourceState, disclosure::SqlDisclosure, error_detail::DeliveryProblem, locate_error,
    message,
};
use culprit_mssql_portable::reports::page_reads::PageServerReadStatistics;
use culprit_protocol::{
    captured_snapshot::{CapturedReadRef, history::HistorySource},
    own_rows::HostRow,
    query_definitions::{DefinitionSource, QueryDefinition},
    saved_report::{OwnCompanions, SavedQueryHistory},
    source_observation::CollectionSource,
};
use serde::Serialize;
use serde_json::{Value, json};

const ENTRY_LIMIT: usize = 5;

enum Origin<'a> {
    Scan(&'a str),
    Capture(&'a CapturedReadRef),
}

impl Origin<'_> {
    fn source_reference(&self, source: &str) -> Result<String> {
        match self {
            Self::Scan(id) => reference(("page-server-source-v1", &(*id, source))),
            Self::Capture(read) => reference(("page-server-captured-source-v1", read)),
        }
    }

    fn entry_reference(&self, entry: &CapturedPageServerReadEntry) -> Result<String> {
        match self {
            Self::Scan(id) => reference(("page-server-entry-v1", &(*id, &entry.identity))),
            Self::Capture(read) => reference(("page-server-captured-entry-v1", &(read, &entry.identity))),
        }
    }
}

fn reference(identity: impl Serialize) -> Result<String> {
    Digest::json(&identity).map(Digest::into_string).map_err(|_| DeliveryProblem::Integrity.error())
}

pub fn explain<Scan: OwnScan, Ref, Read>(
    scan: &Scan,
    sources: &[SourceOutcome],
) -> Result<Option<PageServerReadReport<Ref, Read>>> {
    let Some(statements_from) = scan.statements_from() else { return Ok(None) };
    explain_scan(statements_from, scan.plans(), sources)
}

pub fn scanned<Scan: OwnScan>(context: &ReportContext<'_>, scan: &Scan) -> Explained<MssqlReport> {
    let report = explain(scan, context.sources);
    let made =
        explained(QUERY_STORE.id, message!("view.page_server_reads.invalid"), report).and_then(|made| made.transpose());
    Explained::from(made).map(|report| MssqlReport::PageServerReads(Box::new(report)))
}

pub(super) fn saved<Source, Row>(
    history: &SavedQueryHistory<'_, '_, Source, PageServerReadStatistics>,
    companions: &OwnCompanions<'_, FactIn<Row>, Source, RequestIn<Row>>,
) -> Result<MssqlReport>
where
    Source: HistorySource + DefinitionSource + CollectionSource + PartialEq,
    Row: HostRow<Source = Source>,
    for<'a> Source::Record: From<&'a QueryDefinition> + From<&'a RuntimeMeasurement>,
{
    let rows = history.rows.runtime()?;
    let report = ArchiveRead {
        source: history.source,
        read: history.runtime_read(),
        reference_coverage: history.reference_coverage,
        rows,
        selected_rows: history.selected_rows,
        read_complete: history.read_complete,
        definitions: companions.query_definitions.or(history.definitions),
    }
    .explain()?;
    Ok(MssqlReport::PageServerReads(Box::new(report)))
}

pub fn text(report: &CapturedPageServerReadReport) -> String {
    crate::presentation::page_server_reads(report)
}

pub fn shown(view: &CapturedPageServerReadReport, policy: SqlDisclosure) -> Value {
    try_shown(view, policy).unwrap_or(Value::Null)
}

pub fn try_shown(view: &CapturedPageServerReadReport, policy: SqlDisclosure) -> Result<Value> {
    let origin = match &view.runtime_read {
        Some(read) if read.is_valid() => Origin::Capture(read),
        Some(_) => return Err(DeliveryProblem::Integrity.error()),
        None => Origin::Scan(""),
    };
    compact(view, origin, Some(policy))
}

pub fn scan_shown(view: &CapturedPageServerReadReport, scan_id: &str, policy: Option<SqlDisclosure>) -> Result<Value> {
    compact(view, Origin::Scan(scan_id), policy)
}

pub fn capture_shown(
    view: &CapturedPageServerReadReport,
    read: &culprit_protocol::captured_snapshot::CapturedReadRef,
    policy: Option<SqlDisclosure>,
) -> Result<Value> {
    compact(view, Origin::Capture(read), policy)
}

pub(super) fn local(report: &MssqlReport, policy: Option<SqlDisclosure>) -> Result<Value> {
    let MssqlReport::PageServerReads(view) = report else {
        return Err(locate_error!(DeliveryProblem::Integrity.error()));
    };
    let read = view
        .runtime_read
        .as_deref()
        .filter(|read| read.is_valid())
        .ok_or_else(|| DeliveryProblem::Integrity.error())?;
    capture_shown(view, read, policy)
}

fn compact(view: &CapturedPageServerReadReport, origin: Origin<'_>, policy: Option<SqlDisclosure>) -> Result<Value> {
    let source = origin.source_reference(&view.source)?;
    let entries =
        view.entries.iter().take(ENTRY_LIMIT).map(|entry| point(&origin, entry, policy)).collect::<Result<Vec<_>>>()?;
    let definition_read = match policy {
        Some(policy) if !policy.allows_original() => None,
        _ => view.definition_read.as_deref(),
    };
    Ok(json!({
        "title": view.title, "summary": view.summary, "availability": view.availability, "source_reference": source,
        "source_state": view.source_state, "read_complete": view.read_complete,
        "partial": !view.read_complete || view.source_state == Some(SourceState::Partial),
        "selected_rows": view.selected_rows, "observed_rows": view.observed_rows,
        "references_complete": view.reference_coverage.as_ref().map(|coverage| coverage.complete),
        "reference_integrity_complete": view.reference_coverage.as_ref().map(|coverage| coverage.integrity_complete),
        "query_references": view.reference_coverage.as_ref().map(|coverage| &coverage.queries),
        "plan_references": view.reference_coverage.as_ref().map(|coverage| &coverage.plans),
        "presentation_limited": view.presentation_limited, "entries_retained": view.entries.len(), "entries_presented": entries.len(),
        "entries_limited": view.presentation_limited || view.entries.len() > ENTRY_LIMIT, "historical_context": true,
        "entries": entries, "limitations": view.limitations, "definition_read": definition_read,
    }))
}

fn point(origin: &Origin<'_>, entry: &CapturedPageServerReadEntry, policy: Option<SqlDisclosure>) -> Result<Value> {
    let mut value = explanation_json(&entry.explanation);
    value["reference"] = json!(origin.entry_reference(entry)?);
    value["executions"] = json!(entry.executions);
    value["statement_binding"] = json!(entry.statement.as_ref().map(|statement| statement.binding));
    value["statement_origin"] = json!(entry.statement.as_ref().map(|statement| statement.origin));
    value["statement_payload_unavailable"] =
        json!(entry.statement.as_ref().and_then(|statement| statement.unavailable));
    if matches!(origin, Origin::Capture(_)) {
        let statement = entry.statement.as_ref();
        let preview = statement.and_then(|statement| match policy {
            Some(policy) => query_store_preview(statement, policy),
            None => statement.preview.clone(),
        });
        value["sql_preview"] = json!(preview);
        value["sql_preview_truncated"] = json!(statement.is_some_and(|statement| statement.preview_truncated));
        if let CapturedPageServerReadEntryIdentity::RuntimeFragment { reference, .. } = &entry.identity {
            value["informational"] = json!(reference.is_informational());
        }
    }
    Ok(value)
}
