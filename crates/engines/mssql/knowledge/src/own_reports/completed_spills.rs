//! Sorts and hashes of finished statements that spilled to tempdb. The scan's list of statements is another read.
use super::{MssqlReport, explained};
use crate::{
    facts::{
        MssqlFact,
        scan::{self, OwnScan, SourceOf},
        snapshot::FactIn,
    },
    plan_cache::{
        definitions::scope::OriginalDefinitions,
        runtime::{
            read::{CachedRuntimeRead, StatementSource, valid_cache_capture},
            spills_report::{
                CompletedSpillEntry, CompletedSpillReference, CompletedSpillReport, append_namespace_limitation,
                explain_read, explain_saved_with_definitions, invalid,
            },
        },
    },
    plan_capture::cache::CACHED_RUNTIME_READ_SOURCE,
};
use culprit_check_kit::{
    own_reports::{Explained, ReportContext},
    presentation::entries::{ENTRY_LIMIT as LOCAL_ENTRY_LIMIT, summary},
};
use culprit_model::{
    DatabaseIdentity, Result, ServerInfo, SourceOutcome, disclosure::SqlDisclosure, error_detail::DeliveryProblem,
    locate_error, message, plan::digest, valid_digest, without_secrets,
};
use culprit_protocol::{
    DiagnosticEvidenceRef,
    activity::{ActivityLock, RequestPoint, RequestSession},
    captured_snapshot::CapturedSnapshotRead,
    own_rows::{HostRow, RequestIn},
    own_scan::{RowOf, TakesReads},
    saved_report::{OwnCompanions, OwnRead, SavedRows},
    scan_places,
    source_observation::CollectionSource,
};
use serde_json::{Value, json};

const SHOWN_ENTRY_LIMIT: usize = 5;

type CachedRead<'a, Scan> = &'a CachedRuntimeRead<SourceOf<Scan>, RowOf<Scan>>;

/// The read of this scan, and whether nobody knows if it is about the same database. One that is known to be about another
/// is refused.
fn read_of<'a, Scan: OwnScan>(
    scan: &'a Scan,
    server: &ServerInfo,
    identity: Option<&DatabaseIdentity>,
) -> Result<Option<(CachedRead<'a, Scan>, bool)>> {
    let Some(read) = scan::cached_runtime(scan) else { return Ok(None) };
    let unknown = read.unknown_database(server, identity).ok_or_else(|| locate_error!(invalid()))?;
    Ok(Some((read, unknown)))
}

pub fn explain<Scan: OwnScan<Source: StatementSource>>(
    scan: &Scan,
    server: &ServerInfo,
    identity: Option<&DatabaseIdentity>,
) -> Result<Option<CompletedSpillReport>> {
    let Some((read, unknown)) = read_of(scan, server, identity)? else { return Ok(None) };
    let mut report = explain_read(read)?;
    if unknown {
        append_namespace_limitation(&mut report.limitations);
    }
    Ok(Some(report))
}

pub fn scanned<Scan: OwnScan<Source: StatementSource>>(
    context: &ReportContext<'_>,
    scan: &Scan,
) -> Explained<MssqlReport> {
    let report = explain(scan, context.server, context.identity);
    let made = explained(CACHED_RUNTIME_READ_SOURCE, message!("view.completed_spills.invalid"), report)
        .and_then(|made| made.transpose());
    Explained::from(made).map(|report| MssqlReport::CompletedSpills(Box::new(report)))
}

pub(super) fn saved<Source, Row>(
    read: &OwnRead<'_, FactIn<Row>, Source>,
    companions: &OwnCompanions<'_, FactIn<Row>, Source, RequestIn<Row>>,
) -> Result<MssqlReport>
where
    Source: StatementSource + OriginalDefinitions,
    Row: HostRow<Source = Source>,
{
    Ok(MssqlReport::CompletedSpills(Box::new(explain_saved_with_definitions(
        read,
        companions.object_definitions.as_ref(),
    )?)))
}

#[allow(clippy::boxed_local)]
pub(super) fn keep<Session, Lock, Source, Row, Scan>(
    scan: &mut Scan,
    read: Box<CapturedSnapshotRead<Source, Row>>,
) -> Result<()>
where
    Session: RequestSession,
    Lock: ActivityLock,
    Source: CollectionSource,
    Scan: TakesReads<MssqlFact<RequestPoint<Session, Lock>, Source, Row>>,
{
    if scan.place(scan_places!(@place MssqlFact CachedRuntime))?.is_some() {
        return Err(DeliveryProblem::Conflict.error());
    }
    if !scan.is_about(read.description.target_partition().0) || !valid_cache_capture(&read.origin.capture.capture) {
        return Err(DeliveryProblem::InvalidContract.error());
    }
    let cached = CachedRuntimeRead::from_capture(*read);
    scan.fill(scan_places!(@place MssqlFact CachedRuntime), Some(MssqlFact::CachedRuntime(Box::new(cached))))
}

pub fn text(report: &CompletedSpillReport) -> String {
    crate::presentation::completed_spills(report)
}

pub fn shown(view: &CompletedSpillReport, policy: SqlDisclosure) -> Value {
    try_shown(view, policy).unwrap_or(Value::Null)
}

pub fn try_shown(view: &CompletedSpillReport, policy: SqlDisclosure) -> Result<Value> {
    let entries =
        view.entries.iter().take(SHOWN_ENTRY_LIMIT).map(|entry| point(entry, policy)).collect::<Result<Vec<_>>>()?;
    Ok(json!({
        "title": view.title, "summary": view.summary,
        "sources": shown_sources(&view.sources), "read_complete": view.read_complete,
        "read_bounds": { "observed_from": view.context.observed_from, "observed_until": view.context.observed_until },
        "native_rows": view.native_rows, "observed_rows": view.observed_rows,
        "definition_read_complete": view.definition_read_complete,
        "definition_read_bounds": view.definition_context.as_ref().map(|context| json!({
            "observed_from": context.observed_from, "observed_until": context.observed_until,
        })),
        "definition_sources": shown_sources(&view.definition_sources),
        "entries_retained": view.entries.len(), "entries_presented": entries.len(),
        "entries_limited": view.entries.len() > SHOWN_ENTRY_LIMIT,
        "entries": entries, "limitations": view.limitations,
    }))
}

pub fn shown_sources(sources: &[SourceOutcome]) -> Vec<Value> {
    sources
        .iter()
        .map(|source| {
            json!({
                "reference": digest(format!("completed-spill-source-v1:{}", source.source).as_bytes()),
                "state": source.state,
            })
        })
        .collect()
}

pub fn point(entry: &CompletedSpillEntry, policy: SqlDisclosure) -> Result<Value> {
    let mut value = entry_details(entry);
    value["reference"] = spill_reference(&entry.observation, policy)?;
    value["definition_reference"] =
        json!(entry.definition.as_ref().map(|item| spill_reference(item, policy)).transpose()?);
    value["statement_preview_truncated"] = json!(entry.statement_preview_truncated);
    Ok(value)
}

pub fn entry_details(entry: &CompletedSpillEntry) -> Value {
    json!({
        "state": entry.state, "origin": entry.origin, "monitoring_template_id": entry.monitoring_template_id,
        "statement_binding": entry.statement_binding, "statement_unavailable": entry.statement_unavailable,
        "title": entry.title, "explanation": entry.explanation, "metrics": entry.metrics,
        "investigation": entry.investigation, "verify": entry.verify,
    })
}

pub fn spill_reference(reference: &CompletedSpillReference, policy: SqlDisclosure) -> Result<Value> {
    if !reference.is_valid_with(DiagnosticEvidenceRef::can_be_opened) {
        return Err(DeliveryProblem::Integrity.error());
    }
    Ok(match reference {
        CompletedSpillReference::NativeRead { read_key, observation_key } => {
            let obs_ref = if policy.allows_original() || valid_digest(observation_key) {
                observation_key.clone()
            } else {
                without_secrets(observation_key).into_owned()
            };
            json!({
                "kind": "native-read", "read_reference": read_key, "observation_reference": obs_ref,
            })
        }
        CompletedSpillReference::Captured { reference } => json!({ "kind": "captured", "reference": reference.key()? }),
    })
}

pub(super) fn local<Row: HostRow>(
    report: &MssqlReport,
    rows: &dyn SavedRows<FactIn<Row>>,
    _: Option<SqlDisclosure>,
) -> Result<Value> {
    let MssqlReport::CompletedSpills(report) = report else {
        return Err(locate_error!(DeliveryProblem::Integrity.error()));
    };
    let entries = report
        .entries
        .iter()
        .take(LOCAL_ENTRY_LIMIT)
        .map(|entry| {
            let mut value = entry_details(entry);
            value["reference"] = json!(rows.reference(&entry.identity.row_name()?.into_text()));
            Ok(value)
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(summary(&report.title, &report.summary, None, None, &report.limitations, report.entries.len(), entries))
}
