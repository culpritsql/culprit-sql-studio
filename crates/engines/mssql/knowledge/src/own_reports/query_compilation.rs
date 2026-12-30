//! What compiling the statements cost, from Query Store.
use super::{MssqlReport, explained};
use crate::{
    facts::{
        MssqlFact,
        scan::{self, OwnScan},
        snapshot::FactIn,
    },
    query_store::{
        compilation::{
            MssqlQueryCompilation,
            baseline::CompilationBaseline,
            report::{CompilationExplanation, CompilationReport, evidence::BoundCompilation},
        },
        identity,
        statement_report::QueryStoreStatementExplanation,
    },
    snapshot_facts::MssqlSnapshotFacts,
};
use culprit_check_kit::{
    own_reports::{Explained, ReportContext},
    presentation::{
        entries::{ENTRY_LIMIT, summary},
        mask::{is_exact_measurement, is_timestamp_scan_id},
        statement::bounded_text,
    },
};
use culprit_model::{
    Digest, Error, ObservationBounds, Result, SourceState, disclosure::SqlDisclosure, error_detail::DeliveryProblem,
    hide_secrets, identity::NativeQueryIdentity, locate_error, message, t, without_secrets,
};
use culprit_protocol::{
    own_rows::{HostRow, Lends, RequestIn},
    query_definitions::DefinitionSource,
    saved_report::{OwnCompanions, OwnRead, SavedRows},
};
use serde_json::{Value, json};

const COMPILATION_ENTRIES: usize = 5;

pub fn scanned<Scan: OwnScan>(context: &ReportContext<'_>, scan: &Scan) -> Explained<MssqlReport> {
    let made = scan::query_compilation(scan).and_then(|read| {
        let mut source = context.source(&read.source).cloned();
        // The source can also expose database-wide totals. The validated point independently establishes its own
        // selected row set, including an empty one; a failed or partial read is never upgraded by that projection.
        if read.observations.is_empty()
            && let Some(source) = source.as_mut().filter(|source| source.state == SourceState::Collected)
        {
            source.state = SourceState::Empty;
        }
        let before = Lends::<MssqlSnapshotFacts>::lend(scan).and_then(|facts| facts.compilations_before.as_ref());
        let report = if read.is_valid_for_database(&context.database()) {
            BoundCompilation::without_definitions(read.context.as_ref(), read.observations.iter(), source.as_ref())
                .and_then(|bound| bound.qualify(context.access))
                .and_then(|current| current.explain(before))
        } else {
            Err(Error::invalid(t!("view.compilation.invalid")))
        };
        explained(&read.source, message!("view.compilation.invalid"), report)
    });
    Explained::from(made).map(|report| MssqlReport::QueryCompilation(Box::new(report)))
}

pub(super) fn saved<Source, Row>(
    read: &OwnRead<'_, FactIn<Row>, Source>,
    companions: &OwnCompanions<'_, FactIn<Row>, Source, RequestIn<Row>>,
) -> Result<MssqlReport>
where
    Source: DefinitionSource + culprit_protocol::captured_snapshot::history::HistorySource,
    for<'a> Source::Record: From<&'a culprit_protocol::query_definitions::QueryDefinition>,
    Row: HostRow<Source = Source>,
{
    if read.scope.is_some()
        || read.execution.is_some()
        || ObservationBounds::new(&read.context.observed_from, &read.context.observed_until).is_none()
    {
        return Err(locate_error!(DeliveryProblem::Integrity.error()));
    }
    if let Some(definitions) = &companions.query_definitions
        && definitions.read.capture == read.capture.capture
    {
        return Err(DeliveryProblem::InvalidContract.error());
    }
    let outcome = read.only_outcome()?;
    let bound =
        BoundCompilation::bind(Some(&read.context), read.rows.iter(), Some(&outcome), companions.query_definitions)?;
    let selected_baseline = match companions.baseline()? {
        Some(before) => {
            if before.capture.capture == read.capture.capture
                || companions
                    .query_definitions
                    .as_ref()
                    .is_some_and(|definitions| definitions.read.capture == before.capture.capture)
            {
                return Err(DeliveryProblem::InvalidContract.error());
            }
            if before.scope.is_some()
                || before.execution.is_some()
                || ObservationBounds::new(&before.context.observed_from, &before.context.observed_until).is_none()
            {
                return Err(locate_error!(DeliveryProblem::Integrity.error()));
            }
            let before_outcome = before.only_outcome()?;
            let row_refs: Vec<_> = before.rows.iter().collect();
            Some(CompilationBaseline::from_rows(
                &before_outcome.source,
                Some(before.context.clone()),
                Some(before_outcome.state),
                &row_refs,
                None,
            )?)
        }
        None => None,
    };
    let qualified = match companions.optional_access()? {
        Some(engine) => bound.qualify(engine)?,
        None => bound.qualify_own(),
    };
    let report = qualified.explain(selected_baseline.as_ref())?;
    Ok(MssqlReport::QueryCompilation(Box::new(report)))
}

pub fn text(report: &CompilationReport) -> String {
    crate::presentation::compilation(report)
}

pub fn shown(compilation: &CompilationReport, policy: SqlDisclosure) -> Value {
    try_shown(compilation, policy).unwrap_or(Value::Null)
}

pub fn try_shown(compilation: &CompilationReport, policy: SqlDisclosure) -> Result<Value> {
    let mut value = json!({
        "title": compilation.title,
        "summary": compilation.summary,
        "source_state": compilation.source_state,
        "source_reason": compilation.source_reason.as_ref().and_then(|reason| policy.sentence(reason.localized())),
        "entries_retained": compilation.entries.len(),
        "entries": compilation.entries.iter().take(COMPILATION_ENTRIES)
            .map(|entry| shown_entry(entry, policy))
            .collect::<Result<Vec<_>>>()?,
        "limitations": compilation.limitations,
        "comparison": compilation.comparison.as_ref().map(|comparison| json!({
            "title": comparison.title, "summary": comparison.summary,
            "observed_from": comparison.observed_from, "observed_until": comparison.observed_until,
            "baseline": comparison.baseline.as_ref().map(|reference| json!({
                "id": reference.id.as_deref().map(|id| {
                    if policy.allows_original() || is_timestamp_scan_id(id) {
                        id.to_owned()
                    } else {
                        without_secrets(id).into_owned()
                    }
                }),
                "taken_at": reference.taken_at,
            })),
            "missing_before": comparison.missing_before, "missing_after": comparison.missing_after,
            "issues": comparison.issues, "entries_retained": comparison.entries.len(),
            "entries": comparison.entries.iter().take(COMPILATION_ENTRIES).map(|change| {
                let mut change = change.clone();
                if !policy.allows_original() {
                    hide_secrets([&mut change.observation_key]);
                    change.baseline_observation_key =
                        without_secrets(&change.baseline_observation_key).into_owned();
                    change.identity = mask_query_identity(&change.identity, policy);
                }
                change
            }).collect::<Vec<_>>(),
            "limitations": comparison.limitations,
        })),
    });
    if let Some(definitions) = &compilation.definition_read {
        value["definition_read"] = json!(definitions);
    }
    Ok(value)
}

fn mask_query_identity(identity: &NativeQueryIdentity, policy: SqlDisclosure) -> NativeQueryIdentity {
    if policy.allows_original() {
        return identity.clone();
    }
    NativeQueryIdentity {
        query_id: if is_exact_measurement(&identity.query_id) {
            identity.query_id.clone()
        } else {
            without_secrets(&identity.query_id).into_owned()
        },
        qualifiers: identity.qualifiers.iter().map(|(k, v)| (k.clone(), without_secrets(v).into_owned())).collect(),
    }
}

fn shown_entry(entry: &CompilationExplanation, policy: SqlDisclosure) -> Result<Value> {
    let mut value = json!({
        "observation_key": without_secrets(&entry.observation_key).into_owned(),
        "identity": mask_query_identity(&entry.identity, policy),
        "title": entry.title,
        "explanation": entry.explanation,
        "metrics": entry.metrics,
        "investigation": entry.investigation,
        "verify": entry.verify,
    });
    if let Some(statement) = &entry.statement {
        let definition_reference = statement
            .definition
            .as_ref()
            .map(|receipt| {
                Digest::json(&("compilation-definition-v1", receipt))
                    .map(Digest::into_string)
                    .map_err(|_| DeliveryProblem::Integrity.error())
            })
            .transpose()?;
        value["statement"] = json!({
            "binding": statement.binding,
            "definition_reference": definition_reference,
            "origin": statement.origin,
            "monitoring_template_id": statement.monitoring_template_id,
            // A saved prefix can end inside a literal. Stats publishes only its typed availability.
            "preview": statement.preview.as_ref().filter(|_| policy.allows_original())
                .map(|preview| bounded_text(preview, 512)),
            "preview_truncated": statement.preview_truncated,
            "unavailable": statement.unavailable,
            "unavailable_explanation": statement.unavailable_explanation.as_ref().map(|text| policy.report_text(text)),
            "explanation": policy.report_text(&statement.explanation),
        });
    }
    Ok(value)
}

fn compiled<Row: HostRow>(fact: &FactIn<Row>) -> Result<&MssqlQueryCompilation> {
    if let MssqlFact::MssqlQueryCompilation(compiled) = fact {
        Ok(compiled)
    } else {
        Err(locate_error!(DeliveryProblem::Integrity.error()))
    }
}

pub(super) fn local<Row: HostRow>(
    report: &MssqlReport,
    rows: &dyn SavedRows<FactIn<Row>>,
    _: Option<SqlDisclosure>,
) -> Result<Value> {
    let MssqlReport::QueryCompilation(report) = report else {
        return Err(locate_error!(DeliveryProblem::Integrity.error()));
    };
    let (target, partition) = rows.target_partition();
    let entries = report.entries.iter().take(ENTRY_LIMIT).map(|entry| {
        let compiled = compiled(rows.fact(&entry.observation_key)?)?;
        let owner = identity::query_store_owner(target, partition, &compiled.query_ids);
        Ok(json!({
            "reference": rows.reference(&entry.observation_key),
            "historical_native_identity": {
                "database_namespace": owner.as_ref().map(|owner| &owner.database),
                // A server of one's own keeps the name of a database that it restores, and counts its queries anew.
                "database_state": owner.as_ref().and_then(|owner| owner.generation.as_ref()),
                "query_id": entry.identity.query_id,
                "context_settings_id": entry.identity.qualifiers.get("context_settings_id"),
                "object_id": entry.identity.qualifiers.get("object_id"),
                "query_hash": entry.identity.qualifiers.get("query_hash"),
                "initial_compile_at": entry.identity.qualifiers.get("initial_compile_at"),
            },
            "statement": entry.statement.as_deref().map(statement),
            "title": entry.title,
            "explanation": entry.explanation,
            "metrics": entry.metrics,
            "investigation": entry.investigation,
            "verify": entry.verify,
        }))
    });
    let entries = entries.collect::<Result<Vec<_>>>()?;
    Ok(summary(
        &report.title,
        &report.summary,
        report.source_state,
        report.source_reason.as_deref(),
        &report.limitations,
        report.entries.len(),
        entries,
    ))
}

fn statement(statement: &QueryStoreStatementExplanation) -> Value {
    json!({
        "binding": statement.binding,
        "origin": statement.origin,
        "monitoring_template_id": statement.monitoring_template_id,
        "preview": statement.preview,
        "preview_truncated": statement.preview_truncated,
        "unavailable": statement.unavailable,
        "unavailable_explanation": statement.unavailable_explanation,
        "explanation": statement.explanation,
    })
}
