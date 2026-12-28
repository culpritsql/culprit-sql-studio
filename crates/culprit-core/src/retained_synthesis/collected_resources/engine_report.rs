//! A report that only one engine has, from an authenticated capture and without the scan it came from.
use super::{EvidenceCapture, Result, invalid};
use crate::collected_resource_analysis::{CollectedEngineReport, CollectedResourceAnalysis};
use crate::engines::remote_reads::RemoteReadStatistics;
use crate::facts::EngineFact;
use crate::reports::own::{QueryHistory, Saved};
use crate::retained_synthesis::{
    RetainedAccess, activity,
    operational_reports::{
        OriginalScratch, explain_original, explain_original_history, lend_original, lend_prepared_original,
        prepare_original_scratch, require_dataset,
    },
    remap_integrity,
};
use crate::telemetry::{CollectionDescription, ObjectDefinitionFact, ObjectDefinitionRecord, TelemetryRecord};
use crate::{EngineReport, EngineReportKind};
use culprit_evidence::original_projection::{
    admit_captures_in,
    context::from_capture,
    query_history::QueryDefinitionSelection,
    references::{validate_capture, validate_capture_reference},
    state::CapturedRows,
};
use culprit_model::{ErrorDetail, Roster, engine_access::EngineAccess, error_detail::DeliveryProblem, locate_error};
use culprit_protocol::{
    TelemetryStream,
    captured_snapshot::history::ReferencedRuntime,
    saved_report::{
        ReadObjectDefinition, ReferencedWait, ReportInputs, SavedAccess, SavedAdmission, SavedBaseline,
        SavedCompanions, SavedObjectDefinitions, SavedQueryHistory, SavedQueryHistoryRows,
    },
};
use std::cell::LazyCell;

pub type ReportCompanions<'a> = ReportInputs<&'a EvidenceCapture>;

pub fn engine_report_in(
    capture: &EvidenceCapture,
    roster: &Roster,
    kind: EngineReportKind,
) -> Result<CollectedResourceAnalysis<EngineReport>> {
    let source = capture.source();
    // First establish whether the capture answers the question. A different dataset is still a valid capture,
    // even when the host does not have the engine that supplied it.
    let explain = if let Some(history) = kind.history() {
        history.accepts(&source.target)?;
        source.observation.samples().ok_or_else(unsupported)?;
        validate_capture(capture)?;
        explain_original_history
    } else if kind.query_history().is_some() {
        let analysis = engine_report_with_in(capture, ReportCompanions::default(), roster, kind)?;
        return Ok(CollectedResourceAnalysis { context: analysis.context, report: analysis.report });
    } else {
        let header = source.observation.snapshot().ok_or_else(unsupported)?;
        kind.saved().ok_or_else(unsupported)?.accepts(&source.target, header)?;
        require_dataset(capture, header.dataset)?;
        explain_original
    };
    let access = RetainedAccess::resolve(roster, source.target.engine())?;
    let report = explain(kind, &capture.verified_original()?, access)?;
    Ok(capture.with_report(report))
}

pub fn engine_report_with_in(
    capture: &EvidenceCapture,
    companions: ReportCompanions<'_>,
    roster: &Roster,
    kind: EngineReportKind,
) -> Result<CollectedEngineReport> {
    if kind.history().is_some() {
        companions.check(None)?;
        let history = engine_report_in(capture, roster, kind)?;
        return Ok(CollectedEngineReport {
            context: history.context,
            activity_context: None,
            baseline_context: None,
            definition_context: None,
            report: history.report,
        });
    }

    // Some reports need their owner to interpret a row. Others only need it before publication.
    // In both cases, keep row/definition failures ahead of a missing owner until the engine asks.
    let admit = || {
        let captures = std::iter::once(capture)
            .chain(companions.activity)
            .chain(companions.baseline)
            .chain(companions.query_definitions)
            .chain(companions.object_definitions);
        admit_captures_in(captures, roster)?;
        Ok(EngineAccess::admitted(roster.require(&capture.source().target.engine())?))
    };
    let admission = SavedAdmission::new(&admit);
    let report = if let Some(history) = kind.query_history() {
        companions.check(history.related)?;
        explain_query_history(capture, companions.query_definitions, history, &admission)?
    } else {
        let saved = kind.saved().ok_or_else(unsupported)?;
        companions.check(saved.related)?;
        explain_snapshot(capture, companions, saved, &admission)?
    };
    admission.require()?;
    let definitions = companions.query_definitions.or(companions.object_definitions);
    Ok(CollectedEngineReport {
        context: from_capture(capture),
        activity_context: companions.activity.map(from_capture),
        baseline_context: companions.baseline.map(from_capture),
        definition_context: definitions.map(|defs| Box::new(from_capture(defs))),
        report,
    })
}

fn explain_query_history(
    capture: &EvidenceCapture,
    query_definitions: Option<&EvidenceCapture>,
    qh: &QueryHistory,
    admission: &SavedAdmission<'_>,
) -> Result<EngineReport> {
    let source = capture.source();
    qh.accepts(&source.target)?;
    if let Some(definitions) = query_definitions {
        capture.check_shared_range(definitions)?;
    }
    let fragments = capture.query_history_fragments::<RemoteReadStatistics>(qh.stream)?;
    let definition_selection = query_definitions.map(|defs| defs.query_definitions(qh.engine.clone())).transpose()?;
    let runtime_rows;
    let wait_rows;
    let rows = match qh.stream {
        TelemetryStream::QueryRuntime => {
            runtime_rows = fragments
                .rows
                .iter()
                .map(|row| {
                    let runtime = row.fragment.runtime().ok_or_else(|| locate_error!(invalid()))?;
                    Ok(ReferencedRuntime { reference: row.reference.clone(), runtime })
                })
                .collect::<Result<Vec<_>>>()?;
            SavedQueryHistoryRows::Runtime(&runtime_rows)
        }
        TelemetryStream::QueryWaits => {
            wait_rows = fragments
                .rows
                .iter()
                .map(|row| {
                    let wait = row.fragment.wait().ok_or_else(|| locate_error!(invalid()))?;
                    Ok(ReferencedWait { reference: row.reference.clone(), wait })
                })
                .collect::<Result<Vec<_>>>()?;
            SavedQueryHistoryRows::Waits(&wait_rows)
        }
        _ => return Err(unsupported()),
    };
    let wait_capture = source
        .query_history()
        .and_then(|history| history.waits.as_ref())
        .map(|semantics| (semantics.capture, semantics.coverage));
    let definitions = definition_selection.as_ref().map(QueryDefinitionSelection::evidence);
    let history = SavedQueryHistory {
        source,
        read: &fragments.read,
        reference_coverage: &fragments.reference_coverage,
        rows,
        selected_rows: capture.metrics().selected_rows,
        read_complete: capture.is_read_complete(),
        collected_from: Some(&fragments.collected_from),
        collected_until: Some(&fragments.collected_until),
        wait_capture,
    };
    let companions =
        SavedCompanions { query_definitions: definitions, ..SavedCompanions::none().with_deferred_access(admission) };
    qh.explain_with(&history, &companions).map_err(map_saved_explain_error)
}

fn explain_snapshot(
    capture: &EvidenceCapture,
    companions: ReportCompanions<'_>,
    saved: &Saved,
    admission: &SavedAdmission<'_>,
) -> Result<EngineReport> {
    let source = capture.source();
    let header = source.observation.snapshot().ok_or_else(unsupported)?;
    saved.accepts(&source.target, header)?;
    capture.require_independent_inputs(&[
        companions.baseline,
        companions.query_definitions,
        companions.object_definitions,
    ])?;
    if let Some(activity_capture) = companions.activity {
        if activity_capture.capture() == capture.capture() {
            return Err(DeliveryProblem::InvalidContract.error());
        }
        let expected_poll = source.original_poll().ok_or_else(unsupported)?;
        validate_capture_reference(activity_capture, &expected_poll)?;
    }

    require_dataset(capture, header.dataset)?;
    let primary_original = capture.verified_original()?;
    let mut primary_scratch = OriginalScratch::default();
    let saved_read = lend_original(&primary_original, &mut primary_scratch, saved.only_sources())?;

    let activity_original = companions.activity.map(EvidenceCapture::activity_original).transpose()?;
    let recorded_activity = activity_original.as_ref().map(activity::recorded).transpose()?;
    let activity_frame = recorded_activity.as_ref().map(|recorded| recorded.frame()).transpose()?;

    let prepared = companions.baseline.map(|baseline| {
        LazyCell::new(move || {
            let source = baseline.source();
            let header = source.observation.snapshot().ok_or_else(unsupported)?;
            saved.accepts(&source.target, header)?;
            require_dataset(baseline, header.dataset)?;
            let original = baseline.verified_original()?;
            let scratch = prepare_original_scratch(&original)?;
            Ok::<_, culprit_model::Error>((original, scratch))
        })
    });
    let query_definition_selection =
        companions.query_definitions.map(|defs| defs.query_definitions(saved.engine.clone())).transpose()?;

    let defs_original = companions.object_definitions.map(EvidenceCapture::verified_original).transpose()?;
    let object_definitions = match (companions.object_definitions, defs_original.as_ref()) {
        (Some(defs), Some(original)) => Some(bind_object_definitions(defs, original)?),
        _ => None,
    };

    let saved_companions = SavedCompanions {
        access: Some(SavedAccess::Deferred(admission)),
        activity: activity_original.as_ref().zip(activity_frame.as_ref()).map(|(orig, frame)| (orig.original(), frame)),
        baseline: prepared.as_ref().map(|baseline| {
            SavedBaseline::deferred(move || {
                let (original, scratch) = LazyCell::force(baseline).as_ref().map_err(Clone::clone)?;
                lend_prepared_original(original, scratch, saved.only_sources())
            })
        }),
        query_definitions: query_definition_selection.as_ref().map(QueryDefinitionSelection::evidence),
        object_definitions,
    };
    saved.explain_with(&saved_read, &saved_companions).map_err(map_saved_explain_error)
}

fn unsupported() -> culprit_model::Error {
    DeliveryProblem::UnsupportedSchema.error()
}

fn map_saved_explain_error(cause: culprit_model::Error) -> culprit_model::Error {
    match cause.detail {
        Some(
            ErrorDetail::CollectionStopped(_)
            | ErrorDetail::EngineMissing
            | ErrorDetail::Delivery(DeliveryProblem::InvalidContract | DeliveryProblem::UnsupportedSchema),
        ) => cause,
        _ => remap_integrity(&cause, |error| locate_error!(error)),
    }
}

fn bind_object_definitions<'a>(
    capture: &'a EvidenceCapture,
    original: &'a crate::evidence::NativeProjection<'a>,
) -> Result<SavedObjectDefinitions<'a, EngineFact, CollectionDescription>> {
    let source = capture.source();
    let header = source.observation.snapshot().ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())?;
    let (sources, rows) =
        CapturedRows::<ObjectDefinitionRecord>::bind_database_records(capture, header.dataset, |receipt, record| {
            let TelemetryRecord::ObjectDefinition(definition) = record else {
                return Err(locate_error!(invalid()));
            };
            let ObjectDefinitionFact::Engine(fact) = &definition.fact else {
                return Err(locate_error!(invalid()));
            };
            Ok(ReadObjectDefinition {
                source: &definition.source,
                key: &definition.key,
                version: &definition.version,
                fact,
                receipt: Some(receipt),
            })
        })?;
    Ok(SavedObjectDefinitions {
        source,
        capture: original.original(),
        context: source.snapshot_read_context()?,
        sources,
        rows,
        read_complete: capture.is_read_complete(),
    })
}
