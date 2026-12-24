//! Original prerequisite bodies are authenticated; query-history body visibility is a separate bounded read.
use super::*;
use culprit_core::evidence::NativeRange;
use culprit_evidence::delivery::recovery::RecoveryRead;
use culprit_model::locate_error;

pub(super) async fn authenticate(
    store: &dyn RecoveryRead<NativeRange>,
    intent: &DiagnosticInvestigationIntent,
) -> Result<()> {
    let DiagnosticFocus::SourceRead { focus } = &intent.focus else {
        return Err(locate_error!(invalid(), "delivery.diagnostic_source_read.intent.focus_variant"));
    };
    let original = load_diagnostic_evidence(store, &focus.basis).await?;
    if !intent.matches_parent_record(original.source(), original.record()) {
        return Err(locate_error!(invalid(), "delivery.diagnostic_source_read.intent.parent_matches"));
    }
    let Some(prerequisite) = focus.prerequisite.compilation_admission() else { return Ok(()) };
    let advertised = store.capture_manifest(&prerequisite.observation.capture).await?;
    verify_reference(&advertised, &prerequisite.observation)?;
    // Guard the native family before opening its body. This helper cannot recurse through another SourceRead.
    if !advertised.source.focused_compilation_admission().is_some() {
        return Err(locate_error!(invalid(), "delivery.diagnostic_source_read.prerequisite.advertised_family"));
    }
    let range = culprit_evidence::delivery::recovery::reopen(store, &advertised.range_id).await?;
    if range.manifest_digest() != advertised.digest()?
        || capture_reference(range.manifest())? != prerequisite.observation.capture_ref()
    {
        return Err(locate_error!(invalid(), "delivery.diagnostic_source_read.prerequisite.reopened_capture_matches"));
    }
    let rows = input_body(store, range.manifest()).await?;
    let input = RecoveredDiagnosticInput { range, rows };
    let Some(result) = input.range.manifest().source.focused_compilation_admission() else {
        return Err(locate_error!(invalid(), "delivery.diagnostic_source_read.prerequisite.committed_family"));
    };
    let gateway_parent = load_diagnostic_evidence(store, &result.focus.parent).await?;
    let TelemetryRecord::Activity(actor) = &gateway_parent.record().record else {
        return Err(locate_error!(invalid(), "delivery.diagnostic_source_read.prerequisite.parent_activity_present"));
    };
    if !result.focus.matches_parent(gateway_parent.source(), actor, &result.focus.parent) {
        return Err(locate_error!(invalid(), "delivery.diagnostic_source_read.prerequisite.parent_matches"));
    }
    let referenced = input_rows(&input)?;
    let points = referenced
        .iter()
        .map(|(reference, row)| match &row.record {
            TelemetryRecord::Operational(_) => {
                Ok(culprit_core::telemetry::DiagnosticOriginalRow { reference, record: &row.record })
            }
            _ => Err(locate_error!(invalid(), "delivery.diagnostic_source_read.prerequisite.row_type")),
        })
        .collect::<Result<Vec<_>>>()?;
    if !focus.matches_prerequisite_input(original.source(), original.record(), &input.range.manifest().source, &points)
    {
        return Err(locate_error!(invalid(), "delivery.diagnostic_source_read.prerequisite.input_matches"));
    }
    Ok(())
}
