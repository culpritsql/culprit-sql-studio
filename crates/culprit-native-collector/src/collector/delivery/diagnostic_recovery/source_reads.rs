//! What a further question started from comes back from the archive, and is checked as the analysis of its answer does it.
use super::*;

pub(crate) async fn authenticate(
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
    // The answer that nominated the question. What that one started from was checked when its own incident was.
    let Some(observation) = focus.prerequisite.observation() else { return Ok(()) };
    let advertised = store.capture_manifest(&observation.capture).await?;
    verify_reference(&advertised, observation)?;
    let input = load_diagnostic_input(store, &advertised.range_id).await?;
    let manifest = input.range().manifest();
    if input.range().manifest_digest() != advertised.digest()?
        || capture_reference(manifest)? != observation.capture_ref()
    {
        return Err(locate_error!(invalid(), "delivery.diagnostic_source_read.prerequisite.reopened_capture_matches"));
    }
    if let Some(participant) = focus.activity_participant(&manifest.source)? {
        let apart = match participant.parent == *focus.basis {
            true => None,
            false => Some(load_diagnostic_evidence(store, &participant.parent).await?),
        };
        let asked_about = apart.as_ref().unwrap_or(&original);
        let TelemetryRecord::Activity(actor) = &asked_about.record().record else {
            return Err(locate_error!(
                invalid(),
                "delivery.diagnostic_source_read.prerequisite.parent_activity_present"
            ));
        };
        if !participant.matches_parent(asked_about.source(), actor, &participant.parent) {
            return Err(locate_error!(invalid(), "delivery.diagnostic_source_read.prerequisite.parent_matches"));
        }
    }
    let rows = input_rows(&input)?;
    let rows = rows
        .iter()
        .map(|(reference, row)| DiagnosticOriginalRow { reference, record: &row.record })
        .collect::<Vec<_>>();
    if !focus.matches_prerequisite_input(original.source(), original.record(), &manifest.source, &rows) {
        return Err(locate_error!(invalid(), "delivery.diagnostic_source_read.prerequisite.input_matches"));
    }
    Ok(())
}
