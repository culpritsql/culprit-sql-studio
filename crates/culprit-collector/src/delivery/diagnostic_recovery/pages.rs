use super::*;
use culprit_protocol::PagePrerequisite;

pub(super) async fn authenticate(
    prerequisite: PageFocusPrerequisite<'_>,
    store: &dyn RecoveryRead<NativeRange>,
    contract: &culprit_evidence::delivery::contract::Contract,
    intent: &DiagnosticInvestigationIntent,
) -> Result<()> {
    match prerequisite {
        PagePrerequisite::Writers(focus) => {
            authenticate_page_writer_focus(store, contract, focus).await?;
        }
        PagePrerequisite::Holders(focus) => {
            task_holders::authenticate_focus(store, contract, focus).await?;
        }
        PagePrerequisite::Tasks { activity: focus, context, requests } => {
            let original = load_diagnostic_input(store, &range_id_for(contract, &focus.parent.capture)?).await?;
            verify_reference(original.range().manifest(), &focus.parent)?;
            let source = &original.range().manifest().source;
            let rows = input_rows(&original)?;
            let activity = activity_rows(&rows)?;
            let frame = ActivityFrameEvidence::new(source, &activity, true)?;
            focus.verify_page_population_frame(source, &frame, context, requests, intent)?;
        }
    }
    Ok(())
}
