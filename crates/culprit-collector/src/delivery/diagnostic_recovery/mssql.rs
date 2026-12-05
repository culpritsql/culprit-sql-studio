use super::*;
use culprit_core::evidence::NativeRange;
use culprit_model::locate_error;

use culprit_core::telemetry::MssqlDiagnosticFocus;
pub(super) enum RecoveryFocus<'a> {
    Writer(&'a PageWaitWriterFocus),
    Holder(&'a PageTaskHolderFocus),
    Population(&'a ActivityRequestFocus, &'a NativeReadContext, &'a [ActivityRequestSelector]),
}
impl<'a> RecoveryFocus<'a> {
    pub(super) fn from_intent(intent: &'a DiagnosticInvestigationIntent) -> Option<Self> {
        let DiagnosticFocus::Mssql(native) = &intent.focus else {
            return None;
        };
        match native {
            MssqlDiagnosticFocus::PageWaitWriters { focus } => Some(Self::Writer(focus)),
            MssqlDiagnosticFocus::PageTaskHolders { focus } => Some(Self::Holder(focus)),
            MssqlDiagnosticFocus::PageWaitTasks { focus, original_context, original_requests } => {
                Some(Self::Population(focus, original_context, original_requests))
            }
            _ => None,
        }
    }
    pub(super) async fn authenticate(
        self,
        store: &dyn RecoveryRead<NativeRange>,
        contract: &culprit_evidence::delivery::contract::Contract,
        intent: &DiagnosticInvestigationIntent,
    ) -> Result<()> {
        match self {
            Self::Writer(focus) => {
                authenticate_page_writer_focus(store, contract, focus).await?;
            }
            Self::Holder(focus) => {
                task_holders::authenticate_focus(store, contract, focus).await?;
            }
            Self::Population(focus, context, requests) => {
                let original = load_diagnostic_input(store, &range_id_for(contract, &focus.parent.capture)?).await?;
                verify_reference(original.range().manifest(), &focus.parent)?;
                let source = &original.range().manifest().source;
                let rows = input_rows(&original)?;
                let activity = activity_rows(&rows)?;
                let frame = ActivityFrameEvidence::new(source, &activity, true)?;
                if !matches!(source.observation, SourceObservation::Activity { header: None, scope: None, .. })
                    || frame.context() != *context
                    || frame.page_wait_task_requests()?.as_slice() != requests
                    || !frame.row(&focus.original.key).is_some_and(|row| {
                        row.reference
                            .is_some_and(|reference| intent.focus.matches_parent(source, row.observation, reference))
                    })
                {
                    return Err(locate_error!(
                        invalid(),
                        "delivery.diagnostic_mssql.population.original_frame_matches"
                    ));
                }
            }
        }
        Ok(())
    }
}
