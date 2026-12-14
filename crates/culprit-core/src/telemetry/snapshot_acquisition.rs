//! An ordinary snapshot's actual read owner is separate from its native data population and reset evidence.
use super::{
    CollectionDescription, NativeSettingsContext, PagedCaptureHeader, Result, SourceObservation,
    StateSnapshotDescription,
};
use culprit_model::error_detail::CollectionStop;
use culprit_protocol::NativeReadContext;

pub(super) fn complete(
    source: &CollectionDescription,
    snapshot: StateSnapshotDescription,
    execution: Box<NativeReadContext>,
    settings_context: Option<NativeSettingsContext>,
) -> Result<CollectionDescription> {
    let SourceObservation::PagedSnapshot {
        snapshot: declared,
        header: Some(PagedCaptureHeader::Acquisition { execution: initial, settings_context: initial_settings }),
        scope: None,
    } = &source.observation
    else {
        return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
    };
    if !declared.accepts_completion(&snapshot)
        || initial_settings != &settings_context
        || !execution.completes_read(initial)
    {
        return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
    };
    let mut completed = source.clone();
    completed.observation = SourceObservation::snapshot_acquisition(snapshot, execution, settings_context);
    if !completed.partition_is_consistent() {
        return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
    }
    Ok(completed)
}

#[cfg(test)]
mod tests;
