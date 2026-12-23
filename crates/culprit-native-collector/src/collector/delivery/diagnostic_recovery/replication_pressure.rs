//! Rebuild all three opening measurements from the original capture bodies, including their scopes and clocks.
use super::*;
use culprit_core::evidence::NativeRange;
use culprit_core::evidence::RangeManifest;
use culprit_model::locate_error;

pub(super) async fn authenticate_opening(
    store: &dyn RecoveryRead<NativeRange>,
    manifest: &RangeManifest,
    trigger: &ReplicationPressureTrigger,
    originals: &mut BTreeMap<String, DiagnosticOriginalEvidence>,
) -> Result<()> {
    let mut ids = Vec::with_capacity(3);
    for point in trigger.points() {
        ids.push(original_participant_id(store, manifest, &point.reference, originals).await?);
    }
    let frame = |index: usize| {
        originals.get(&ids[index]).and_then(DiagnosticOriginalEvidence::replication_frame).ok_or_else(|| {
            locate_error!(invalid(), "delivery.diagnostic_replication.opening.participant_frame_present")
        })
    };
    frame(2)?
        .authenticates_opening(frame(0)?, frame(1)?, trigger)?
        .then_some(())
        .ok_or_else(|| locate_error!(invalid(), "delivery.diagnostic_replication.opening.frames_authenticate"))
}
