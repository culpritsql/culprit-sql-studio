//! Rebuild all three opening measurements from the original capture bodies, including their scopes and clocks.
use super::*;

pub(super) async fn authenticate_opening(
    store: &dyn RecoveryRead,
    manifest: &RangeManifest,
    trigger: &ReplicationPressureTrigger,
    originals: &mut BTreeMap<String, DiagnosticOriginalEvidence>,
) -> Result<()> {
    let mut ids = Vec::with_capacity(3);
    for point in trigger.points() {
        let parent = point.reference.capture_ref();
        let id = range_id_for(&manifest.contract, &parent.capture)?;
        if !originals.contains_key(&id) {
            let capture = store.load(&id).await?;
            if capture_reference(&capture)? != parent {
                return Err(invalid());
            }
            original_source_evidence(store, &capture, originals).await?;
        }
        ids.push(id);
    }
    let frame = |index: usize| {
        originals.get(&ids[index]).and_then(DiagnosticOriginalEvidence::replication_frame).ok_or_else(invalid)
    };
    frame(2)?.authenticates_opening(frame(0)?, frame(1)?, trigger)?.then_some(()).ok_or_else(invalid)
}
