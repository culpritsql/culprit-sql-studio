//! What the machines below a server had left when an incident began. Core says which captures have that, and which of them is
//! the right one. The collector keeps the last ones of each database.

use super::*;
use culprit_core::{asks_for_machines, nearest_to_machines};

/// Under which key such a capture is kept. `None` for a capture of something else.
pub(super) fn scope(source: &CollectionDescription) -> Result<Option<String>> {
    if asks_for_machines(source) { of_database(&source.target).map(Some) } else { Ok(None) }
}

/// A poll and a read of the machines have only their database in common.
fn of_database(target: &CollectionTarget) -> Result<String> {
    crate::collector::synthesis::synthesis_metadata_key(&("synthesis-machines-v1", target))
}

/// The read of the machines that belongs to the beginning of each incident of this capture. An incident whose first original
/// isn't here gets none, and neither does one that such a read opened.
pub(in crate::collector::synthesis::store::automatic) fn select(
    conn: &JournalRead<'_>,
    incidents: &SynthesisCapture,
    originals: &[SynthesisCapture],
) -> Result<Vec<(heads::Hint, FrozenPoint)>> {
    let mut selected = Vec::<(heads::Hint, FrozenPoint)>::new();
    let mut seen = Vec::new();
    for opened in openings(incidents) {
        if seen.contains(&opened) {
            continue;
        }
        let found = match originals.iter().find(|original| *original.original() == opened) {
            Some(original) if !asks_for_machines(original.source()) => near(conn, original)?,
            _ => None,
        };
        seen.push(opened);
        // Incidents that began at the same time share their read.
        selected.extend(found.filter(|(hint, _)| !selected.iter().any(|(other, _)| other.capture == hint.capture)));
    }
    Ok(selected)
}

fn openings(incidents: &SynthesisCapture) -> impl Iterator<Item = DiagnosticCaptureRef> {
    incidents.records().iter().filter_map(|row| {
        let TelemetryRecord::Operational(sample) = &row.record else { return None };
        let culprit_core::ObservationBody::DiagnosticRevision(revision) = &sample.body else { return None };
        Some(revision.episode.opened_in().capture_ref())
    })
}

fn near(conn: &JournalRead<'_>, opened: &SynthesisCapture) -> Result<Option<(heads::Hint, FrozenPoint)>> {
    let scope = of_database(&opened.source().target)?;
    let kept = heads::select(conn, &scope)?;
    selection::validate_scope(&kept, &scope)?;
    let nearest =
        nearest_to_machines(opened.source(), kept.iter().enumerate().map(|(index, hint)| (index, &hint.source)));
    let Some(hint) = nearest.and_then(|index| kept.into_iter().nth(index)) else { return Ok(None) };
    let binding = FrozenPoint {
        point: hint.capture.key()?,
        anchor: opened.original().clone(),
        witness: PointWitness::MachinesAtTheBeginning,
    };
    Ok(Some((hint, binding)))
}

/// Whether the read still belongs to the capture that opened the incident.
pub(super) fn belongs(read: &SynthesisCapture, opened: &SynthesisCapture) -> bool {
    nearest_to_machines(opened.source(), [((), read.source())]).is_some()
}
