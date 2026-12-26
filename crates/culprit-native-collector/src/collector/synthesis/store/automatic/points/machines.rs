//! What the machines below a server had left when an incident began. Core says which captures have that, and which of them is
//! the right one. The collector keeps the last ones of each database, and longer than that the one closest to the beginning
//! of each incident, so an analysis that comes late finds it too.

use super::*;
use culprit_core::{machines_read_at, nearest_to_machines};

/// Under which key such a capture is kept. `None` for a capture of something else.
pub(super) fn scope(source: &CollectionDescription) -> Result<Option<String>> {
    if asks_for_machines(source) { of_database(&source.target).map(Some) } else { Ok(None) }
}

/// A poll and a read of the machines have only their database in common.
fn of_database(target: &CollectionTarget) -> Result<String> {
    crate::collector::synthesis::synthesis_metadata_key(&("synthesis-machines-v1", target))
}

/// Call this before this read is kept, because it can push another one out. The ones closest to the beginning of an incident
/// stay. A capture that nobody has diagnosed yet can be such a beginning too, or a late diagnosis would come for nothing.
pub(super) fn keep_for_incidents(
    tx: &CaptureTx<'_>,
    read: &DiagnosticCaptureRef,
    source: &CollectionDescription,
    scope: &str,
) -> Result<()> {
    let kept = heads::select(tx, scope)?;
    let connection = capture_journal::held_capture(tx, &read.capture.observation_id)?.connection;
    let mut needed = Vec::new();
    for opened in waiting::openings(tx, &connection)? {
        let opened: CollectionDescription = capture_journal::decode(&opened)?;
        if asks_for_machines(&opened) {
            continue;
        }
        // The new one stays because it's the newest. If it's the closest, no other one has to.
        let reads = kept.iter().map(|hint| (Some(&hint.capture), &hint.source)).chain([(None, source)]);
        let Some(nearest) = nearest_to_machines(&opened, reads).flatten() else { continue };
        let key = nearest.key()?;
        if !needed.contains(&key) {
            needed.push(key);
        }
    }
    heads::keep_for_incidents(tx, scope, &needed)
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
    let Some(read) = machines_read_at(&hint.source) else { return Ok(None) };
    let binding = FrozenPoint {
        point: hint.capture.key()?,
        anchor: opened.original().clone(),
        witness: PointWitness::MachinesAtTheBeginning { read },
    };
    Ok(Some((hint, binding)))
}

/// Whether the read still belongs to the capture that opened the incident, and was made when the plan says.
pub(super) fn belongs(read: &SynthesisCapture, opened: &SynthesisCapture, at: &ReadInterval) -> bool {
    machines_read_at(read.source()).as_ref() == Some(at)
        && nearest_to_machines(opened.source(), [((), read.source())]).is_some()
}
