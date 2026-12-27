//! What the machines below a server had left when an incident began. Core says which captures have that, and which of them is
//! the right one. The collector keeps the last ones of each database, and longer than that the one closest to the beginning
//! of each incident, so an analysis that comes late finds it too.

use super::*;
use culprit_core::{machines_read_at, nearest_to_machines};
use culprit_evidence::original_projection::usable;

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
/// Neither a broken entry nor a broken beginning keeps the queue from saving this read.
pub(super) fn keep_for_incidents(
    tx: &CaptureTx<'_>,
    read: &DiagnosticCaptureRef,
    source: &CollectionDescription,
    scope: &str,
) -> Result<()> {
    let kept = heads::select(tx, scope, read, |hint| listed(hint, scope))?.entries;
    let connection = capture_journal::held_capture(tx, &read.capture.observation_id)?.connection;
    let mut needed = Vec::new();
    for opened in waiting::openings(tx, &connection)? {
        let opened = usable(capture_journal::decode::<CollectionDescription>(&opened))?;
        let Some(opened) = opened.ok().filter(|opened| !asks_for_machines(opened)) else { continue };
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
) -> Result<FrozenPointSelection> {
    let mut selected = FrozenPointSelection::default();
    let mut seen = Vec::new();
    for opened in openings(incidents) {
        if seen.contains(&opened) {
            continue;
        }
        let first = originals.iter().find(|original| *original.original() == opened);
        seen.push(opened);
        let Some(first) = first.filter(|original| !asks_for_machines(original.source())) else { continue };
        let Closest { found, broken } = closest(conn, first)?;
        selected.broken.extend(broken);
        // Incidents that began at the same time share their read.
        let is_new =
            |(hint, _): &(heads::Hint, _)| !selected.hints.iter().any(|(other, _)| other.capture == hint.capture);
        let found = found.filter(is_new);
        selected.hints.extend(found);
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

/// The read of the machines that is closest to the beginning of one incident.
struct Closest {
    found: Option<(heads::Hint, FrozenPoint)>,
    /// The reads of which the queue remembers something that can't be right. One of them can be the closest.
    broken: Vec<RefusedOriginal>,
}

fn closest(conn: &JournalRead<'_>, opened: &SynthesisCapture) -> Result<Closest> {
    let scope = of_database(&opened.source().target)?;
    let heads::Listed { entries: kept, broken } =
        heads::select(conn, &scope, opened.original(), |hint| listed(hint, &scope))?;
    let of_a_read =
        |broken: heads::BrokenHint| RefusedOriginal { machines_at: Some(broken.collected), ..broken.refused };
    let broken = broken.into_iter().map(of_a_read).collect();
    let nearest =
        nearest_to_machines(opened.source(), kept.iter().enumerate().map(|(index, hint)| (index, &hint.source)));
    let Some(hint) = nearest.and_then(|index| kept.into_iter().nth(index)) else {
        return Ok(Closest { found: None, broken });
    };
    let Some(read) = machines_read_at(&hint.source) else { return Ok(Closest { found: None, broken }) };
    let binding = FrozenPoint {
        point: hint.capture.key()?,
        anchor: opened.original().clone(),
        witness: PointWitness::MachinesAtTheBeginning { read },
    };
    Ok(Closest { found: Some((hint, binding)), broken })
}

/// Whether the read still belongs to the capture that opened the incident, and was made when the plan says.
pub(super) fn belongs(read: &SynthesisCapture, opened: &SynthesisCapture, at: &ReadInterval) -> bool {
    machines_read_at(read.source()).as_ref() == Some(at)
        && nearest_to_machines(opened.source(), [((), read.source())]).is_some()
}
