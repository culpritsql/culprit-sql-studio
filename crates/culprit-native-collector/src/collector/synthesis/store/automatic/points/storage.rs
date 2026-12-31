//! The statements of a server whose files were slow. The files are read once for the whole server, and the statements for each
//! database on its own, so all that they have in common is the server that counted both.

use super::*;
use culprit_core::retained_synthesis::collected_evidence::{counted_before, has_slow_files};
use culprit_evidence::original_projection::statements::CompanionSelection;

/// Under which key an analysis of the server finds this capture. `None` for a capture of something else.
pub(in crate::collector::synthesis::store::automatic) fn server(
    source: &CollectionDescription,
) -> Result<Option<String>> {
    let is_statement =
        matches!(dataset(source), Some(SnapshotDataset::StatementCounters | SnapshotDataset::StatementDefinitions));
    if is_statement && native(source).is_some() { counted_by(&source.partition) } else { Ok(None) }
}

/// The epoch of a partition isn't part of it, because an engine can have one for each database. Whether both counted in the
/// same time is up to the check, which knows since when the files were counted.
fn counted_by(partition: &SourcePartition) -> Result<Option<String>> {
    let SourcePartition::InstanceLocal { member: Some(server), .. } = partition else { return Ok(None) };
    crate::collector::synthesis::synthesis_metadata_key(&("synthesis-native-server-v1", server)).map(Some)
}

/// The newest numbers of each database on this server, with the texts that belong to them. Nobody asks for them if the files
/// weren't slow. If there are none, the analysis itself says that it can name nobody.
pub(in crate::collector::synthesis::store::automatic) fn select(
    conn: &JournalRead<'_>,
    files: &SynthesisCapture,
) -> Result<FrozenPointSelection> {
    let mut selected = FrozenPointSelection::default();
    let Some(key) = counted_by(&files.source().partition)? else { return Ok(selected) };
    let kept = heads::of_server(conn, &key, files.original(), |hint| {
        let is_right = server(&hint.source)?.as_ref() == Some(&key) && family(&hint.source)? == hint.family;
        if is_right { Ok(hint) } else { Err(locate_error!(integrity())) }
    })?;
    let has_some = !kept.entries.is_empty() || !kept.broken.is_empty();
    if !has_some || !has_slow_files(files.source(), || files.verified_original()) {
        return Ok(selected);
    }
    selected.broken.extend(kept.broken.into_iter().map(|broken| broken.refused));
    let mut databases = BTreeMap::<String, Vec<heads::Hint>>::new();
    for hint in kept.entries {
        databases.entry(hint.source.target.telemetry_id()?).or_default().push(hint);
    }
    for of_database in databases.into_values() {
        // The newest comes first.
        let mut counters = None;
        for (index, hint) in of_database.iter().enumerate() {
            if counted_before(&hint.source, files.source())? {
                counters = Some(index);
                break;
            }
        }
        let Some(counters) = counters else { continue };
        let context = native(&of_database[counters].source).ok_or_else(|| locate_error!(integrity()))?;
        let mut definitions = CompanionSelection::definitions(&context)?;
        for (index, hint) in of_database.iter().enumerate().filter(|(_, hint)| !is_statement_counter(&hint.source)) {
            let of_these = native(&hint.source).ok_or_else(|| locate_error!(integrity()))?;
            definitions.offer(index, &of_these)?;
        }
        // Without them, the numbers can still have the texts that sessions showed.
        let definitions = definitions.selected();
        for (index, hint) in of_database.into_iter().enumerate() {
            if index == counters || Some(index) == definitions {
                let binding = FrozenPoint {
                    point: hint.capture.key()?,
                    anchor: files.original().clone(),
                    witness: PointWitness::StatementsOfTheServer,
                };
                selected.hints.push((hint, binding));
            }
        }
    }
    Ok(selected)
}

/// Whether this capture still has statements of the server whose files the other one read.
pub(super) fn belongs(statements: &CollectionDescription, files: &SynthesisCapture) -> Result<bool> {
    let server = server(statements)?;
    Ok(server.is_some() && server == counted_by(&files.source().partition)?)
}
