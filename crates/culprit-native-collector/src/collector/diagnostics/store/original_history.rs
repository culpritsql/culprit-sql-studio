//! Native-group hints and selected reconciliation reuse the current journal and immutable artifact reader.

use super::*;
use crate::collector::outbox::is_missing;
use culprit_core::telemetry::original_revision;
use culprit_model::locate_error;
use culprit_model::{
    CaptureIdentity,
    error_detail::{DeliveryProblem, OutboxProblem},
};
use culprit_protocol::{DiagnosticCaptureRef, DiagnosticEvidenceRef, TelemetryStream};

impl CaptureStore {
    pub(super) fn original_history_witness(&self) -> Result<crate::collector::outbox::OriginalHistoryWitness> {
        self.journal.with_conn(capture_journal::retention::original_history)
    }

    pub(super) fn original_group_references(
        &mut self,
        keys: &[String],
    ) -> Result<BTreeMap<String, Option<DiagnosticEvidenceRef>>> {
        Ok(self.original_history_selection(keys, None)?.references)
    }

    #[cfg(feature = "test-support")]
    pub(super) fn original_group_references_with_read_count(
        &mut self,
        keys: &[String],
    ) -> Result<(BTreeMap<String, Option<DiagnosticEvidenceRef>>, usize)> {
        super::input::count_reference_body_reads(|| self.original_group_references(keys))
    }

    pub(super) fn original_history_episodes(
        &mut self,
        source: &CollectionDescription,
        parent: &DiagnosticCaptureRef,
        rows: &[DiagnosticInputRow],
        reconciled: Option<&BTreeMap<String, Option<DiagnosticEvidenceRef>>>,
    ) -> Result<Vec<DiagnosticEpisode>> {
        let Some(reconciled) = reconciled else { return Ok(vec![]) };
        let keys = original_keys(source, parent, rows)?;
        Ok(self.original_history_selection(&keys, Some(reconciled))?.episodes)
    }

    fn original_history_selection(
        &mut self,
        keys: &[String],
        archived: Option<&BTreeMap<String, Option<DiagnosticEvidenceRef>>>,
    ) -> Result<OriginalHistorySelection> {
        culprit_evidence::delivery::originals::validate_original_group_keys(keys)?;
        let own = keys.iter().collect::<BTreeSet<_>>();
        if archived.is_some_and(|entries| entries.keys().any(|key| !own.contains(key))) {
            return Err(locate_error!(integrity()));
        }
        let mut captures = BTreeMap::<String, OriginalCaptureRequests>::new();
        for key in keys {
            let hint = self.journal.with_conn(|conn| stored::original_group(conn, key))?;
            if let Some((capture, ordinal)) = hint {
                captures.entry(capture).or_default().local.push((key.clone(), ordinal));
            }
            if let Some(reference) = archived.and_then(|entries| entries.get(key)).and_then(Option::as_ref) {
                captures
                    .entry(reference.capture.observation_id.clone())
                    .or_default()
                    .archived
                    .push((key.clone(), reference.clone()));
            }
        }
        let mut selected = BTreeMap::<String, (DiagnosticEvidenceRef, DiagnosticEpisode)>::new();
        let mut lost = BTreeSet::new();
        for (capture, requested) in captures {
            // Native local hints still require the complete sealed local artifact, exactly as before. Archived
            // candidates use the existing authenticated restored-body path. Neither body survives this iteration.
            let original = if requested.local.is_empty() {
                self.diagnostic_reference_rows(&capture)
            } else {
                self.canonical_diagnostic_reference_rows(&capture)
            };
            let original = match original {
                Err(error) if is_missing(&error) => {
                    lost.extend(requested.local.into_iter().map(|(key, _)| key));
                    lost.extend(requested.archived.into_iter().map(|(key, _)| key));
                    continue;
                }
                original => original?,
            };
            if original.source.source != DIAGNOSTICS_SOURCE {
                return Err(locate_error!(integrity()));
            }
            for (key, ordinal) in requested.local {
                let row = original
                    .rows
                    .iter()
                    .find(|row| {
                        row.reference.stream == TelemetryStream::OperationalSamples
                            && row.reference.row_ordinal == ordinal
                    })
                    .ok_or_else(|| locate_error!(integrity()))?;
                select_original(&mut selected, &key, &row.reference, &row.row)?;
            }
            for (key, reference) in requested.archived {
                if original.parent != reference.capture_ref() {
                    return Err(locate_error!(integrity()));
                }
                let row = original
                    .rows
                    .iter()
                    .find(|row| row.reference == reference)
                    .ok_or_else(|| locate_error!(integrity()))?;
                select_original(&mut selected, &key, &reference, &row.row)?;
            }
        }
        // A group that the caller doesn't list has lost its history in the archive. It isn't a new one, and neither is
        // one whose capture is in quarantine here.
        let references = keys
            .iter()
            .filter(|key| !lost.contains(*key))
            .filter(|key| selected.contains_key(*key) || archived.is_none_or(|entries| entries.contains_key(*key)))
            .map(|key| (key.clone(), selected.get(key).map(|(reference, _)| reference.clone())))
            .collect();
        let episodes = selected.into_values().map(|(_, episode)| episode).collect();
        Ok(OriginalHistorySelection { references, episodes })
    }

    /// Only a change to these groups counts. The archive takes over groups of other databases all the time, and one of
    /// them must not send this input back to the start.
    fn history_moved(
        &self,
        reconciled: &BTreeMap<String, Option<DiagnosticEvidenceRef>>,
        witness: &crate::collector::outbox::OriginalHistoryWitness,
    ) -> Result<bool> {
        let absence_holds = witness.still_proves_absence(&self.original_history_witness()?);
        self.journal.with_conn(|conn| {
            for (key, reference) in reconciled {
                let moved = match reference {
                    None => !absence_holds,
                    // The archive took the local body over, and nothing restored it here.
                    Some(reference) => {
                        stored::original_group(conn, key)?.is_none()
                            && !stored::is_restored(conn, &reference.capture.observation_id)?
                    }
                };
                if moved {
                    return Ok(true);
                }
            }
            Ok(false)
        })
    }

    pub(super) fn complete_original_history(
        &mut self,
        observation: &str,
        mut reconciled: BTreeMap<String, Option<DiagnosticEvidenceRef>>,
        witness: crate::collector::outbox::OriginalHistoryWitness,
    ) -> Result<HistoryStep<DiagnosticInput>> {
        // This whole method runs under the same serialized Files owner. No archive acknowledgement or
        // newly committed group can interleave between this check, refreshing hints and the transaction.
        if self.history_moved(&reconciled, &witness)? {
            let moved = locate_error!(DeliveryProblem::Conflict.error(), "diagnostic.history.witness");
            return Ok(HistoryStep::Stale(moved));
        }
        let mut input = self.diagnostic_input_base(observation, DIAGNOSTIC_CONTROLLER_VERSION)?;
        let keys = original_keys(&input.source, &input.parent, &input.rows)?;
        let OriginalHistorySelection { references, episodes: historical } =
            self.original_history_selection(&keys, Some(&reconciled))?;
        reconciled = references;
        let open = input.checkpoint.iter().flat_map(|checkpoint| &checkpoint.episodes);
        let open = open.map(|episode| episode.id.as_str()).collect::<BTreeSet<_>>();
        let mut closed = Vec::new();
        for episode in historical {
            if open.contains(episode.id.as_str()) {
                continue;
            }
            // The checkpoint that owes this incident an answer is lost, so the incident can't go on from here.
            if episode.goes_on() {
                reconciled.remove(&episode.original_group_key()?.ok_or_else(|| locate_error!(integrity()))?);
            } else {
                closed.push(episode);
            }
        }
        input.original_history = Some(reconciled.clone());
        input.historical_episodes = closed;
        let json = encode(&reconciled)?;
        if json.len() > MAX_RESTORED_INPUT_BYTES {
            return Err(locate_error!(problem(OutboxProblem::Capacity)));
        }
        let previous = self.journal.with_conn(|conn| stored::original_history(conn, observation))?;
        if let Some(previous) = previous {
            if previous != json {
                let moved = locate_error!(DeliveryProblem::Conflict.error(), "diagnostic.history.attached");
                return Ok(HistoryStep::Stale(moved));
            }
            return Ok(HistoryStep::Saved(input));
        }
        self.journal.with_accounted_tx(|tx| {
            stored::attach_history(tx, observation, &json)?;
            for reference in reconciled.values().flatten() {
                hold(tx, observation, &reference.capture.observation_id)?;
            }
            Ok(())
        })?;
        Ok(HistoryStep::Saved(input))
    }
}

/// Until this input is analyzed, no archive or eviction clears the capture. Its diagnosis takes the hold over.
pub(super) fn hold(tx: &CaptureTx<'_>, input: &str, capture: &str) -> Result<()> {
    super::journal::pin(tx, &stored::history_owner(input), capture)
}

/// This owner retains only the selected references/episodes, never a map of full original capture bodies.
struct OriginalHistorySelection {
    references: BTreeMap<String, Option<DiagnosticEvidenceRef>>,
    episodes: Vec<DiagnosticEpisode>,
}
#[derive(Default)]
struct OriginalCaptureRequests {
    local: Vec<(String, u32)>,
    archived: Vec<(String, DiagnosticEvidenceRef)>,
}
pub(super) fn select_original(
    selected: &mut BTreeMap<String, (DiagnosticEvidenceRef, DiagnosticEpisode)>,
    key: &str,
    reference: &DiagnosticEvidenceRef,
    row: &ExportedRecord,
) -> Result<()> {
    let revision = original_revision(&row.record).ok_or_else(|| locate_error!(integrity()))?;
    let episode = &revision.episode;
    if revision.controller_version != DIAGNOSTIC_CONTROLLER_VERSION
        || episode.original_group_key()?.as_deref() != Some(key)
    {
        return Err(locate_error!(integrity()));
    }
    if let Some((_, before)) = selected.get(key) {
        use culprit_protocol::diagnostic_revision::RevisionEpisode;
        // The archive can still name the incident of an earlier time, while the queue already has the next one.
        if let Some(is_later) = episode.history().happened_after(before.history()) {
            if is_later {
                selected.insert(key.to_owned(), (reference.clone(), episode.clone()));
            }
            return Ok(());
        }
        before.history().check_origin(episode.history()).map_err(|_| locate_error!(integrity()))?;
        let now = episode.revision;
        let previous = before.revision;
        if now == previous && episode != before {
            return Err(locate_error!(integrity()));
        }
        if now <= previous {
            return Ok(());
        }
    }
    selected.insert(key.to_owned(), (reference.clone(), episode.clone()));
    Ok(())
}

pub(crate) fn original_keys(
    source: &CollectionDescription,
    parent: &DiagnosticCaptureRef,
    rows: &[DiagnosticInputRow],
) -> Result<Vec<String>> {
    let rows = rows
        .iter()
        .map(|row| DiagnosticOriginalRow { reference: &row.reference, record: &row.row.record })
        .collect::<Vec<_>>();
    DiagnosticOriginalEvidence::new(source, parent, &rows)?.group_keys()
}

pub(super) fn record_original_groups(
    tx: &CaptureTx<'_>,
    capture: &CaptureIdentity,
    revisions: &[DiagnosticRevision],
) -> Result<()> {
    let mut changed = false;
    for (ordinal, revision) in revisions.iter().enumerate() {
        let Some(key) = revision.episode.original_group_key()? else { continue };
        stored::replace_original_group(tx, capture, &key, ordinal)?;
        changed = true;
    }
    if changed {
        capture_journal::retention::advance_original_history(tx)?;
    }
    Ok(())
}
