//! Authenticate staged diagnostic evidence before publishing any original heads.

use super::*;
use culprit_core::evidence::{NativeRange, RangeManifest};
use culprit_model::{error_detail::DeliveryProblem, locate_error, plan::digest};
use culprit_protocol::{
    CollectionTarget, DiagnosisRefusal, DiagnosticAncestryReference, DiagnosticCaptureRef, MAX_DIAGNOSTIC_EPISODES,
    TelemetryStream,
    diagnostic_revision::{RevisionEpisode, RevisionEvidence},
};

use crate::collector::delivery::recovery::{is_lost, is_unusable, load_side_by_side};
use culprit_core::telemetry::ObservationReferences;

/// Validates staged evidence before the authoritative commit can release a native input.
pub(in crate::collector::delivery) async fn validate_staged(
    roster: &culprit_model::Roster,
    store: &dyn RecoveryStore<NativeRange>,
    manifest: &RangeManifest,
) -> Result<Vec<OriginalHistoryPointer>> {
    let SourceObservation::Diagnostics(description) = &manifest.source.observation else {
        return Ok(vec![]);
    };
    let rows = read_rows(store, manifest, None).await?;
    let references = rows.iter().map(|row| &row.record).collect::<ObservationReferences>();
    let checkpoint = validate_checkpoint(&references, description, &manifest.source)?;
    let mut validation = StagedDiagnostics::new(roster, store, manifest, None);
    match Box::pin(validation.authenticate(&references, &checkpoint, description, &rows)).await {
        Err(error) if is_lost(&error) => {}
        checked => return checked,
    }
    // An incident can outlive its first sample here. Refusing every later diagnosis would fill the queue, so what the
    // archive verified with the previous diagnosis of this database counts. Everything new is still checked.
    let accepted = AcceptedIncidents::load(store, &checkpoint.key()?).await?;
    let mut validation = StagedDiagnostics::new(roster, store, manifest, Some(accepted));
    Box::pin(validation.authenticate(&references, &checkpoint, description, &rows)).await
}

/// The incidents of the last diagnosis that this archive accepted for the same database.
#[derive(Default)]
struct AcceptedIncidents(BTreeMap<String, (DiagnosticEpisode, BTreeSet<OriginalDigest>)>);

impl AcceptedIncidents {
    async fn load(store: &dyn RecoveryStore<NativeRange>, controller_key: &str) -> Result<Self> {
        let mut cursor = None;
        loop {
            let page = store.diagnostic_heads(cursor.as_deref(), MAX_HEADS_PAGE).await?;
            if let Some(head) = page.heads.iter().find(|head| head.controller_key == controller_key) {
                return match load_diagnostic_checkpoint(store, head).await {
                    Ok(accepted) => Self::of(accepted.checkpoint.episodes),
                    Err(error) if is_lost(&error) => Ok(Self::default()),
                    Err(error) => Err(error),
                };
            }
            cursor = page.next_cursor;
            if cursor.is_none() {
                return Ok(Self::default());
            }
        }
    }

    fn of(episodes: impl IntoIterator<Item = DiagnosticEpisode>) -> Result<Self> {
        let known = |episode: DiagnosticEpisode| {
            let links = RevisionEvidence::episode_links(&episode)?;
            let references = links.into_iter().filter_map(|link| link.record()).map(DiagnosticEvidenceRef::proof);
            let references = references.collect::<Result<_>>()?;
            Ok((episode.id.clone(), (episode, references)))
        };
        episodes.into_iter().map(known).collect::<Result<_>>().map(Self)
    }

    fn incident(&self, next: &DiagnosticEpisode) -> Option<&DiagnosticEpisode> {
        self.0.get(&next.id).map(|(episode, _)| episode).filter(|episode| episode.check_origin(next).is_ok())
    }

    fn knows(&self, episode: &str, reference: &OriginalDigest) -> bool {
        self.0.get(episode).is_some_and(|(_, references)| references.contains(reference))
    }
}

const MAX_HEADS_PAGE: u32 = 128;

fn validate_checkpoint(
    references: &ObservationReferences,
    description: &DiagnosticCaptureDescription,
    source: &CollectionDescription,
) -> Result<DiagnosticCheckpoint> {
    if !references.coverage(true, Some(source)).complete {
        return Err(locate_error!(invalid(), "delivery.staged_diagnostics.reference_coverage_complete"));
    }
    assemble_checkpoint(references, description)
}

fn assemble_checkpoint(
    references: &ObservationReferences,
    description: &DiagnosticCaptureDescription,
) -> Result<DiagnosticCheckpoint> {
    let checkpoint = references
        .diagnostic_checkpoint()
        .ok_or_else(|| locate_error!(invalid(), "delivery.staged_diagnostics.checkpoint_present"))?;
    if checkpoint.input != description.parent {
        return Err(locate_error!(invalid(), "delivery.staged_diagnostics.checkpoint_parent_matches"));
    }
    Ok(checkpoint)
}

struct StagedDiagnostics<'a> {
    roster: &'a culprit_model::Roster,
    store: &'a dyn RecoveryStore<NativeRange>,
    manifest: &'a RangeManifest,
    manifests: BTreeMap<String, RangeManifest>,
    parent: Option<RangeManifest>,
    authenticated_intents: BTreeSet<OriginalDigest>,
    authenticated_reports: BTreeSet<String>,
    original_sources: BTreeMap<String, DiagnosticOriginalEvidence>,
    shared_references: SharedReferences,
    accepted: Option<AcceptedIncidents>,
}

// A range can be shared by different evidence. Keep one capacity policy and distinguish the failed use.
#[derive(Clone, Copy)]
enum ManifestUse {
    Investigation,
    Report,
    Recovery,
    Reference,
}

impl ManifestUse {
    fn check_capacity(self, cached: usize) -> Result<()> {
        if cached < MAX_DIAGNOSTIC_EPISODES {
            return Ok(());
        }
        let problem = DeliveryProblem::Capacity;
        Err(match self {
            Self::Investigation => {
                locate_error!(problem.error(), "delivery.staged_diagnostics.investigation_manifest_capacity")
            }
            Self::Report => locate_error!(problem.error(), "delivery.staged_diagnostics.report_manifest_capacity"),
            Self::Recovery => locate_error!(problem.error(), "delivery.staged_diagnostics.recovery_manifest_capacity"),
            Self::Reference => {
                locate_error!(problem.error(), "delivery.staged_diagnostics.reference_manifest_capacity")
            }
        })
    }

    fn cached<'a>(self, manifests: &'a BTreeMap<String, RangeManifest>, range_id: &str) -> Result<&'a RangeManifest> {
        manifests.get(range_id).ok_or_else(|| match self {
            Self::Investigation => {
                locate_error!(invalid(), "delivery.staged_diagnostics.investigation_manifest_present")
            }
            Self::Report => locate_error!(invalid(), "delivery.staged_diagnostics.report_manifest_present"),
            Self::Recovery => locate_error!(invalid(), "delivery.staged_diagnostics.recovery_manifest_present"),
            Self::Reference => locate_error!(invalid(), "delivery.staged_diagnostics.reference_manifest_present"),
        })
    }
}

impl<'a> StagedDiagnostics<'a> {
    fn new(
        roster: &'a culprit_model::Roster,
        store: &'a dyn RecoveryStore<NativeRange>,
        manifest: &'a RangeManifest,
        accepted: Option<AcceptedIncidents>,
    ) -> Self {
        Self {
            roster,
            store,
            manifest,
            manifests: BTreeMap::new(),
            parent: None,
            authenticated_intents: BTreeSet::new(),
            authenticated_reports: BTreeSet::new(),
            original_sources: BTreeMap::new(),
            shared_references: BTreeMap::new(),
            accepted,
        }
    }

    async fn authenticate(
        &mut self,
        references: &ObservationReferences,
        checkpoint: &DiagnosticCheckpoint,
        description: &DiagnosticCaptureDescription,
        rows: &[ExportedRecord],
    ) -> Result<Vec<OriginalHistoryPointer>> {
        self.authenticate_investigations(references).await?;
        self.authenticate_episode_reports(references, checkpoint).await?;
        self.authenticate_recovery_proofs(references, checkpoint).await?;
        self.authenticate_exact_references(references, checkpoint, description).await?;
        self.authenticate_parent(description).await?;
        validate_original_history(self.roster, self.store, self.manifest, rows, self.accepted.is_some()).await
    }

    async fn authenticate_investigations(&mut self, references: &ObservationReferences) -> Result<()> {
        let store = self.store;
        let manifest = self.manifest;
        let manifests = &mut self.manifests;
        let authenticated = &mut self.authenticated_intents;
        let shared_references = &mut self.shared_references;
        for revision in &references.diagnostic_revisions {
            let Some(event) = &revision.investigation else { continue };
            authenticate_investigation_intent(store, &manifest.contract, &event.intent, authenticated).await?;
            authorize_shared_owner(shared_references, &event.intent)?;
            let DiagnosticInvestigationOutcome::Captured { capture, .. } = &event.outcome else { continue };
            let range_id = range_id_for(&manifest.contract, &capture.capture)?;
            if !manifests.contains_key(&range_id) {
                ManifestUse::Investigation.check_capacity(manifests.len())?;
                // Focused row results require verified EOF. Typed SourceRead control inputs authenticate a committed
                // capture pointer and its originals; their history bodies remain independently loaded evidence.
                let recovered = load_diagnostic_input(store, &range_id).await?;
                manifests.insert(range_id.clone(), recovered.range().manifest().clone());
            }
            let native = ManifestUse::Investigation.cached(manifests, &range_id)?;
            validate_investigation_result(native, &manifest.source, &event.intent, capture)?;
        }
        Ok(())
    }

    async fn authenticate_episode_reports(
        &mut self,
        references: &ObservationReferences,
        checkpoint: &DiagnosticCheckpoint,
    ) -> Result<()> {
        let store = self.store;
        let manifest = self.manifest;
        let manifests = &mut self.manifests;
        let authenticated = &mut self.authenticated_intents;
        let authenticated_reports = &mut self.authenticated_reports;
        let original_sources = &mut self.original_sources;
        let shared_references = &mut self.shared_references;
        let accepted = self.accepted.as_ref();
        let mut authenticated_signals = BTreeSet::new();
        for episode in
            references.diagnostic_revisions.iter().map(|revision| &revision.episode).chain(&checkpoint.episodes)
        {
            let accepted = accepted.and_then(|accepted| accepted.incident(episode));
            if accepted.is_none()
                && let Some(from) = episode.signal.built_from()
                && authenticated_signals.insert(episode.id.clone())
            {
                let poll = built_from::authenticate(store, &manifest.contract, &episode.signal, &from).await?;
                // This poll opened the incident, so what the poll found out besides is in the incident too.
                if poll.range().manifest().source.diagnostic_scope()? != episode.scope {
                    return Err(locate_error!(invalid(), "delivery.staged_diagnostics.signal_scope_matches"));
                }
            }
            for (stage, capture) in episode.source_reads.iter().filter_map(|stage| Some((stage, stage.result()?))) {
                if accepted.is_some_and(|before| before.source_read_captures().any(|known| known == capture)) {
                    continue;
                }
                let native = culprit_evidence::delivery::recovery::reopen(
                    store,
                    &range_id_for(&manifest.contract, &capture.capture)?,
                )
                .await?;
                if capture_reference(native.manifest())? != *capture {
                    return Err(locate_error!(invalid(), "delivery.staged_diagnostics.source_read_receipt_matches"));
                }
                let intent = native
                    .manifest()
                    .investigation
                    .as_ref()
                    .ok_or_else(|| locate_error!(invalid(), "delivery.staged_diagnostics.source_read_lineage_present"))?
                    .intent_for_source(&native.manifest().source)?;
                match &stage.asked_as {
                    None => validate_source_read_intent(intent, episode)?,
                    Some(asked) => validate_shared_answer(intent, asked)?,
                }
                if !authenticated.contains(&intent.proof()?) {
                    source_reads::authenticate(store, intent).await?;
                }
            }
            let Some(report) = &episode.report else { continue };
            if accepted.is_some_and(|before| before.report.as_ref() == Some(report)) {
                continue;
            }
            let range_id = range_id_for(&manifest.contract, &report.evidence().capture)?;
            if !manifests.contains_key(&range_id) {
                ManifestUse::Report.check_capacity(manifests.len())?;
                manifests.insert(range_id.clone(), store.load(&range_id).await?);
            }
            let native = ManifestUse::Report.cached(manifests, &range_id)?;
            let report_key = digest(&serde_json::to_vec(&(&episode.id, report)).map_err(|_| {
                locate_error!(invalid(), "delivery.staged_diagnostics.report_cache_key_input_serializable")
            })?);
            if authenticated_reports.insert(report_key) {
                authenticate_report_participants(store, native, episode, original_sources).await?;
            }
            if matches!(native.source.target, CollectionTarget::Shared(_))
                && !matches!(report, DiagnosticReport::OriginalObservation { .. })
            {
                let intent = authenticate_owned_report(store, native, episode, authenticated).await?;
                authorize_shared_owner(shared_references, intent)?;
                shared_references.entry(episode.id.clone()).or_default().insert(report.evidence().proof()?);
            }
        }
        Ok(())
    }

    async fn authenticate_recovery_proofs(
        &mut self,
        references: &ObservationReferences,
        checkpoint: &DiagnosticCheckpoint,
    ) -> Result<()> {
        let store = self.store;
        let manifest = self.manifest;
        let manifests = &mut self.manifests;
        let original_sources = &mut self.original_sources;
        let accepted = self.accepted.as_ref();
        let mut activity = BTreeMap::<String, Vec<(&DiagnosticEpisode, &DiagnosticRecoveryProof)>>::new();
        for episode in
            references.diagnostic_revisions.iter().map(|revision| &revision.episode).chain(&checkpoint.episodes)
        {
            let Some(proof) = &episode.recovery else {
                continue;
            };
            if accepted
                .and_then(|accepted| accepted.incident(episode))
                .is_some_and(|before| before.recovery.as_ref() == Some(proof))
            {
                continue;
            }
            let key = range_id_for(&manifest.contract, &proof.capture().capture)?;
            if !manifests.contains_key(&key) {
                ManifestUse::Recovery.check_capacity(manifests.len())?;
                manifests.insert(key.clone(), store.load(&key).await?);
            }
            let capture = ManifestUse::Recovery.cached(manifests, &key)?;
            if capture_reference(capture)? != *proof.capture() {
                return Err(locate_error!(invalid(), "delivery.staged_diagnostics.recovery_receipt_matches"));
            }
            let intent = native_intent(capture)?;
            let is_new_process = proof.is_by_new_process();
            let goes_on = matches!(proof, DiagnosticRecoveryProof::GoesOnAtTheServer { .. });
            if matches!(episode.signal, DiagnosticSignal::OriginalObservation { .. })
                && episode.signal.heavy_statement().is_none()
                && !is_new_process
                && !goes_on
            {
                let shown = if let Some(before) = proof.compared_with() {
                    let [before, original] = neighbours(store, capture, before, original_sources).await?;
                    original.compared_recovery_proof(episode, before)?
                } else {
                    original_source_evidence(store, capture, original_sources).await?.recovery_proof(episode)
                };
                if intent.is_some_and(|intent| intent.shared_owner.is_some()) || shown.as_ref() != Some(proof) {
                    return Err(locate_error!(
                        invalid(),
                        "delivery.staged_diagnostics.original_recovery_proof_matches"
                    ));
                }
                continue;
            }
            if !episode.matches_recovery_header(proof, &capture.source, proof.capture(), intent) {
                return Err(locate_error!(invalid(), "delivery.staged_diagnostics.recovery_proof_matches_source"));
            }
            // The header is the whole proof of these.
            if is_new_process
                || goes_on
                || matches!(
                    proof,
                    DiagnosticRecoveryProof::QuietHours { .. } | DiagnosticRecoveryProof::HistoryReplaced { .. }
                )
            {
                continue;
            }
            // A poll asks nothing. A later read says only something about the requests that its question names.
            let has_its_question = match intent {
                None => capture.source.is_poll(),
                Some(intent) => !capture.source.is_poll() && episode.is_asked_about_by(&intent.focus),
            };
            if !matches!(proof, DiagnosticRecoveryProof::CompleteScope { .. }) || !has_its_question {
                return Err(locate_error!(invalid(), "delivery.staged_diagnostics.recovery_proof_is_complete_scope"));
            }
            activity.entry(key).or_default().push((episode, proof));
        }
        // A single complete roster can close many episodes. Authenticate and release one at a time.
        for (key, claims) in activity {
            let capture = ManifestUse::Recovery.cached(manifests, &key)?;
            let recovered = reopen_recovery(store, capture).await?;
            let rows = input_rows(&recovered)?;
            if !capture.source.is_poll() {
                if claims.into_iter().any(|(episode, _)| !episode.is_absent_from(rows.iter().map(|(row, _)| row))) {
                    return Err(locate_error!(invalid(), "delivery.staged_diagnostics.later_read_excludes_trouble"));
                }
                continue;
            }
            let frame = ActivityFrameEvidence::new(&capture.source, &activity_rows(&rows)?, true)?;
            if claims.into_iter().any(|(episode, proof)| !episode.matches_activity_roster(proof, &frame)) {
                return Err(locate_error!(invalid(), "delivery.staged_diagnostics.activity_recovery_matches_roster"));
            }
        }
        Ok(())
    }

    async fn authenticate_exact_references(
        &mut self,
        references: &ObservationReferences,
        checkpoint: &DiagnosticCheckpoint,
        description: &DiagnosticCaptureDescription,
    ) -> Result<()> {
        let manifest = self.manifest;
        let mut rows = exact_references(references, checkpoint)?;
        if let Some(accepted) = &self.accepted {
            rows.retain(|proof, row| !row.episodes.iter().all(|episode| accepted.knows(episode, proof)));
        }
        let range_id = |capture| range_id_for(&manifest.contract, capture);
        let ranges = rows.values().map(|row| range_id(&row.reference.capture)).collect::<Result<BTreeSet<_>>>()?;
        self.load_side_by_side(ranges, range_id(&description.parent.capture)?).await?;
        let (manifests, shared_references) = (&self.manifests, &self.shared_references);
        for (proof, ReferencedRow { reference, episodes, links }) in rows {
            let referenced = ManifestUse::Reference.cached(manifests, &range_id(&reference.capture)?)?;
            validate_reference_target(
                &referenced.source.target,
                &manifest.source.target,
                &episodes,
                shared_references,
                &proof,
            )?;
            verify_reference(referenced, reference)?;
            if !links.iter().all(|(episode, link)| episode.accepts_link(link, &referenced.source)) {
                return Err(locate_error!(invalid(), "delivery.staged_diagnostics.reference_belongs_to_incident"));
            }
        }
        Ok(())
    }

    /// The archive's next commit waits for this diagnosis, and it can refer to many captures.
    async fn load_side_by_side(&mut self, ranges: BTreeSet<String>, parent: String) -> Result<()> {
        let missing = ranges.iter().filter(|range| !self.manifests.contains_key(*range)).cloned().collect::<Vec<_>>();
        if let Some(others) = missing.len().checked_sub(1) {
            ManifestUse::Reference.check_capacity(self.manifests.len() + others)?;
        }
        let parent_apart = (!ranges.contains(&parent)).then_some(&parent);
        let mut loaded = load_side_by_side(self.store, missing.iter().chain(parent_apart)).await.into_iter();
        for range in missing {
            let Some(manifest) = loaded.next() else { break };
            self.manifests.insert(range, manifest?);
        }
        self.parent = match loaded.next() {
            Some(apart) => Some(apart?),
            None => self.manifests.get(&parent).cloned(),
        };
        Ok(())
    }

    async fn authenticate_parent(&mut self, description: &DiagnosticCaptureDescription) -> Result<()> {
        let store = self.store;
        let manifest = self.manifest;
        let authenticated = &mut self.authenticated_intents;
        // The capture digest is an attestation from preparation, not independently recovered raw manifest.json bytes.
        let parent = self
            .parent
            .as_ref()
            .ok_or_else(|| locate_error!(invalid(), "delivery.staged_diagnostics.parent_manifest_present"))?;
        if capture_reference(parent)? != description.parent {
            return Err(locate_error!(invalid(), "delivery.staged_diagnostics.parent_receipt_matches"));
        }
        if parent.source.target != manifest.source.target {
            let intent = native_intent(parent)?
                .ok_or_else(|| locate_error!(invalid(), "delivery.staged_diagnostics.foreign_parent_intent_present"))?;
            validate_foreign_parent_intent(intent, &manifest.source)?;
            // This diagnosis says that it didn't find what the read was about, so it draws nothing from the read.
            if description.refusals.iter().any(DiagnosisRefusal::leaves_question_unproven) {
                return Ok(());
            }
            let recovered = load_diagnostic_input(store, &parent.range_id).await?;
            if recovered.range().manifest_digest() != parent.digest()? {
                return Err(locate_error!(invalid(), "delivery.staged_diagnostics.parent_manifest_digest_matches"));
            }
            authenticate_investigation_intent(store, &parent.contract, intent, authenticated).await?;
        }
        Ok(())
    }
}

async fn validate_original_history(
    roster: &culprit_model::Roster,
    store: &dyn RecoveryStore<NativeRange>,
    manifest: &RangeManifest,
    rows: &[ExportedRecord],
    history_missing: bool,
) -> Result<Vec<OriginalHistoryPointer>> {
    let owner = roster.require(&manifest.source.target.engine())?;
    let mut original_heads = Vec::new();
    let mut current_originals = BTreeMap::new();
    let mut ordinal = 0;
    for row in rows {
        if row.record.stream() != TelemetryStream::OperationalSamples {
            continue;
        }
        if let Some(pointer) = OriginalHistoryPointer::from_record(manifest, row, ordinal, owner)? {
            let current = current_original_revision(&row.record)?;
            if current_originals.insert(pointer.group_key.clone(), current).is_some() {
                return Err(locate_error!(invalid(), "delivery.staged_diagnostics.current_original_group_unique"));
            }
            original_heads.push(pointer);
        }
        ordinal += 1;
    }
    if !original_heads.is_empty() {
        let keys = current_originals.keys().cloned().collect::<Vec<_>>();
        let lookup = store.diagnostic_original_groups(&keys).await?;
        lookup.validate_for(&keys)?;
        if !history_missing && !lookup.lost().is_empty() {
            return Err(locate_error!(invalid(), "delivery.staged_diagnostics.prior_original_pointer_present"));
        }
        for pointers in lookup.captures()? {
            let prior = match Box::pin(authenticate_original_capture(store, &pointers)).await {
                // Nothing is left to compare with. The new record takes the place of the lost one.
                Err(error) if history_missing && is_unusable(&error) => continue,
                prior => prior?,
            };
            for pointer in pointers {
                let before = prior_original_episode(&prior.record(&pointer.reference)?.record)?;
                let current = current_original_for_prior_group(&current_originals, &pointer.group_key)?;
                let is_new = current.previous_revision.is_none();
                if !is_new || !current.episode.history().takes_over_from(before.history(), history_missing) {
                    validate_original_transition(before, current)?;
                }
            }
        }
        for (key, pointer) in lookup.entries() {
            if pointer.is_none() {
                validate_original_without_baseline(&current_originals, key)?;
            }
        }
    }
    Ok(original_heads)
}

fn current_original_revision(record: &TelemetryRecord) -> Result<&DiagnosticRevision> {
    original_revision(record)
        .ok_or_else(|| locate_error!(invalid(), "delivery.staged_diagnostics.current_original_revision_present"))
}

fn prior_original_episode(record: &TelemetryRecord) -> Result<&DiagnosticEpisode> {
    original_revision(record)
        .map(|revision| &revision.episode)
        .ok_or_else(|| locate_error!(invalid(), "delivery.staged_diagnostics.prior_original_revision_present"))
}

fn current_original_for_prior_group<'a>(
    current: &BTreeMap<String, &'a DiagnosticRevision>,
    key: &str,
) -> Result<&'a DiagnosticRevision> {
    current
        .get(key)
        .copied()
        .ok_or_else(|| locate_error!(invalid(), "delivery.staged_diagnostics.current_original_for_prior_group_present"))
}

fn validate_original_without_baseline(current: &BTreeMap<String, &DiagnosticRevision>, key: &str) -> Result<()> {
    let revision = current.get(key).ok_or_else(|| {
        locate_error!(invalid(), "delivery.staged_diagnostics.current_original_for_missing_group_present")
    })?;
    if revision.previous_revision.is_some() {
        return Err(locate_error!(
            invalid(),
            "delivery.staged_diagnostics.original_without_baseline_has_no_previous_revision"
        ));
    }
    Ok(())
}

async fn reopen_recovery(
    store: &dyn RecoveryRead<NativeRange>,
    capture: &RangeManifest,
) -> Result<RecoveredDiagnosticInput> {
    let recovered = load_diagnostic_input(store, &capture.range_id).await?;
    if recovered.range().manifest_digest() != capture.digest()? {
        return Err(locate_error!(invalid(), "delivery.staged_diagnostics.recovery_manifest_digest_matches"));
    }
    Ok(recovered)
}

/// Keep the owners of each exact row, including unchanged checkpoint episodes.
/// An authorization for one shared owner cannot authorize the other consumers.
struct ReferencedRow<'a> {
    reference: &'a DiagnosticEvidenceRef,
    episodes: BTreeSet<&'a str>,
    /// Everything that the row is in these incidents.
    links: Vec<(&'a DiagnosticEpisode, DiagnosticAncestryReference<'a>)>,
}

fn exact_references<'a>(
    references: &'a ObservationReferences,
    checkpoint: &'a DiagnosticCheckpoint,
) -> Result<BTreeMap<OriginalDigest, ReferencedRow<'a>>> {
    let mut rows = BTreeMap::new();
    let mut include = |episode: &'a DiagnosticEpisode, links: Vec<DiagnosticAncestryReference<'a>>| -> Result<()> {
        for link in links {
            let Some(reference) = link.record() else { continue };
            let row = rows.entry(reference.proof()?).or_insert_with(|| ReferencedRow {
                reference,
                episodes: BTreeSet::new(),
                links: Vec::new(),
            });
            row.episodes.insert(episode.id.as_str());
            row.links.push((episode, link));
        }
        Ok(())
    };
    for revision in &references.diagnostic_revisions {
        include(&revision.episode, revision.referenced_evidence()?)?;
    }
    for episode in &checkpoint.episodes {
        include(episode, RevisionEvidence::episode_links(episode)?)?;
    }
    Ok(rows)
}

fn validate_reference_target(
    referenced: &CollectionTarget,
    target: &CollectionTarget,
    episodes: &BTreeSet<&str>,
    shared_references: &SharedReferences,
    proof: &OriginalDigest,
) -> Result<()> {
    if referenced.telemetry_id()? != target.telemetry_id()?
        && !episodes
            .iter()
            .all(|episode| shared_references.get(*episode).is_some_and(|allowed| allowed.contains(proof)))
    {
        return Err(locate_error!(invalid(), "delivery.staged_diagnostics.reference_target_authorized"));
    }
    Ok(())
}

fn validate_investigation_result(
    native: &RangeManifest,
    source: &CollectionDescription,
    intent: &DiagnosticInvestigationIntent,
    capture: &DiagnosticCaptureRef,
) -> Result<()> {
    if capture_reference(native)? != *capture {
        return Err(locate_error!(invalid(), "delivery.staged_diagnostics.investigation_receipt_matches"));
    }
    if intent.focus.target().telemetry_id()? != source.target.telemetry_id()? {
        return Err(locate_error!(invalid(), "delivery.staged_diagnostics.investigation_target_matches"));
    }
    if !intent.matches_result_source(&native.source) {
        return Err(locate_error!(invalid(), "delivery.staged_diagnostics.investigation_result_source_matches"));
    }
    if !native.source.observation.covers_request() {
        return Err(locate_error!(invalid(), "delivery.staged_diagnostics.investigation_covers_request"));
    }
    if native.investigation.as_ref().is_none_or(|owner| !owner.matches_intent(&intent.focus, intent)) {
        return Err(locate_error!(invalid(), "delivery.staged_diagnostics.investigation_lineage_matches"));
    }
    Ok(())
}

fn validate_source_read_intent(intent: &DiagnosticInvestigationIntent, episode: &DiagnosticEpisode) -> Result<()> {
    if !intent.matches_episode(episode) {
        return Err(locate_error!(invalid(), "delivery.staged_diagnostics.source_read_intent_matches_episode"));
    }
    if !matches!(intent.focus, DiagnosticFocus::SourceRead { .. }) {
        return Err(locate_error!(invalid(), "delivery.staged_diagnostics.source_read_intent_focus"));
    }
    Ok(())
}

/// The answer belongs to the question of another incident.
fn validate_shared_answer(intent: &DiagnosticInvestigationIntent, asked: &SourceReadFocus) -> Result<()> {
    if !matches!(&intent.focus, DiagnosticFocus::SourceRead { focus } if **focus == *asked) {
        return Err(locate_error!(invalid(), "delivery.staged_diagnostics.shared_answer_matches_question"));
    }
    Ok(())
}

fn validate_foreign_parent_intent(
    intent: &DiagnosticInvestigationIntent,
    source: &CollectionDescription,
) -> Result<()> {
    if intent.focus.target().telemetry_id()? != source.target.telemetry_id()? {
        return Err(locate_error!(invalid(), "delivery.staged_diagnostics.foreign_parent_namespace_matches"));
    }
    if intent.shared_owner.is_none() && intent.native_execution().is_none() {
        return Err(locate_error!(invalid(), "delivery.staged_diagnostics.foreign_parent_execution_matches"));
    }
    Ok(())
}

fn validate_original_transition(before: &DiagnosticEpisode, current: &DiagnosticRevision) -> Result<()> {
    use culprit_protocol::diagnostic_revision::TransitionViolation;
    current.check_predecessor(Some(before)).map_err(|violation| match violation {
        TransitionViolation::PreviousRevision => {
            locate_error!(invalid(), "delivery.staged_diagnostics.original_previous_revision_matches")
        }
        TransitionViolation::EpisodeId => {
            locate_error!(invalid(), "delivery.staged_diagnostics.original_episode_id_matches")
        }
        TransitionViolation::FirstObservation => {
            locate_error!(invalid(), "delivery.staged_diagnostics.original_first_reference_matches")
        }
        TransitionViolation::Scope => locate_error!(invalid(), "delivery.staged_diagnostics.original_scope_matches"),
        TransitionViolation::Signal => locate_error!(invalid(), "delivery.staged_diagnostics.original_signal_matches"),
        TransitionViolation::FirstSeen => {
            locate_error!(invalid(), "delivery.staged_diagnostics.original_first_seen_matches")
        }
        TransitionViolation::LastSeen => {
            locate_error!(invalid(), "delivery.staged_diagnostics.original_last_seen_advances")
        }
        TransitionViolation::Recovery => {
            locate_error!(invalid(), "delivery.staged_diagnostics.original_recovery_preserved")
        }
        TransitionViolation::WholeHour => {
            locate_error!(invalid(), "delivery.staged_diagnostics.original_whole_hour_stays")
        }
        TransitionViolation::Recurrence => {
            locate_error!(invalid(), "delivery.staged_diagnostics.original_recurrence_goes_on")
        }
        TransitionViolation::QueryHistory => {
            locate_error!(invalid(), "delivery.staged_diagnostics.original_query_history_kept")
        }
        TransitionViolation::CountedAround => {
            locate_error!(invalid(), "delivery.staged_diagnostics.original_counters_around_kept")
        }
        TransitionViolation::SourceRead => {
            locate_error!(invalid(), "delivery.staged_diagnostics.original_source_read_transition_valid")
        }
        TransitionViolation::KeptAnswer => {
            locate_error!(invalid(), "delivery.staged_diagnostics.original_answers_kept")
        }
        TransitionViolation::GoesOnIn => {
            locate_error!(invalid(), "delivery.staged_diagnostics.original_other_case_kept")
        }
        TransitionViolation::Told => locate_error!(invalid(), "delivery.staged_diagnostics.original_told_as_before"),
        TransitionViolation::Queue => {
            locate_error!(invalid(), "delivery.staged_diagnostics.original_queue_goes_on")
        }
        TransitionViolation::EarlierIncident => {
            locate_error!(invalid(), "delivery.staged_diagnostics.original_earlier_incident_kept")
        }
        TransitionViolation::HiddenRun => {
            locate_error!(invalid(), "delivery.staged_diagnostics.original_hidden_run_kept")
        }
        TransitionViolation::RecordedRun => {
            locate_error!(invalid(), "delivery.staged_diagnostics.original_recorded_run_kept")
        }
        TransitionViolation::Investigation => {
            locate_error!(invalid(), "delivery.staged_diagnostics.original_investigation_matches")
        }
    })
}

#[cfg(test)]
mod tests;
