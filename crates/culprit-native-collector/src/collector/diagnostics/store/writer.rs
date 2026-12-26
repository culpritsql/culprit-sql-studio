use super::*;
use crate::collector::seen_waits;
use culprit_model::locate_error;
use culprit_model::{
    CaptureIdentity,
    error_detail::{DeliveryProblem, OutboxProblem},
    serialization::json_size,
    valid_digest,
};
use culprit_protocol::{
    CollectionBudget, CollectionStatus, CollectionSubject, CollectionTarget, DiagnosticCaptureRef, DiagnosticLifecycle,
    MAX_DIAGNOSTIC_EPISODES, OutboxCaptureState, RecordedHour,
    blocking::ShortWait,
    collector_diagnostics::{CheckedTransition, forget_oldest},
    diagnostic_revision::RevisionEvidence,
    own_focus::BuildsOn,
};
mod originals;
use crate::collector::{
    diagnostics::{broken_rule, unfollowed, with_less},
    ledger,
};
use culprit_checks::blocking::ended_runs;
use culprit_core::collector_diagnostics::Diagnosis;
use culprit_protocol::{DiagnosisRefusal, DiagnosticEvidenceRef};
use originals::CommitOriginals;
use std::{cell::OnceCell, collections::HashSet};

// A revision retains the raw roster both as report references and as its immutable input inventory.
const DIAGNOSTIC_PAGE_BYTES: u32 = 512 * 1024;

#[cfg(test)]
mod limits;

fn local_budget() -> CollectionBudget {
    CollectionBudget {
        page_rows: 128,
        max_snapshot_rows: (MAX_DIAGNOSTIC_EPISODES * 2) as u32,
        page_bytes: DIAGNOSTIC_PAGE_BYTES,
        total_bytes: stored::MAX_DIAGNOSIS_BYTES as u32,
        max_pages: 128,
        max_queries: 1,
        ..Default::default()
    }
}

fn diagnostic_request(
    input: &DiagnosticInput,
    update: &DiagnosticUpdate,
    target: &CollectionTarget,
) -> Result<CollectionRequest> {
    let subject = match target {
        CollectionTarget::Database(_) => CollectionSubject::Database,
        CollectionTarget::ConfiguredConnection(_) => {
            return Err(locate_error!(DeliveryProblem::UnsupportedSchema.error()));
        }
        CollectionTarget::Shared(resource) => CollectionSubject::Shared { resource: resource.clone() },
    };
    Ok(CollectionRequest {
        subject,
        selection: CollectionSelection::Diagnostics {
            parent: input.parent.clone(),
            controller_version: input.controller_version,
            step_id: update.step_id.clone(),
        },
        budget: local_budget(),
    })
}

/// Saved-route authority is the intersection of the input and every retained original.
/// The checkpoint and terminal history can reference captures absent from the changed rows.
fn diagnostic_originals<'a>(
    update: &'a DiagnosticUpdate,
    transition: &CheckedTransition<'a, DiagnosticEpisode>,
) -> Result<BTreeSet<String>> {
    let mut ids = BTreeSet::from([update.checkpoint.input.capture.observation_id.as_str()]);
    ids.extend(transition.capture_ids());
    for episode in update.checkpoint.episodes.iter().chain(&update.historical_episodes) {
        ids.extend(RevisionEvidence::episode_links(episode)?.into_iter().map(|link| link.observation_id()));
    }
    Ok(ids.into_iter().map(str::to_owned).collect())
}

/// The evidence of an input is written once, so a difference there is damage and stops the collector. Its history
/// moves with every commit and archive acknowledgement, so a difference there only needs a fresh read.
fn moved_history(current: &DiagnosticInput, input: &DiagnosticInput) -> Result<Option<Error>> {
    let conflict = || DeliveryProblem::Conflict.error();
    if current.parent != input.parent {
        return Err(locate_error!(conflict(), "diagnostic.commit.parent"));
    }
    if current.source != input.source {
        return Err(locate_error!(conflict(), "diagnostic.commit.source"));
    }
    if encode_investigation(current.investigation.as_ref())? != encode_investigation(input.investigation.as_ref())? {
        return Err(locate_error!(conflict(), "diagnostic.commit.investigation"));
    }
    Ok(if current.expected_head != input.expected_head {
        Some(locate_error!(conflict(), "diagnostic.commit.head"))
    } else if current.checkpoint != input.checkpoint {
        Some(locate_error!(conflict(), "diagnostic.commit.checkpoint"))
    } else if current.original_history != input.original_history {
        Some(locate_error!(conflict(), "diagnostic.commit.original_history"))
    } else if current.historical_episodes != input.historical_episodes {
        Some(locate_error!(conflict(), "diagnostic.commit.historical_episodes"))
    } else {
        None
    })
}

impl Files {
    pub(crate) fn commit_diagnostics(
        &mut self,
        input: DiagnosticInput,
        update: DiagnosticUpdate,
    ) -> Result<CaptureIdentity> {
        self.commit_if_current(input, update)?.saved()
    }

    /// Finishing a leftover capture can move the head, so it comes before the read a change is based on.
    pub(crate) fn finish_leftovers(&mut self) -> Result<()> {
        if !self.lifecycle.is_recovered() || !self.journal.unfinished()?.is_empty() {
            self.recover()?;
        }
        Ok(())
    }

    pub(crate) fn commit_if_current(
        &mut self,
        input: DiagnosticInput,
        update: DiagnosticUpdate,
    ) -> Result<HistoryStep<CaptureIdentity>> {
        match self.commit(&input, &update.into())? {
            Commit::Refused(unfit) => Err(unfit.into()),
            Commit::Step(step) => Ok(step),
        }
    }

    /// What breaks a rule or is over a fixed limit does so at every try. If it's the step of one incident, only that
    /// incident goes without it. If it's the diagnosis itself, its input ends without findings. Damage to what is saved
    /// still ends the run.
    pub(crate) fn commit_or_refuse(
        &mut self,
        input: &DiagnosticInput,
        mut diagnosis: Diagnosis,
    ) -> Result<HistoryStep<BTreeSet<DiagnosisRefusal>>> {
        loop {
            unfollowed::end_question(input, &mut diagnosis)?;
            let unfit = match self.commit_with_room(input, &mut diagnosis)? {
                Commit::Step(HistoryStep::Saved(_)) => {
                    self.keep_short_waits(input, &diagnosis.short_waits)?;
                    return unfollowed::give_up(self, input, diagnosis).map(HistoryStep::Saved);
                }
                Commit::Step(HistoryStep::Stale(moved)) => return Ok(HistoryStep::Stale(moved)),
                Commit::Refused(unfit) => unfit,
            };
            let Some(less) = with_less(input, diagnosis, &unfit)? else { return Err(unfit.into()) };
            diagnosis = less;
        }
    }

    /// The same for one hour of the ledger. If no incident takes its step, there is nothing to save.
    pub(crate) fn commit_hour(
        &mut self,
        input: &DiagnosticInput,
        mut diagnosis: Diagnosis,
    ) -> Result<BTreeSet<DiagnosisRefusal>> {
        while !diagnosis.update.revisions.is_empty() {
            let left = match self.commit_with_room(input, &mut diagnosis)? {
                Commit::Step(step) => {
                    step.saved()?;
                    break;
                }
                Commit::Refused(Unfit::Incidents(refused)) => unfollowed::leave_out(input, &mut diagnosis, &refused),
                Commit::Refused(Unfit::Diagnosis(error)) => Err(error),
            };
            if let Err(error) = left {
                diagnosis.refusals.insert(broken_rule(&error));
                return Ok(diagnosis.refusals);
            }
        }
        unfollowed::give_up(self, input, diagnosis)
    }

    /// They explain the hour when it's over. If the collector stops right before this, they are only missing in there.
    fn keep_short_waits(&mut self, input: &DiagnosticInput, short: &[ShortWait]) -> Result<()> {
        if short.is_empty() {
            return Ok(());
        }
        let target = input.controller_target()?;
        self.journal.with_accounted_tx(|tx| seen_waits::keep(tx, target, input.controller_version, short))
    }

    /// What a question changes in one incident. If the change breaks a rule or a fixed limit, nothing is saved and the
    /// incident stays as it was.
    pub(crate) fn commit_change(&mut self, input: &DiagnosticInput, update: DiagnosticUpdate) -> Judged<()> {
        match self.commit_with_room(input, &mut update.into())? {
            Commit::Step(step) => Ok(step.saved().map(drop)?),
            Commit::Refused(unfit) => Err(Rejected::Rule(unfit.into())),
        }
    }

    /// Incidents that never end fill the state in the long run, so the oldest of them leave when there is no room.
    fn commit_with_room(&mut self, input: &DiagnosticInput, diagnosis: &mut Diagnosis) -> Result<Commit> {
        let tried = self.commit(input, diagnosis)?;
        if matches!(tried, Commit::Refused(_)) && make_room(&mut diagnosis.update) {
            return self.commit(input, diagnosis);
        }
        Ok(tried)
    }

    fn commit(&mut self, input: &DiagnosticInput, diagnosis: &Diagnosis) -> Result<Commit> {
        let update = &diagnosis.update;
        self.finish_leftovers()?;
        let existing = self
            .journal
            .with_conn(|conn| stored::existing_step(conn, &input.parent.capture.observation_id, &update.step_id))?;
        let replay_digest = match replay_digest(update) {
            Err(error) => {
                let invalid = update.revisions.iter().filter(|revision| !revision.is_valid());
                let invalid = unfit_steps(invalid, || locate_error!(integrity()));
                return Ok(Commit::Refused(invalid.unwrap_or(Unfit::Diagnosis(error))));
            }
            Ok(digest) => digest,
        };
        let retry = if let Some(stored) = existing {
            if !valid_digest(&stored.update_digest) || stored.update_digest != replay_digest {
                return Err(locate_error!(DeliveryProblem::Conflict.error(), "diagnostic.commit.replay_digest"));
            }
            let id = stored.id;
            if let Some(result) = stored.result {
                let receipt: DiagnosticCaptureRef = decode(&result)?;
                if !receipt.is_valid() || receipt.capture.observation_id != id {
                    return Err(locate_error!(integrity()));
                }
                return Ok(Commit::Step(HistoryStep::Saved(receipt.capture)));
            }
            let capture = self.journal.capture(&id)?;
            if capture.state == OutboxCaptureState::Ready {
                self.validated(&id)?;
                return Ok(Commit::Step(HistoryStep::Saved(capture.identity)));
            }
            if capture.state == OutboxCaptureState::Capturing {
                return Err(locate_error!(problem(OutboxProblem::RecoveryRequired)));
            }
            Some(id)
        } else {
            None
        };
        let mut current = self.diagnostic_input(&input.parent.capture.observation_id, input.controller_version)?;
        self.add_closed_cases(&mut current, update)?;
        if let Some(moved) = moved_history(&current, input)? {
            return Ok(Commit::Step(HistoryStep::Stale(moved)));
        }
        #[cfg(test)]
        if let Some(plant) = &self.planted {
            let planted = |revision: &&DiagnosticRevision| plant(revision);
            let broken = || locate_error!(integrity(), "diagnostic.commit.planted");
            if let Some(refused) = unfit_steps(update.revisions.iter().filter(planted), broken) {
                return Ok(Commit::Refused(refused));
            }
        }
        let (request, parts) = match sized(input, update) {
            Err(unfit) => return Ok(Commit::Refused(unfit)),
            Ok(sized) => sized,
        };
        let originals = match self.validate_diagnostic_update(current, input, diagnosis) {
            Ok(Validated::Fits(originals)) => originals,
            Ok(Validated::Unfit(incidents)) => return Ok(Commit::Refused(Unfit::Incidents(incidents))),
            Err(Rejected::Rule(error)) => return Ok(Commit::Refused(Unfit::Diagnosis(error))),
            Err(Rejected::Failed(error)) => return Err(error),
        };
        let controller_target = input.controller_target()?.clone();
        let binding = self
            .inherited_binding(originals)?
            // An allocation-only attempt is useful in trusted history but cannot convey saved-route authority.
            .filter(|_| {
                update
                    .revisions
                    .iter()
                    .filter_map(|revision| revision.investigation.as_ref()?.attempt.as_ref())
                    .all(|attempt| attempt.manifest_sha256.is_some())
            });
        let source = CollectionDescription::of_read(
            controller_target,
            culprit_protocol::SourcePartition::Target,
            DIAGNOSTICS_SOURCE,
            SourceObservation::Diagnostics(DiagnosticCaptureDescription {
                parent: input.parent.clone(),
                controller_version: input.controller_version,
                step_id: update.step_id.clone(),
                analyzed_at: update.analyzed_at.clone(),
                records: update.revisions.len() as u32,
                checkpoint_records: parts.len() as u32,
                scope_bindings: update
                    .checkpoint
                    .episodes
                    .iter()
                    .map(|episode| &episode.scope)
                    .chain(update.revisions.iter().map(|revision| &revision.episode.scope))
                    .map(|scope| Ok((scope.key()?, scope.clone())))
                    .collect::<Result<_>>()?,
                refusals: diagnosis.refusals.clone(),
            }),
        );
        let encoded_update = encode(update)?;
        let before = input.checkpoint.as_ref().and_then(|checkpoint| checkpoint.watch.as_ref());
        let ended: Vec<_> = update.checkpoint.watch.iter().flat_map(|after| ended_runs(before, after)).collect();
        let (database, limits) = (input.source.target.telemetry_id()?, self.journal.limits().clone());
        let reservation = self.reserve_local_bound(&input.connection, &request, binding.as_ref(), |tx, identity| {
            stored::enroll_step(
                tx,
                retry,
                identity,
                stored::NewStep {
                    input_id: &input.parent.capture.observation_id,
                    scope: &update.checkpoint.key()?,
                    expected_head: input.expected_head.as_deref(),
                    step_id: &update.step_id,
                    encoded_update: &encoded_update,
                    replay_digest: &replay_digest,
                },
            )?;
            ledger::save_runs(tx, &database, ended.into_iter(), &limits)
        })?;
        let identity = reservation.entry.identity.clone();
        let mut files = crate::collector::record_verification::create_bound(
            self.capture_admission.clone(),
            &reservation.directory,
            request,
            identity.clone(),
            None,
            crate::collector::outbox::saved_binding::for_capture(&reservation.entry),
        )?;
        files.describe(source)?;
        let records = update
            .revisions
            .iter()
            .map(|revision| {
                TelemetryRecord::Operational(culprit_core::Observation::sample(
                    DIAGNOSTICS_SOURCE,
                    revision.id.clone(),
                    culprit_core::ObservationBody::DiagnosticRevision(Box::new(revision.clone())),
                ))
            })
            .collect::<Vec<_>>();
        files.write_stream(0, &records)?;
        files.write_stream(1, &parts.into_iter().map(TelemetryRecord::DiagnosticCheckpoint).collect::<Vec<_>>())?;
        files.confirm_source(SourceCompletion::Verified)?;
        let manifest = files.finish(0)?;
        if manifest.status != CollectionStatus::Complete {
            return Err(locate_error!(problem(OutboxProblem::Integrity)));
        }
        self.finish(reservation)?;
        let forgotten = update.forgotten_questions(input.checkpoint.as_ref()).into_iter().map(|(incident, kind)| {
            let refusal = DiagnosisRefusal::Forgotten { incident: incident.to_owned(), opened_by: kind.to_owned() };
            (input.connection.clone(), input.source.target.clone(), refusal)
        });
        self.losses.diagnoses.extend(forgotten);
        Ok(Commit::Step(HistoryStep::Saved(identity)))
    }

    /// An incident that is over isn't in the checkpoint. Its last state is kept beside it, and only that one can go on.
    pub(crate) fn add_closed_cases(&self, input: &mut DiagnosticInput, update: &DiagnosticUpdate) -> Result<()> {
        for episode in &update.historical_episodes {
            if input.previous_episode(&episode.id).is_none()
                && let Some(closed) =
                    self.journal.with_conn(|conn| stored::closed_case::<DiagnosticEpisode>(conn, &episode.id))?
            {
                input.historical_episodes.push(closed);
            }
        }
        Ok(())
    }

    fn validate_diagnostic_update(
        &mut self,
        current: DiagnosticInput,
        input: &DiagnosticInput,
        diagnosis: &Diagnosis,
    ) -> Judged<Validated> {
        let update = &diagnosis.update;
        let mut originals = CommitOriginals::new(current)?;
        let current = originals.current();
        let acknowledged = self.journal.with_conn(|conn| {
            stored::acknowledged(conn, &input.parent.capture.observation_id, input.controller_version)
        })?;
        // Closed incidents still authenticate the input, but only those that this update continues belong to it. A later
        // investigation continues one of them, and a sample from before their last sighting none.
        let revised = update.revisions.iter().map(|revision| revision.episode.id.as_str()).collect::<BTreeSet<_>>();
        let expected_history = input.historical_episodes.iter().filter(|prior| revised.contains(prior.id.as_str()));
        if !update.historical_episodes.iter().eq(expected_history) {
            return Err(rule_broken!(DeliveryProblem::Conflict.error()));
        }
        if acknowledged
            && (update.revisions.is_empty()
                || update.revisions.iter().any(|revision| {
                    revision.previous_revision.is_none() && revision.episode.signal.heavy_statement().is_none()
                }))
        {
            // Retained evidence can support a later CAS transition, but cannot replay baseline admission.
            return Err(rule_broken!(DeliveryProblem::Conflict.error()));
        }
        if !valid_digest(&update.step_id)
            || update.checkpoint.input != input.parent
            || update.checkpoint.target != *current.controller_target()?
            || update.checkpoint.controller_version != input.controller_version
            || json_size(update, stored::MAX_UPDATE_BYTES).is_err()
        {
            return Err(rule_broken!());
        }
        let transition = match super::journal::validate_transition(current.checkpoint.as_ref(), update) {
            Ok(transition) => transition,
            Err(Unfit::Incidents(refused)) => return Ok(Validated::Unfit(refused)),
            Err(Unfit::Diagnosis(error)) => return Err(Rejected::Rule(error)),
        };
        // Nobody observed anything, so no sample has to show it. The last state of each incident says all that it needs.
        let ends_without_proof = |revision: &DiagnosticRevision| {
            transition.previous(&revision.episode.id).is_some_and(|prior| prior.ends_without_proof_with(revision))
        };
        if acknowledged && !update.revisions.is_empty() && update.revisions.iter().all(ends_without_proof) {
            return diagnostic_originals(update, &transition).map(Validated::Fits).map_err(Rejected::Rule);
        }
        // Without fitting evidence behind the question there is nothing to verify it against. It only ends. An input that
        // changes no incident because it was refused uses nothing of its question or of the poll before it.
        let unproven = diagnosis.refusals.iter().any(DiagnosisRefusal::leaves_question_unproven);
        let only_ends = unproven || update.revisions.is_empty() && !diagnosis.refusals.is_empty();
        let intent = current.investigation_intent()?.filter(|_| !only_ends);
        if let Some(intent) = intent {
            #[cfg(test)]
            self.planted_answer()?;
            self.verify_investigation_intent(intent)?;
        }
        let current_rows = current.rows.iter().map(|row| &row.reference).collect::<HashSet<_>>();
        // An answer about one request is checked below, with the report that it gives. An answer about every request of a
        // poll can also open incidents, and their first evidence is in that poll.
        let whole_poll = current.source.own_scope().filter(|_| !only_ends && current.source.focus().is_none());
        let paired_original = match whole_poll {
            Some(scope) => self.verify_built_from(scope)?,
            None => None,
        };
        let original_frame = paired_original.as_ref().map(DiagnosticInput::activity_frame).transpose()?;
        let recorded = self.recorded_hour(update, &transition, &current, acknowledged)?;
        let original_source: Option<Box<dyn OriginalEvidence + '_>> = if let Some(recorded) = &recorded {
            let rows = current.original_rows();
            Some(Box::new(HeavyStatementEvidence::new(&current.source, &current.parent, &rows, recorded)?))
        } else if !update.revisions.is_empty() && diagnostic_original_source_kind(&current.source).is_some() {
            Some(Box::new(
                DiagnosticOriginalEvidence::new(&current.source, &current.parent, &current.original_rows())?
                    .with_history(current.checkpoint.as_ref(), &current.replication_predecessors)?
                    .with_counter_predecessors(&current.counter_predecessors)?,
            ))
        } else {
            None
        };
        let context = StepContext {
            update,
            transition: &transition,
            current: &current,
            rows: &current_rows,
            intent,
            unproven,
            original_frame,
            original_source,
            recovery_frame: OnceCell::new(),
        };
        let mut refused = BTreeMap::new();
        for revision in &update.revisions {
            match self.validate_step(&mut originals, revision, &context) {
                Err(Rejected::Rule(error)) => _ = refused.insert(revision.episode.id.clone(), error),
                checked => checked?,
            }
        }
        if !refused.is_empty() {
            return Ok(Validated::Unfit(refused));
        }
        diagnostic_originals(update, &transition).map(Validated::Fits).map_err(Rejected::Rule)
    }

    /// What the update says about one incident. A broken rule costs only this incident, and damage to what is saved is
    /// still a failure.
    fn validate_step(
        &mut self,
        originals: &mut CommitOriginals,
        revision: &DiagnosticRevision,
        context: &StepContext<'_>,
    ) -> Judged<()> {
        let StepContext {
            update,
            transition,
            current,
            rows,
            intent,
            unproven,
            original_frame,
            original_source,
            recovery_frame,
        } = context;
        let source_read_result = revision
            .investigation
            .as_deref()
            .map(|event| self.validate_investigation_event(event, current, *unproven))
            .transpose()?
            .flatten();
        if revision.previous_revision.is_none() {
            validate_new_episode(current, &revision.episode, original_frame.as_ref(), original_source.as_deref())?;
        }
        let prior = transition.previous(&revision.episode.id);
        // Such an end is a step of its own, see above.
        if revision.episode.lifecycle.ended_without_proof()
            && prior.is_none_or(|prior| prior.lifecycle != revision.episode.lifecycle)
        {
            return Err(rule_broken!());
        }
        let took_over = prior.is_some_and(|prior| revision.episode.only_took_over_answers(prior));
        if intent.is_some_and(|intent| !intent.permits_result_episode(&revision.episode)) && !took_over {
            return Err(rule_broken!());
        }
        self.validate_revision_inputs(originals, current, rows, prior, revision, *intent)?;
        if revision.episode.query_history != prior.and_then(|prior| prior.query_history.clone()) {
            // Nothing else changes in such a step, so the rest is as true as it was.
            let is_this_read = revision.episode.query_history.as_ref() == Some(&current.parent)
                && current.source.query_history().is_some();
            if !is_this_read || !prior.is_some_and(|prior| prior.adds_only_query_history(&revision.episode)) {
                return Err(rule_broken!());
            }
            return Ok(());
        }
        if let Some(report) = &revision.episode.report {
            let previous_report =
                prior.filter(|episode| episode.retained_in_checkpoint()).and_then(|episode| episode.report.as_ref());
            if previous_report != Some(report) {
                let report_input =
                    originals.input(self, &report.evidence().capture_ref(), current.controller_version)?;
                let source = &report_input.source;
                let focus = source.focus();
                if !matches!(report, DiagnosticReport::OriginalObservation { .. }) && focus.is_none() {
                    return Err(rule_broken!());
                }
                // A report that goes back to a later row is checked with that row and the whole poll below.
                let from = source.own_scope().and_then(BuildsOn::built_from);
                if from.is_none_or(|from| from.row.is_none())
                    && let Some(focus) = focus
                {
                    self.verify_focus_parent(focus)?;
                }
                let report_intent = report_input.investigation_intent()?;
                if !report.evidence().belongs_to(&report_input.parent)
                    || report_input.controller_target()?.telemetry_id()?
                        != revision.episode.scope.target.telemetry_id()?
                    || report_intent.is_some_and(|intent| !intent.matches_episode(&revision.episode))
                    || focus.is_some_and(|focus| !revision.inputs.contains(&focus.parent))
                {
                    return Err(rule_broken!());
                }
                self.validate_report_participants(&revision.episode, &report_input, original_source.as_deref())?;
                if let Some(intent) = report_intent {
                    self.verify_investigation_intent(intent)?;
                    if let Some(owner) = &intent.shared_owner
                        && !revision.inputs.contains(owner)
                    {
                        return Err(rule_broken!());
                    }
                }
            }
        }
        let known_hours = prior.map_or(&[][..], |episode| &episode.whole_hour);
        if revision.episode.whole_hour != known_hours
            && !original_source.as_ref().is_some_and(|original| original.confirms_whole_hour(&revision.episode))
        {
            return Err(rule_broken!());
        }
        // Each revision of this update is checked here, and the incidents of the last one were.
        let known = current.checkpoint.iter().flat_map(|checkpoint| &checkpoint.episodes);
        let known = known.chain(update.revisions.iter().map(|revision| &revision.episode));
        self.validate_shared_answers(prior, &revision.episode, known, current)?;
        self.validate_source_read_revision(prior, revision, source_read_result.as_ref(), current, *unproven)?;
        if revision.episode.lifecycle == DiagnosticLifecycle::Resolved
            && prior.is_none_or(|episode| episode.lifecycle != DiagnosticLifecycle::Resolved)
        {
            let proof = revision.episode.recovery.as_ref().ok_or_else(|| rule_broken!())?;
            let episode = &revision.episode;
            let verified = if matches!(episode.signal, DiagnosticSignal::OriginalObservation { .. }) {
                intent.is_none_or(|intent| intent.shared_owner.is_none())
                    && original_source.as_ref().is_some_and(|original| original.confirms_recovery(episode, proof))
            } else if matches!(proof, DiagnosticRecoveryProof::CompleteScope { .. }) {
                if recovery_frame.get().is_none() {
                    _ = recovery_frame.set(current.activity_frame()?);
                }
                proof.capture() == &current.parent
                    && intent.is_none()
                    && recovery_frame.get().is_some_and(|frame| episode.accepts_activity_recovery(proof, frame))
            } else {
                episode.matches_recovery_header(proof, &current.source, &current.parent, *intent)
            };
            if !verified {
                return Err(rule_broken!());
            }
        }
        Ok(())
    }

    /// What the analysis of the input said about its hour, if this update is about the incidents of statements. Without
    /// that, nothing confirms such an update. The input's own diagnosis comes first. What only asks or answers a question
    /// of such an incident says nothing about an hour.
    fn recorded_hour(
        &mut self,
        update: &DiagnosticUpdate,
        transition: &CheckedTransition<'_, DiagnosticEpisode>,
        input: &DiagnosticInput,
        acknowledged: bool,
    ) -> Judged<Option<RecordedHour>> {
        let of_statements = |revision: &&DiagnosticRevision| {
            let prior = transition.previous(&revision.episode.id);
            revision.episode.signal.heavy_statement().is_some()
                && !prior.is_some_and(|prior| revision.episode.only_changed_questions(prior))
        };
        let Some(revision) = update.revisions.iter().find(of_statements) else { return Ok(None) };
        let conflict =
            || Rejected::Rule(locate_error!(DeliveryProblem::Conflict.error(), "diagnostic.commit.analyzed_hour"));
        if !acknowledged {
            return Err(conflict());
        }
        let hours = self.journal.with_conn(|conn| stored::hours_of(conn, &input.parent.capture.observation_id))?;
        let is_same = |hour: &RecordedHour| revision.episode.scope.population.history() == Some(&hour.history);
        hours.into_iter().find(is_same).map(Some).ok_or_else(conflict)
    }

    /// Reuse a receipt only for the episode whose predecessor authenticated it. A sibling
    /// on the same checkpoint can have a different authorized shared execution owner.
    fn validate_revision_inputs(
        &mut self,
        originals: &mut CommitOriginals,
        input: &DiagnosticInput,
        current: &HashSet<&DiagnosticEvidenceRef>,
        prior: Option<&DiagnosticEpisode>,
        revision: &DiagnosticRevision,
        intent: Option<&DiagnosticInvestigationIntent>,
    ) -> Judged<()> {
        if let Some(intent) = intent
            && let Some(owner) = &intent.shared_owner
            && (!revision.inputs.contains(intent.focus.parent()) || !revision.inputs.contains(owner))
        {
            return Err(rule_broken!());
        }
        let mut known = HashSet::new();
        if let Some(previous) = prior {
            known.extend(RevisionEvidence::episode_links(previous)?.into_iter().filter_map(|link| link.record()));
        }
        let shared_intent = revision.investigation.as_ref().map(|event| event.intent.as_ref()).or(intent);
        let links = RevisionEvidence::episode_links(&revision.episode)?;
        let accepts = |capture: &DiagnosticCaptureRef, source: &CollectionDescription| {
            let mut of_capture = links.iter().filter(|link| link.target.capture_ref() == *capture);
            of_capture.all(|link| revision.episode.accepts_link(link, source))
        };
        if !accepts(&input.parent, &input.source) {
            return Err(rule_broken!());
        }
        for reference in &revision.inputs {
            if current.contains(reference) || known.contains(reference) {
                continue;
            }
            let (source, row) = originals.reference(self, reference)?;
            if !accepts(&reference.capture_ref(), source) {
                return Err(rule_broken!());
            }
            let shared_owner = shared_intent.is_some_and(|intent| {
                intent.matches_episode(&revision.episode)
                    && intent.shared_owner.as_deref() == Some(reference)
                    && intent.matches_shared_owner(source, row)
            });
            if source.target.telemetry_id()? != revision.episode.scope.target.telemetry_id()? && !shared_owner {
                return Err(rule_broken!());
            }
            known.insert(reference);
        }
        let episode = &revision.episode;
        for reference in [&episode.first, &episode.latest].into_iter().chain(episode.peak.iter()) {
            if !current.contains(reference) && !known.contains(reference) {
                return Err(rule_broken!());
            }
        }
        Ok(())
    }

    fn validate_report_participants(
        &mut self,
        episode: &DiagnosticEpisode,
        input: &DiagnosticInput,
        original: Option<&dyn OriginalEvidence>,
    ) -> Judged<()> {
        let source = &input.source;
        if let Some(DiagnosticReport::OriginalObservation { observation, .. }) = &episode.report {
            let primary =
                input.rows.iter().find(|entry| entry.reference == *observation).ok_or_else(|| rule_broken!())?;
            if !original.ok_or_else(|| rule_broken!())?.matches_episode(episode)
                || !episode.report_matches_observation(source, &primary.row)
            {
                return Err(rule_broken!());
            }
            return Ok(());
        }
        if let Some(required) =
            episode.verify_focused_rows(source, &input.original_rows()).map_err(|_| rule_broken!())?
        {
            let parent =
                self.diagnostic_input(&required.activity().capture.observation_id, input.controller_version)?;
            if parent.parent != required.activity().capture_ref() {
                return Err(rule_broken!());
            }
            let frame = parent.activity_frame()?;
            let related = required.related_page().map(|reference| self.diagnostic_reference(reference)).transpose()?;
            required
                .verify(&frame, related.as_ref().map(|(source, row)| (source, &row.record)))
                .map_err(|_| rule_broken!())?;
        }
        Ok(())
    }

    fn validate_investigation_event(
        &mut self,
        event: &DiagnosticInvestigationEvent,
        input: &DiagnosticInput,
        unproven: bool,
    ) -> Judged<Option<CollectionDescription>> {
        if !event.is_valid() {
            return Err(rule_broken!());
        }
        if !unproven {
            self.verify_investigation_intent(&event.intent)?;
        }
        if matches!(event.intent.focus, DiagnosticFocus::SourceRead { .. })
            && matches!(event.outcome, DiagnosticInvestigationOutcome::Captured { .. })
        {
            return self.validate_source_read_capture(event, input).map(Some);
        }
        if let Some(attempt) = &event.attempt {
            let owner = DiagnosticInvestigationLineage::from_intent(&event.intent)?;
            if attempt.manifest_sha256.is_some() {
                // The file is no longer the one that the read left, so this is damage.
                if self.attempt_receipt(&attempt.capture, Some(&owner))? != *attempt {
                    return Err(locate_error!(integrity()).into());
                }
            } else {
                // An allocation-only receipt preserves storage failure history without attesting damaged bytes.
                let capture = self.journal.capture(&attempt.capture.observation_id)?;
                if capture.identity != attempt.capture || !owner.matches_request(&capture.request) {
                    return Err(locate_error!(integrity()).into());
                }
            }
        }
        if let DiagnosticInvestigationOutcome::Captured { capture, .. } = &event.outcome {
            let input = self.diagnostic_input(&capture.capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION)?;
            if input.parent != *capture
                || !event.intent.matches_result_source(&input.source)
                || input
                    .investigation
                    .as_ref()
                    .is_none_or(|owner| !owner.matches_intent(&event.intent.focus, &event.intent))
            {
                return Err(rule_broken!());
            }
        }
        Ok(None)
    }
}

enum Commit {
    Step(HistoryStep<CaptureIdentity>),
    /// It breaks a rule of the history or is over a fixed limit, and nothing was reserved for it.
    Refused(Unfit),
}

enum Validated {
    /// The captures that the update refers to.
    Fits(BTreeSet<String>),
    /// The steps of these incidents break a rule.
    Unfit(BTreeMap<String, Error>),
}

/// What each step of an update is checked against.
struct StepContext<'a> {
    update: &'a DiagnosticUpdate,
    transition: &'a CheckedTransition<'a, DiagnosticEpisode>,
    current: &'a DiagnosticInput,
    rows: &'a HashSet<&'a DiagnosticEvidenceRef>,
    /// The question that this input answers.
    intent: Option<&'a DiagnosticInvestigationIntent>,
    /// Nothing proves this question any more, so it only ends.
    unproven: bool,
    original_frame: Option<ActivityFrameEvidence<'a>>,
    original_source: Option<Box<dyn OriginalEvidence + 'a>>,
    /// The poll that shows that an incident is over. Few steps need it.
    recovery_frame: OnceCell<ActivityFrameEvidence<'a>>,
}

/// None if there is no such step.
fn unfit_steps<'a>(
    refused: impl Iterator<Item = &'a DiagnosticRevision>,
    because: impl Fn() -> Error,
) -> Option<Unfit> {
    let refused = refused.map(|revision| (revision.episode.id.clone(), because())).collect::<BTreeMap<_, _>>();
    (!refused.is_empty()).then_some(Unfit::Incidents(refused))
}

fn make_room(update: &mut DiagnosticUpdate) -> bool {
    let mut has_forgotten = false;
    while json_size(&update.checkpoint, MAX_CHECKPOINT_BYTES).is_err() && forget_oldest(&mut update.checkpoint.episodes)
    {
        has_forgotten = true;
    }
    has_forgotten
}

/// Room for what the file adds to each row. The encoder still admits every final row.
const ENVELOPE_ALLOWANCE_BYTES: usize = 2048;

/// What the diagnosis needs beside its evidence. It reads nothing, so an error is about the diagnosis alone.
fn sized(
    input: &DiagnosticInput,
    update: &DiagnosticUpdate,
) -> std::result::Result<(CollectionRequest, Vec<DiagnosticCheckpointPart>), Unfit> {
    if json_size(update, stored::MAX_UPDATE_BYTES).is_err()
        || json_size(&update.checkpoint, MAX_CHECKPOINT_BYTES).is_err()
    {
        return Err(Unfit::Diagnosis(locate_error!(DeliveryProblem::Capacity.error(), "diagnostic.commit.size")));
    }
    let request = input.controller_target().and_then(|target| diagnostic_request(input, update, target));
    let request = request.map_err(Unfit::Diagnosis)?;
    let page = (request.budget.page_bytes as usize).saturating_sub(ENVELOPE_ALLOWANCE_BYTES);
    let too_large = update.revisions.iter().filter(|revision| json_size(revision, page).is_err());
    let because = || locate_error!(DeliveryProblem::Capacity.error(), "diagnostic.commit.revision_size");
    if let Some(too_large) = unfit_steps(too_large, because) {
        return Err(too_large);
    }
    let parts = checkpoint_parts(&update.checkpoint, &request.budget).map_err(Unfit::Diagnosis)?;
    Ok((request, parts))
}

pub(super) fn checkpoint_parts(
    checkpoint: &DiagnosticCheckpoint,
    budget: &CollectionBudget,
) -> Result<Vec<DiagnosticCheckpointPart>> {
    let mut output = Vec::new();
    let mut part = DiagnosticCheckpointPart {
        id: String::new(),
        controller_version: checkpoint.controller_version,
        target: checkpoint.target.clone(),
        input: checkpoint.input.clone(),
        part: 0,
        parts: MAX_DIAGNOSTIC_EPISODES as u32,
        watch: checkpoint.watch.clone(),
        ended: checkpoint.ended.clone(),
        recorded: checkpoint.recorded.clone(),
        episodes: vec![],
    };
    let limit =
        (budget.page_bytes as usize).checked_sub(ENVELOPE_ALLOWANCE_BYTES).ok_or_else(|| locate_error!(integrity()))?;
    for episode in &checkpoint.episodes {
        part.episodes.push(episode.clone());
        if serde_json::to_vec(&part).map_err(|_| locate_error!(integrity()))?.len() > limit {
            let last = part.episodes.pop().ok_or_else(|| locate_error!(integrity()))?;
            if part.episodes.is_empty() {
                return Err(locate_error!(problem(OutboxProblem::Capacity)));
            }
            output.push(part);
            part = DiagnosticCheckpointPart {
                id: String::new(),
                controller_version: checkpoint.controller_version,
                target: checkpoint.target.clone(),
                input: checkpoint.input.clone(),
                part: output.len() as u32,
                parts: MAX_DIAGNOSTIC_EPISODES as u32,
                watch: checkpoint.watch.clone(),
                ended: checkpoint.ended.clone(),
                recorded: checkpoint.recorded.clone(),
                episodes: vec![last],
            };
            if serde_json::to_vec(&part).map_err(|_| locate_error!(integrity()))?.len() > limit {
                return Err(locate_error!(problem(OutboxProblem::Capacity)));
            }
        }
    }
    output.push(part);
    let count = output.len() as u32;
    for part in &mut output {
        part.parts = count;
        part.id = part.expected_id()?;
    }
    Ok(output)
}

fn validate_new_episode(
    input: &DiagnosticInput,
    episode: &DiagnosticEpisode,
    original: Option<&ActivityFrameEvidence<'_>>,
    source_original: Option<&dyn OriginalEvidence>,
) -> Judged<()> {
    let row = input.rows.iter().find(|row| row.reference == episode.first).ok_or_else(|| rule_broken!())?;
    if matches!(episode.signal, DiagnosticSignal::OriginalObservation { .. })
        && (!source_original.ok_or_else(|| rule_broken!())?.starts_episode(episode)?
            || !episode.original_observation_matches(&input.source, &row.row.record))
    {
        return Err(rule_broken!());
    }
    episode.verify_new_episode_scope(&input.source, &row.row.record, &row.reference, original)?;
    Ok(())
}
