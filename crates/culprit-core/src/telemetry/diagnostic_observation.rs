//! Positive activity facts create durable episodes; only qualified absence can resolve one.
use super::{
    ActivityEvidence, ActivityFrameEvidence, ActivityObservation, CollectionDescription, DiagnosticCheckpoint,
    DiagnosticEpisode, DiagnosticFocus, DiagnosticFocusPlan, DiagnosticRecoveryProof, DiagnosticSignal, Error,
    ReferencedObservation, Result, TelemetryRecord,
};
#[cfg(test)]
use crate::telemetry::DiagnosticRevision;
use culprit_check_kit::incident_limit::Trouble;
use culprit_checks::blocking::{
    AllAlong, LockCase, OnThisServer, RunLimits, Sorted, TwoPolls, client_says_why, earlier_texts, has_most_of,
    is_long_at_work, is_over, known_limit_ms, long_requests, longest_of_each, running_limit_ms, runs_are_over,
    short_waits, speak_for, waits_for_lock, watch_pauses, watched, worth_a_case,
};
use culprit_checks::following::is_unseen_for_long;
use culprit_model::{ActivityKey, error_detail::CollectionStop, waits::WaitMechanism};
use culprit_protocol::diagnostic_revision::{Absence, Miss, ReadLacks, RevisionEpisode};
use culprit_protocol::{
    ActivityBlockingStatus, ActivityCondition, DiagnosticAnalysisStatus, DiagnosticCaptureRef,
    activity::SessionKind,
    collector_fleet::{ActivityPolicy, DiagnosticAnalysisIssue},
};
#[cfg(any(test, feature = "test-support"))]
mod earlier_poll;
mod heavy_statements;
mod later_read;
mod one_target;
mod originals;
mod replication_pressure;
mod waits;
#[cfg(any(test, feature = "test-support"))]
pub use earlier_poll::a_second_earlier;
pub use heavy_statements::{HeavyStatementEvidence, can_change_incidents};
pub use later_read::observe_diagnostic_later_read;
pub use originals::{DiagnosticOriginalEvidence, DiagnosticOriginalRow, observe_diagnostic_original};
pub use replication_pressure::ReplicationHistoryFrame;
pub(in crate::telemetry) use waits::lock_waits;

/// What one authenticated capture says about the incidents that it opens, continues or ends.
pub trait OriginalEvidence {
    fn starts_episode(&self, episode: &DiagnosticEpisode) -> Result<bool>;
    /// Whether the report of the incident is what this capture says about it.
    fn matches_episode(&self, episode: &DiagnosticEpisode) -> bool;
    fn confirms_recovery(&self, episode: &DiagnosticEpisode, proof: &DiagnosticRecoveryProof) -> bool;
    /// Whether this capture says that about the end of the hour that opened the incident.
    fn confirms_whole_hour(&self, episode: &DiagnosticEpisode) -> bool;
}

pub type DiagnosticActivityRow<'a> = ReferencedObservation<'a, ActivityObservation>;

impl<'a> DiagnosticActivityRow<'a> {
    pub(crate) fn from_originals(rows: &[DiagnosticOriginalRow<'a>]) -> Result<Vec<Self>> {
        rows.iter()
            .map(|row| {
                let observation =
                    row.record.activity_observation().ok_or_else(|| culprit_model::locate_error!(invalid()))?;
                Ok(Self { reference: row.reference, observation })
            })
            .collect()
    }

    pub(super) fn verify(&self, source: &CollectionDescription, input: &DiagnosticCaptureRef) -> Result<()> {
        if !self.reference.belongs_to(input) {
            return Err(culprit_model::locate_error!(invalid()));
        }
        self.reference.validate_canonical_record(source, &TelemetryRecord::from(self.observation.clone()))
    }
}

pub type DiagnosticObservationUpdate = culprit_protocol::diagnostic_revision::DiagnosticCommit<
    DiagnosticEpisode,
    crate::telemetry::DiagnosticInvestigationIntent,
    Vec<(String, DiagnosticFocus)>,
>;

type Baseline<'a> = culprit_protocol::diagnostic_revision::ObservationBatch<'a, DiagnosticEpisode>;

/// Detection records symptoms and a bounded question. It establishes neither a latch owner nor a causal fix.
pub fn observe_diagnostic_activity<'l>(
    source: &CollectionDescription,
    input: &DiagnosticCaptureRef,
    rows: &[DiagnosticActivityRow<'_>],
    previous: Option<&DiagnosticCheckpoint>,
    limits: impl Into<RunLimits<'l>>,
    analyzed_at: &str,
) -> Result<DiagnosticObservationUpdate> {
    observe_one_of_several(source, input, rows, previous, (limits.into(), None), analyzed_at)
}

/// The same where the collector also watches something else on this server.
pub(crate) fn observe_one_of_several(
    source: &CollectionDescription,
    input: &DiagnosticCaptureRef,
    rows: &[DiagnosticActivityRow<'_>],
    previous: Option<&DiagnosticCheckpoint>,
    (limits, on_this_server): (RunLimits<'_>, Option<&OnThisServer<DiagnosticEpisode>>),
    analyzed_at: &str,
) -> Result<DiagnosticObservationUpdate> {
    let policy = limits.policy;
    policy.validate()?;
    let frame =
        ActivityFrameEvidence::from_capture(source, input, rows.iter().map(|row| (row.reference, row.observation)))?;
    let native = frame.native();
    let at = culprit_model::UtcInstant::parse(&native.at).map_err(|_| culprit_model::locate_error!(invalid()))?;
    let scope = source.diagnostic_scope()?;
    let polled = (&scope.partition, input.source_scope_id.as_str());
    let before = previous.and_then(|checkpoint| checkpoint.watches.of(&scope));
    let before = before.map(|watch| watch.in_scope(polled));
    let before = before.as_deref();
    let sees_all_waits = frame.sees_all(SessionKind::Waits);
    let mut watch = watched(before, polled, &at, sees_all_waits);
    watch.hides_its_start = scope.hidden_start.is_some();
    let requests = || rows.iter().map(|row| row.observation);
    let sees_every_request = frame.sees_all(SessionKind::Runs);
    watch_pauses(requests(), sees_every_request, before, &mut watch);
    let long = long_requests(requests(), sees_every_request, before, limits, &mut watch);
    // The poll can be the first read of a new process. Then it speaks for everything that lived in the one before, also for
    // what another source saw there.
    let ended_by_restart = |episode: &DiagnosticEpisode| {
        episode.history().ended_by_new_process(&scope, input, &at, native.server_started_at())
    };
    let batch = Baseline::admit(previous, &[], &scope, input, &at, analyzed_at)?;
    let mut batch = batch.without(|episode| ended_by_restart(episode).is_some());
    let mut focuses = Vec::new();
    let mut too_short = Vec::new();
    let classified = ActivityEvidence::select_frame(&frame, policy, |row| known_limit_ms(&row.key, &long))?;
    let uncertain_blocking = ActivityEvidence::context_for_frame(&frame, &classified.uncertain);
    let waits = lock_waits(&frame);
    let can_be_followed = scope.partition.can_be_followed(scope.hidden_start.as_deref());
    // If nobody can tell whether the next poll sees the same sessions, these are private capture-local points only. Keeping
    // one unresolvable durable episode per poll would exhaust the working set without establishing continuity.
    if can_be_followed {
        let (mut cases, unnamed) = waits::behind_sessions(&frame, &waits, batch.ongoing());
        let mut of_requests = Vec::new();
        let blocked = |key: &ActivityKey| DiagnosticSignal::Activity {
            key: key.clone(),
            condition: ActivityCondition::Blocked,
            policy: policy.clone(),
        };
        let blocked_without_lock = |row: &ActivityObservation| {
            let conditions = classified.conditions.get(&row.key);
            !waits_for_lock(row) && conditions.is_some_and(|found| found.contains(&ActivityCondition::Blocked))
        };
        let polls = TwoPolls::new(before, &watch.scope_id, &at);
        let takes_too_long = |row: &ActivityObservation| {
            let conditions = classified.conditions.get(&row.key);
            conditions.is_some_and(|found| found.contains(&ActivityCondition::LongRunning))
                && running_limit_ms(row, policy, &long).is_some_and(|limit| is_long_at_work(row, before, &watch, limit))
        };
        let all_along = AllAlong::of(requests(), &long, takes_too_long);
        let polls = polls.and_all_along(&all_along);
        let longest = longest_of_each(frame.index(), sees_all_waits, blocked_without_lock, |row| {
            batch.is_ongoing(&blocked(&row.key))
        });
        for row in rows.iter().map(|row| row.observation) {
            if !frame.has_session_generation_authority(&row.key.session) {
                continue;
            }
            let conditions = classified.conditions.get(&row.key);
            let uncertain = uncertain_blocking.contains(&row.key);
            let mut signals = signals(row, conditions, uncertain, policy, source.target.engine());
            let its_client =
                signals.iter().find(|signal| signal.waits_for_client()).map(|signal| signal.declared().limit);
            let client_says_why = its_client.is_some_and(|limit| client_says_why(row, limit, polls, &long))
                || batch.ongoing().any(|episode| episode.signal.waits_for_client() && episode.is_shown_by(&row.key));
            signals.retain(|signal| {
                let speaks_for_others = longest.contains(&row.key) || *signal != blocked(&row.key);
                let limit = running_limit_ms(row, policy, &long);
                let covered = matches!(signal, DiagnosticSignal::Activity { condition, .. }
                    if waits.cover(*condition, row, limit)
                        || *condition == ActivityCondition::LongRunning && (client_says_why || !takes_too_long(row)));
                batch.is_ongoing(signal) || speaks_for_others && !covered
            });
            of_requests.extend(signals.into_iter().map(|signal| (signal, row)));
        }
        let ongoing: Vec<_> = batch.ongoing().collect();
        let elsewhere = on_this_server
            .map(|others| one_target::Elsewhere::new(others, (&frame, &waits), of_requests.clone(), polls, &long));
        cases.extend(waits::of_requests(of_requests, polls, &long, &ongoing));
        let is_open = |case: &waits::Seen<'_>| waits::is_open(case, &ongoing);
        let names = |case: &waits::Seen<'_>, row: &ActivityObservation| match case.wait.contended() {
            Some(contended) => has_most_of(frame.index(), &contended, row),
            None => matches!(case.wait, DiagnosticSignal::LockWait { .. }) && waits.end_with(case.shown_by, row),
        };
        let Sorted { mut cases, others } = worth_a_case(cases, is_open, names, sees_all_waits, polls, &mut watch);
        let mut at_the_server = Vec::new();
        cases.retain(|case| {
            let Some(elsewhere) = &elsewhere else { return true };
            let Some(open) = ongoing.iter().copied().find(|episode| episode.signal == case.wait) else {
                return !elsewhere.has(case, &at);
            };
            let other = elsewhere.at_the_server(case, &at);
            let stays = other.is_none();
            at_the_server.extend(other.map(|other| (open, other)));
            stays
        });
        let owner = culprit_portable_roster::profile_for_id(&source.target.engine());
        let owner = owner.ok_or_else(|| culprit_model::locate_error!(invalid()))?;
        too_short = short_waits(&(&frame).into(), &others, input, &at, owner)?;
        let mut lock_cases = Vec::new();
        for waits::Seen { wait: signal, shown_by: row, waiting, counted } in cases {
            let reference = frame.references().get(&row.key).copied();
            let reference = reference.ok_or_else(|| culprit_model::locate_error!(invalid()))?;
            let (mut lock_case, mut question) = (None, None);
            let is_followed = batch.observe(&signal, reference, |episode, before| {
                if matches!(episode.signal, DiagnosticSignal::LockWait { .. }) {
                    let (id, first_seen_at) = (episode.id.clone(), episode.first_seen_at.clone());
                    lock_case = Some(LockCase { id, first_seen_at, waiting: waiting.clone(), counted });
                }
                if let Some(queue) = unnamed.of(&signal) {
                    episode.queue = Some(queue.clone());
                }
                episode.count_sample(&waiting, &long, all_along.polls_before(&waiting), &watch);
                if episode.signal.asks_about_others() {
                    episode.can_be_named_later = waiting.iter().any(|row| row.can_be_named_later());
                    if before.is_none() {
                        let contended = signal.contended();
                        let earlier = earlier_texts(&watch, &(&frame).into(), &row.key, contended.as_ref())?;
                        episode.has_every_text = earlier.as_ref().is_some_and(|earlier| earlier.has_every_text);
                        episode.earlier_texts = earlier.map(|earlier| earlier.capture);
                    }
                }
                match episode.plan_focus(source, row, reference)? {
                    DiagnosticFocusPlan::Ready(focus) => question = Some((episode.id.clone(), *focus)),
                    DiagnosticFocusPlan::Unavailable(issue) if before.is_none() => {
                        episode.analysis = DiagnosticAnalysisStatus::Unresolved;
                        episode.issue = Some(issue);
                    }
                    // A later incomplete token cannot revoke an already owed question about the pinned original.
                    // The eventual native reader still verifies its original participant and current ownership.
                    DiagnosticFocusPlan::Unavailable(_) => (),
                    DiagnosticFocusPlan::NotRequired => (),
                }
                Ok(())
            })?;
            if is_followed {
                lock_cases.extend(lock_case);
                focuses.extend(question);
            }
        }
        for (episode, other) in unnamed.joined(&ongoing) {
            if lock_cases.iter().any(|case| case.id == other.id) {
                let proof = DiagnosticRecoveryProof::CompleteScope { capture: input.clone() };
                batch.goes_on_in(episode, other, proof);
            }
        }
        for (episode, other) in at_the_server {
            batch.goes_on_at_the_server(episode, other);
        }
        speak_for(&mut watch, &lock_cases, rows.iter().map(|row| row.observation));
    }
    let mut batch = batch.watched(watch.clone());
    let clock_went_back = batch.clock_went_back();
    batch.review_absences(is_unseen_for_long, |episode| {
        if let Some(ended) = ended_by_restart(episode) {
            let issue = (episode.owes_primary_analysis() && !was_answered(episode)).then(|| too_late(episode));
            return Some(Absence { miss: Miss::Over(ended), issue });
        }
        if !can_be_followed || !episode.scope.same_member(&scope) {
            return None;
        }
        // Only a missing actor in a complete native inventory can prove recovery.
        let is_about_these = episode.history().is_known_in(&scope);
        let gone = is_about_these && episode.has_ended(&frame, &waits);
        // A wait that comes and goes isn't over because one poll missed it.
        let is_still_open = episode.seen_waits().is_some_and(|case| !is_over(case, &watch))
            || episode.long_runs().is_some_and(|case| !runs_are_over(case, &watch));
        if gone && !clock_went_back && is_still_open {
            return None;
        }
        let issue = if gone {
            stays_unanswered(episode)
        } else {
            matches!(&episode.signal, DiagnosticSignal::Activity { policy: original, .. } if original != policy)
                .then_some(DiagnosticAnalysisIssue::PolicyChanged)
        };
        let request_goes_on = || episode.signal.seen_by_read().is_some_and(|seen| frame.row(seen.key).is_some());
        let miss = if gone {
            Miss::Over(DiagnosticRecoveryProof::CompleteScope { capture: input.clone() })
        } else if is_about_these && request_goes_on() {
            Miss::RequestGoesOn
        } else {
            Miss::without_proof(is_about_these.then(|| ReadLacks::of_poll(native)).flatten())
        };
        Some(Absence { miss, issue })
    });
    Ok(DiagnosticObservationUpdate { short_waits: too_short, ..batch.finish()?.with_focuses(focuses) })
}

/// A request that ended can't be read any more. What an earlier read found or brought back still counts.
fn was_answered(episode: &DiagnosticEpisode) -> bool {
    episode.analysis == DiagnosticAnalysisStatus::Collecting
        || episode.analysis == DiagnosticAnalysisStatus::Partial && episode.brought_something()
}

/// Why nobody can ask about a request that ended. If a question ran out of time before, that stays the reason.
fn too_late(episode: &DiagnosticEpisode) -> DiagnosticAnalysisIssue {
    let late = episode.issue.clone().filter(DiagnosticAnalysisIssue::is_not_in_time);
    late.unwrap_or(DiagnosticAnalysisIssue::NativeContextGone)
}

/// Why nobody will answer the question of an incident that is over. `None` if it has an answer or can still get one.
fn stays_unanswered(episode: &DiagnosticEpisode) -> Option<DiagnosticAnalysisIssue> {
    (episode.owes_primary_analysis() && !was_answered(episode) && !can_still_ask(episode)).then(|| too_late(episode))
}

/// Who blocked whom is in the poll. The question about it also brings the statements, and a server that remembers them
/// answers that after the wait is over. What only a later read shows is over in moments, and its question can be in the
/// queue by then. The server says itself what is left of it.
fn can_still_ask(episode: &DiagnosticEpisode) -> bool {
    let not_asked = matches!(episode.analysis, DiagnosticAnalysisStatus::Pending | DiagnosticAnalysisStatus::Deferred);
    not_asked && (episode.can_be_named_later || episode.signal.seen_by_read().is_some())
}

fn signals(
    row: &ActivityObservation,
    conditions: Option<&Vec<ActivityCondition>>,
    uncertain_blocking: bool,
    policy: &ActivityPolicy,
    engine: culprit_model::EngineId,
) -> Vec<DiagnosticSignal> {
    if !crate::engines::signals::is_of_here(row) {
        return Vec::new();
    }
    let mut signals = Vec::new();
    for condition in conditions.into_iter().flatten() {
        if *condition == ActivityCondition::Blocked
            && row.blocking_status == ActivityBlockingStatus::Unknown
            && row.waiting_on_lock != Some(true)
            || *condition == ActivityCondition::IdleBlocker && uncertain_blocking
        {
            continue;
        }
        signals.push(DiagnosticSignal::Activity {
            key: row.key.clone(),
            condition: *condition,
            policy: policy.clone(),
        });
    }
    if row.key.request.is_none() {
        return signals;
    }
    let own = crate::own_policies(&engine);
    let native_wait = row.request_wait().and_then(|wait| wait.native_type.as_deref());
    if native_wait.and_then(|native| own.wait_rules.mechanism(native)) == Some(WaitMechanism::ClientResultOutput) {
        signals.push(DiagnosticSignal::ClientResultOutput {
            key: row.key.clone(),
            statement_identity: row.statement_identity.clone(),
            client: row.wait_for_client(),
        });
    }
    // The lock waits of a poll are read together, because a chain is one case.
    signals.extend(crate::engines::signals::seen_in(&engine, row).into_iter().map(DiagnosticSignal::own));
    signals
}

fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}

#[cfg(test)]
mod tests;
