//! Who held up a statement that was slow or that failed. The measurements of an hour only say that it waited, and an error
//! only that it didn't get a lock. Another read can have seen it wait, and then it also saw for whom.
use super::{Case, DerivedActor, DerivedWaitEdge, Statement, history::is_counted_as, looks::shown_at};
use culprit_check_kit::{
    recorded_statement::RecordedStatements,
    sections::failures::{LockFailure, RecordedFailure},
};
use culprit_model::{
    Counter, GrammarProfile, NativeQueryIdentity, Result, UtcInstant, WaitClass,
    derived_diagnosis::DerivedClaimKind,
    finding::FindingStatement,
    i18n::{Message, MessageValue},
    message,
    plan::DefinitionPayload,
    sql::statement_body_for_grammar,
    workload::share::WorkMeasure,
};
use culprit_protocol::{
    activity::ActivityWaitOwner,
    blocking::{BlockingClassifier, SeenWait},
    derived_diagnosis::{
        explanation::IncidentExplanation,
        participants::{DerivedHistoryMatch as History, DerivedParticipant, DerivedParticipants},
        responsibility::Responsibility,
    },
};
use std::{borrow::Cow, cmp::Reverse, time::Duration};

/// So many of the waits that were seen go into one case.
const MOST_WAITS: usize = 3;
/// A wait that was seen longer before the error was another one.
const JUST_BEFORE: Duration = Duration::from_secs(60);
/// With so much of its time in locks, they are what made it slow.
const MOSTLY_LOCKS: f64 = 0.5;

/// The waits of one statement, as polls or the incidents about them saw them.
#[derive(Default)]
pub(super) struct HeldUp<'a> {
    /// The one in which it had waited longest comes first.
    waits: Vec<Wait<'a>>,
}

struct Wait<'a> {
    waited: Option<Counter>,
    at: UtcInstant,
    taken: Cow<'a, DerivedParticipants>,
}

impl<'a> HeldUp<'a> {
    /// `seen` already says which recorded query each participant was running. Queries that only have the same hash don't
    /// count, because they can be other statements.
    pub(super) fn of(queries: &[&NativeQueryIdentity], seen: &'a [SeenWait]) -> Self {
        Self::of_whoever(seen, |entry| was_running(entry, queries))
    }

    fn of_whoever(seen: impl IntoIterator<Item = &'a SeenWait>, ran_it: impl Fn(&DerivedParticipant) -> bool) -> Self {
        Self::longest_first(seen.into_iter().filter_map(|wait| {
            let took_part = wait.taken.entries.iter().filter(|entry| entry.is_victim());
            let waited = took_part.filter(|entry| ran_it(entry));
            let waited = waited.map(|entry| waited_ms(&wait.taken, entry)).max()?;
            Some(Wait { waited, at: wait.at.clone(), taken: Cow::Borrowed(&wait.taken) })
        }))
    }

    /// The waits of these runs right before they failed, as other incidents show them. Only a run whose own error says that
    /// it didn't get a lock has any. An incident can go on for hours, so of each one only the last such moment counts.
    /// Whoever held a lock at another time has nothing to do with it.
    fn before_failing(
        failed: &[RecordedFailure<'_>],
        incidents: impl IntoIterator<Item = &'a DerivedParticipants>,
        grammar: &GrammarProfile,
        classifier: &(impl BlockingClassifier + ?Sized),
    ) -> Self {
        let failed: Vec<_> = failed.iter().filter(|failed| failed.lock.is_some()).collect();
        Self::longest_first(incidents.into_iter().filter_map(|taken| {
            let waits = taken.edges.iter().filter(|edge| is_for_a_lock(edge, classifier)).filter_map(|edge| {
                let (at, waiter) = (UtcInstant::parse(&edge.observed_at).ok()?, taken.get(&edge.waiter)?);
                failed.iter().any(|failed| failed_after(failed, &at, waiter, grammar)).then_some((at, edge))
            });
            let mut waits: Vec<_> = waits.collect();
            waits.sort_by(|(one, _), (other, _)| other.cmp(one));
            waits.into_iter().find_map(|(at, edge)| {
                let then = shown_at(taken, &edge.waiter, &edge.observed_at)?;
                Some(Wait { waited: edge.elapsed_ms, at, taken: Cow::Owned(then) })
            })
        }))
    }

    fn longest_first(waits: impl IntoIterator<Item = Wait<'a>>) -> Self {
        let mut waits: Vec<_> = waits.into_iter().collect();
        waits.sort_by(|one, other| (Reverse(one.waited), &one.at).cmp(&(Reverse(other.waited), &other.at)));
        Self { waits }
    }

    /// The case is about its own statement. So of those who held it up, only as many are added as leave the statement
    /// in the case the way it is.
    pub(super) fn add_to(&self, case: Case, rule: Responsibility) -> Result<(Case, Option<Message>)> {
        let (case, is_known) = self.join(case, rule)?;
        Ok((case, is_known.then(|| self.sentence())))
    }

    /// Whether anybody could be added.
    fn join(&self, case: Case, rule: Responsibility) -> Result<(Case, bool)> {
        let alone = case.clone().judge(rule).participants;
        let is_kept = |judged: &DerivedParticipants| {
            alone.entries.iter().all(|own| judged.entries.iter().any(|entry| entry.statements == own.statements))
        };
        for count in (1..=self.waits.len().min(MOST_WAITS)).rev() {
            let mut with_blockers = case.clone();
            for wait in &self.waits[..count] {
                with_blockers.merge(wait.taken.clone().into_owned())?;
            }
            if is_kept(&with_blockers.clone().judge(rule).participants) {
                return Ok((with_blockers, true));
            }
        }
        Ok((case, false))
    }

    /// The polls see only a few of the waits of an hour.
    fn sentence(&self) -> Message {
        let polls = self.waits.len();
        let longest = self.waits.first().and_then(|wait| wait.waited);
        let seen = match longest {
            Some(longest) => message!(
                "view.case.seen_waiting_for",
                n = polls,
                count = polls,
                longest = MessageValue::Duration(longest.get() as f64)
            ),
            None => message!("view.case.seen_waiting", n = polls, count = polls),
        };
        Message::paragraph(vec![seen, message!("view.case.seen_waiting.others")])
    }
}

/// Adds who held up the statement that an incident is about. Its counters show that it waited for locks, `waited` are the
/// names under which the server counts it, and `seen` are the waits that polls saw in that time.
pub fn of_waiting_statement<'a>(
    mut said: IncidentExplanation,
    waited: &[&NativeQueryIdentity],
    engine: &dyn RecordedStatements,
    rule: Responsibility,
    seen: impl IntoIterator<Item = &'a SeenWait>,
) -> Result<IncidentExplanation> {
    let mut case = Case::default();
    case.merge(std::mem::take(&mut said.participants))?;
    let ran_it = |entry: &DerivedParticipant| {
        let is_it = |known: &Statement| waited.iter().any(|one| is_counted_as(one, engine, entry, known.statement()));
        entry.statements.iter().any(is_it)
    };
    let (case, who_held_it_up) = HeldUp::of_whoever(seen, ran_it).add_to(case, rule)?;
    if let Some(sentence) = who_held_it_up {
        said.claim(DerivedClaimKind::Observed, sentence);
    }
    said.participants = case.participants;
    Ok(said)
}

/// Adds who held the lock to an incident of failed runs. That takes both: the server's own error says that the statement
/// didn't get a lock, and another incident of the same database shows it waiting right before. Without such a wait, the
/// answer says what is missing.
///
/// `failed` are the failures of the incident, the one that it is told by first. `rule` is what the incident declared, and
/// `incidents` are the ones that were answered last.
pub fn of_failed_runs<'a>(
    mut said: IncidentExplanation,
    failed: &[RecordedFailure<'_>],
    grammar: &GrammarProfile,
    classifier: &(impl BlockingClassifier + ?Sized),
    rule: Responsibility,
    incidents: impl IntoIterator<Item = &'a DerivedParticipants>,
) -> Result<IncidentExplanation> {
    let Some((lock, names_everybody)) = failed.first().and_then(|one| Some((one.lock?, one.deadlock.is_some()))) else {
        return Ok(said);
    };
    let held_up = HeldUp::before_failing(failed, incidents, grammar, classifier);
    let mut case = Case::default();
    case.merge(std::mem::take(&mut said.participants))?;
    let (case, is_known) = held_up.join(case, rule)?;
    said.participants = case.participants;
    if is_known {
        said.claim(DerivedClaimKind::Observed, message!("view.case.waited_before_failing"));
    } else if held_up.waits.is_empty() && !names_everybody {
        said.add_limitation(match lock {
            LockFailure::NotInTime => message!("view.case.limit.lock_holder_unseen"),
            LockFailure::Deadlock => message!("view.case.limit.deadlock_unseen"),
        });
    }
    Ok(said)
}

/// Whether this is the run that failed. The error and the wait have the same text in the same database, a moment apart. If
/// the log has the number of the session, it's the same one too. That alone would prove nothing, because the numbers are
/// given again. The log of a server has the failures of all its databases, and many of them can run the same text.
fn failed_after(
    failed: &RecordedFailure<'_>,
    waited_at: &UtcInstant,
    waiter: &DerivedParticipant,
    grammar: &GrammarProfile,
) -> bool {
    let failed_at = failed.at.and_then(|at| UtcInstant::parse(at).ok());
    // Whoever waited after the error was another run.
    let later = failed_at.and_then(|at| (at.datetime() - waited_at.datetime()).to_std().ok());
    if later.is_none_or(|later| later > JUST_BEFORE) {
        return false;
    }
    let is_its_session = failed.session.is_none_or(|number| session_number(waiter) == Some(number));
    let database = failed.database.filter(|name| !name.is_empty());
    let was_there = |name| waiter.sightings.iter().any(|seen| seen.database.as_deref() == Some(name));
    let text = failed.statement.and_then(|statement| own_text(statement, grammar));
    let running = waiter.statements.iter().filter(|known| !matches!(known, Statement::Previous { .. }));
    let mut texts = running.filter_map(|known| own_text(&known.statement().sql, grammar));
    is_its_session && database.is_some_and(was_there) && text.is_some_and(|text| texts.any(|other| other == text))
}

fn session_number(waiter: &DerivedParticipant) -> Option<&str> {
    match waiter.actor.as_ref()? {
        DerivedActor::Activity(key) | DerivedActor::Shared { key, .. } => Some(&key.session.id),
        DerivedActor::WaitOwner(ActivityWaitOwner::Session { id, .. }) => Some(id),
        DerivedActor::WaitOwner(_) => None,
    }
}

/// If the server has no name for the wait, the mode in which it was asked for shows that it is a lock.
fn is_for_a_lock(edge: &DerivedWaitEdge, classifier: &(impl BlockingClassifier + ?Sized)) -> bool {
    edge.wait_type.as_deref().map_or(edge.mode.is_some(), |wait| classifier.is_lock_wait_type(wait))
}

/// The statement itself. A log can have the list of its parameters before it, and other reads only the statement. A text
/// that was cut could belong to several.
fn own_text<'t>(sql: &'t DefinitionPayload, grammar: &GrammarProfile) -> Option<&'t str> {
    let text = statement_body_for_grammar(sql.whole_text()?, grammar);
    let text = text.trim_end_matches(|last: char| last.is_whitespace() || last == ';');
    (!text.is_empty()).then_some(text)
}

/// Whether waits for locks are what made the statement stand out.
pub fn waited_for_locks(recorded: &FindingStatement) -> bool {
    let locks = WorkMeasure::Wait { class: WaitClass::Lock };
    let work = recorded.statement.work();
    let waited = work.elapsed_ms.zip(work.amount(locks));
    recorded.shares.iter().any(|share| share.measure == locks)
        || waited.is_some_and(|(elapsed, waited)| waited > elapsed * MOSTLY_LOCKS)
}

fn was_running(entry: &DerivedParticipant, queries: &[&NativeQueryIdentity]) -> bool {
    entry.statements.iter().any(
        |known| matches!(&known.statement().history, Some(History::Exact { query, .. }) if queries.contains(&query)),
    )
}

fn waited_ms(taken: &DerivedParticipants, entry: &DerivedParticipant) -> Option<Counter> {
    let edges = taken.edges.iter().filter(|edge| edge.waiter == entry.id()).filter_map(|edge| edge.elapsed_ms);
    let waits = entry.sightings.iter().filter_map(|sighting| sighting.wait.as_ref()?.elapsed_ms);
    edges.chain(waits).max()
}

#[cfg(test)]
mod tests;
