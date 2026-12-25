//! What a reader sees of a case first: who is responsible, how sure that is, and how much it cost. None of it depends on
//! a hypothesis.
use super::{Case, DerivedParticipant, Role, Statement, Status, words};
use culprit_check_kit::{severity_score, share_score};
use culprit_model::{
    Counter, Severity,
    finding::Confidence,
    i18n::{Message, MessageValue},
    message,
};
use culprit_protocol::derived_diagnosis::{
    CaseVerdict, DerivedConfidence, DerivedImpact, DerivedWaiting, participants::DerivedParticipants,
};
use std::collections::BTreeMap;

/// All waiting of one moment added up. So much of it counts as much as a statement that did all the work of its hour.
const WAITED_LIKE_ALL_WORK_MS: f64 = 5.0 * 60_000.0;
/// More of them would repeat what stands with each participant.
const MOST_REASONS: usize = 6;
/// So many are named in the headline.
const MOST_NAMES: usize = 3;

#[derive(Default)]
struct Moment {
    requests: u32,
    waited_ms: u64,
}

/// `case` is as it is saved, so nothing is said that it no longer holds.
pub(super) fn verdict(case: &Case, impact: DerivedImpact) -> CaseVerdict {
    let status = case.attribution();
    CaseVerdict {
        status,
        headline: headline(case, status, impact.waiting.as_ref()),
        confidence: DerivedConfidence { level: level(status), reasons: reasons(&case.participants, status) },
        impact,
    }
}

/// How sure the reader can be of who or what is responsible.
fn level(status: Status) -> Confidence {
    match status {
        Status::StatementConfirmed | Status::PartConfirmed => Confidence::High,
        Status::Narrowed | Status::CandidatesOnly | Status::ActorOnly => Confidence::Medium,
        Status::Unestablished => Confidence::Low,
    }
}

fn reasons(case: &DerivedParticipants, status: Status) -> Vec<culprit_model::LocalizedText> {
    let mut reasons = vec![words::status(status)];
    let had_part = |entry: &&DerivedParticipant| {
        entry.roles.iter().any(|role| !matches!(role, Role::Affected | Role::IntermediateBlocker | Role::Context))
    };
    for entry in case.entries.iter().filter(had_part) {
        let statements = entry.statements.iter().flat_map(|statement| match statement {
            Statement::Supported { .. } | Statement::Responsible { .. } => words::statement(statement),
            Statement::Suffered { .. } | Statement::Current { .. } | Statement::Previous { .. } => Vec::new(),
        });
        let narrowed = entry.narrowed.iter().map(words::narrowed);
        for reason in statements.chain(narrowed).chain(entry.unproven.iter().map(words::unproven)) {
            if !reasons.contains(&reason) {
                reasons.push(reason);
            }
        }
    }
    reasons.truncate(MOST_REASONS);
    reasons.into_iter().map(Into::into).collect()
}

pub(super) fn impact(case: &DerivedParticipants) -> DerivedImpact {
    let mut moments: BTreeMap<&str, Moment> = BTreeMap::new();
    let mut longest: Option<Counter> = None;
    let waits = |entry: &&DerivedParticipant| entry.is(Role::Affected) || entry.is(Role::IntermediateBlocker);
    for entry in case.entries.iter().filter(waits) {
        // One request can stand in a sighting and in several edges of the same moment.
        let mut at: BTreeMap<&str, Option<Counter>> = BTreeMap::new();
        for seen in &entry.sightings {
            if let Some(wait) = &seen.wait {
                let waited = at.entry(&seen.observed_at).or_default();
                *waited = (*waited).max(wait.elapsed_ms);
            } else if seen.waited == Some(true) {
                at.entry(&seen.observed_at).or_default();
            }
        }
        for edge in case.edges.iter().filter(|edge| edge.waiter == entry.id()) {
            let waited = at.entry(&edge.observed_at).or_default();
            *waited = (*waited).max(edge.elapsed_ms);
        }
        for (at, waited) in at {
            let moment = moments.entry(at).or_default();
            moment.requests += 1;
            moment.waited_ms = moment.waited_ms.saturating_add(waited.map_or(0, Counter::get));
            longest = longest.max(waited);
        }
    }
    for wait in &case.shared_waits {
        let requests = wait.by_type.iter().map(|kind| kind.waiters).fold(0, u32::saturating_add);
        let moment = moments.entry(&wait.observed_at).or_default();
        // Some of them are participants as well.
        moment.requests = moment.requests.max(requests);
        moment.waited_ms = moment.waited_ms.max(wait.longest_ms.map_or(0, Counter::get));
        longest = longest.max(wait.longest_ms);
    }
    let most = moments.iter().filter(|(_, moment)| moment.requests > 0).max_by_key(|(_, moment)| moment.requests);
    let waiting = most.map(|(at, moment)| DerivedWaiting {
        observed_at: (*at).to_owned(),
        requests: moment.requests,
        at_least: case.omitted_entries > 0,
        longest_ms: longest,
    });
    let waited = moments.values().map(|moment| moment.waited_ms).max().unwrap_or_default();
    DerivedImpact { score: score(longest.map(|_| waited)), waiting, shares: Vec::new() }
}

/// Incidents and findings are ranked together, so both keep to the same scale.
pub(super) fn within_scale(score: f64) -> f64 {
    if score.is_finite() { score.clamp(0.0, 100.0) } else { 0.0 }
}

/// `None` if nobody measured how long it took.
fn score(waited_ms: Option<u64>) -> f64 {
    match waited_ms {
        Some(waited) => share_score(waited as f64 / WAITED_LIKE_ALL_WORK_MS),
        None => severity_score(Severity::Medium),
    }
}

fn headline(judged: &Case, status: Status, waiting: Option<&DerivedWaiting>) -> Option<Message> {
    let case = &judged.participants;
    if status == Status::PartConfirmed
        && let Some(part) = case.parts.first()
    {
        return words::responsible_part(part, case).into_iter().next();
    }
    let role = [Role::HeadBlocker, Role::LastKnownBlocker, Role::Holder]
        .into_iter()
        .find(|role| case.entries.iter().any(|entry| entry.is(*role)));
    let Some(role) = role else {
        let ring: Vec<_> = case.entries.iter().filter(|entry| judged.ring_at(entry.id()).is_some()).collect();
        return (!ring.is_empty()).then(|| message!("view.case.headline.ring", who = names(&ring)));
    };
    let ends: Vec<_> = case.entries.iter().filter(|entry| entry.is(role)).collect();
    let who = names(&ends);
    let kept_waiting = match waiting {
        None => message!("view.case.headline.waited_for", who = who),
        Some(DerivedWaiting { requests, longest_ms, .. }) => {
            let count = MessageValue::Count(f64::from(*requests));
            match longest_ms {
                None => message!("view.case.headline.kept_waiting", who = who, n = *requests, count = count),
                Some(longest) => message!(
                    "view.case.headline.kept_waiting_for",
                    who = who,
                    n = *requests,
                    count = count,
                    longest = MessageValue::Duration(longest.get() as f64)
                ),
            }
        }
    };
    Some(match role {
        Role::LastKnownBlocker => Message::paragraph(vec![kept_waiting, message!("view.case.headline.may_go_on")]),
        _ => kept_waiting,
    })
}

fn names(entries: &[&DerivedParticipant]) -> Message {
    let mut names: Vec<_> = entries.iter().take(MOST_NAMES).map(|entry| words::who(entry)).collect();
    if entries.len() > MOST_NAMES {
        let more = entries.len() - MOST_NAMES;
        names.push(message!("view.case.headline.more", n = more, count = MessageValue::Count(more as f64)));
    }
    Message::list(names)
}

#[cfg(test)]
mod tests;
