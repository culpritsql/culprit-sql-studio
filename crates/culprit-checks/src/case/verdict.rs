//! What a reader sees of a case first: who is responsible, how sure that is, and how much it cost. None of it depends on
//! a hypothesis.
use super::{
    Case, DerivedParticipant, DerivedWhen, Role, Status,
    attribution::End,
    end_counts::held_together,
    looks::waiters,
    still_waiting::StillWaiting,
    unnamed::{can_be_unnamed, is_unnamed},
    words,
};
use culprit_check_kit::{presentation::few::first_of, severity_score, share_score};
use culprit_model::{
    Counter, NativeIdentity, Severity, Unit,
    finding::Confidence,
    i18n::{Message, MessageValue},
    message,
    plan::ActivityClient,
    time::ObservationBounds,
    workload::{
        family::{FamilyMember, StatementFamily},
        share::RecordedShare,
    },
};
use culprit_protocol::{
    EvidenceOrigin, UnknownWaitOwner,
    blocking::{Contended, KnownClient},
    derived_diagnosis::{
        CaseVerdict, DerivedConfidence, DerivedImpact, DerivedWaiting,
        participants::{
            DerivedEndCount, DerivedParticipantStatement, DerivedParticipants, DerivedStatementIdentity,
            DerivedWaitBlocker,
        },
        responsibility::{Responsibility, StatementEvidence},
    },
};
use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet},
};

/// So much time counts as all the work of an hour, whether it's the waiting of one moment added up or the time of one
/// statement. In an hour in which less ran, even most of it is little.
const ALL_WORK_MS: f64 = 5.0 * 60_000.0;
/// More of them would repeat what stands with each participant.
const MOST_REASONS: usize = 6;

#[derive(Default)]
pub(super) struct Moment {
    requests: u32,
    pub(super) waited_ms: u64,
    pub(super) longest_ms: Option<Counter>,
    /// The server counted them. It can leave some out, and then nobody knows how many.
    is_counted: bool,
}

/// Who waited at each time, and what all of it amounts to.
pub(super) struct Waits {
    moments: BTreeMap<String, Moment>,
    /// The longest wait that anything read shows, as long as the same ones held the others up.
    longest_ms: Option<Counter>,
    impact: DerivedImpact,
}

/// `case` is as it is saved, so nothing is said that it no longer holds.
pub(super) fn verdict(case: &Case, waits: Waits, rule: Responsibility) -> CaseVerdict {
    let status = case.attribution();
    CaseVerdict {
        status,
        headline: headline(case, status, &waits),
        confidence: DerivedConfidence {
            level: level(status, case, rule),
            reasons: reasons(case, status, &waits, rule),
        },
        impact: waits.impact,
    }
}

/// How sure the reader can be of who or what is responsible. A deadlock that the server reported is its own verdict.
fn level(status: Status, case: &Case, rule: Responsibility) -> Confidence {
    let is_reported = |(when, ring): (&DerivedWhen, Vec<_>)| case.participants.server_reported(&ring, when);
    match status {
        Status::StatementConfirmed | Status::PartConfirmed => Confidence::High,
        Status::Ring if case.participants.last_ring().is_some_and(is_reported) => Confidence::High,
        Status::Narrowed | Status::CandidatesOnly | Status::Ring | Status::ActorOnly => Confidence::Medium,
        // The title names it, and the server itself reported it.
        Status::Unestablished if matches!(rule, Responsibility::ItsSubject) => Confidence::High,
        Status::Unestablished => Confidence::Low,
    }
}

/// Whoever only had a part in it, such as a session that wrote much of a log, isn't known to be the reason. The answer says
/// so, instead of calling it responsible.
fn contributed(case: &DerivedParticipants, ends: &[End<'_>], status: Status) -> Option<Message> {
    let known = || ends.iter().filter(|end| end.status() == status);
    let only_contributed = |end: &End| end.role == Role::Contributor || end.is_likely_part();
    if status != Status::ActorOnly || !known().all(only_contributed) {
        return None;
    }
    // Once the server itself showed it for somebody, whoever only likely had a part isn't counted among them.
    let is_likely = known().all(End::is_likely_part);
    let told = || known().filter(|end| is_likely || !end.is_likely_part());
    let sessions: BTreeSet<_> = told().map(|end| end.entry.id()).collect();
    let is_told =
        |counted: &&DerivedEndCount| counted.role == Role::Contributor && told().any(|end| *end.when == counted.when);
    let counted = case.counted_ends.iter().filter(is_told);
    let counted = counted.filter_map(|counted| usize::try_from(counted.count).ok()).max();
    let sessions = sessions.len().max(counted.unwrap_or(0));
    let is_one_of_them = sessions > 1 && known().all(End::was_on_affected_object);
    Some(if is_one_of_them { words::one_contributed(sessions) } else { words::contributed(sessions, is_likely) })
}

/// Only what counts for the time at which somebody was the end of a wait. The strongest come first.
fn reasons(case: &Case, status: Status, waits: &Waits, rule: Responsibility) -> Vec<culprit_model::LocalizedText> {
    let mut ends = case.ends();
    ends.sort_by_key(|end| Reverse(end.status()));
    let is_about_its_work = status == Status::StatementConfirmed
        && case.confirmed_by().iter().all(|proof| *proof == StatementEvidence::MeasuredWork);
    let mut reasons = match (status, rule) {
        // That's more than not knowing who it was.
        (Status::Unestablished, _) if ends.iter().any(|end| is_unnamed(end.entry)) => {
            vec![message!("view.case.who.unnamed_prepared")]
        }
        (
            Status::Unestablished,
            Responsibility::OneOf { unknown, .. }
            | Responsibility::Contributors { open: unknown }
            | Responsibility::Unnamed { missing: unknown },
        ) => {
            vec![words::status(status), why_nobody_is_named(&case.participants).map_or_else(unknown, |(_, why)| why)]
        }
        (Status::Unestablished, Responsibility::Nobody { reason }) => vec![reason()],
        // Its title names what has to change.
        (Status::Unestablished, Responsibility::ItsSubject) => Vec::new(),
        (_, Responsibility::Contributors { open }) => vec![words::status(status), open()],
        (Status::CandidatesOnly, _) if case.likely_part().is_some() => vec![message!("view.case.status.part_likely")],
        _ if is_about_its_work => words::did_the_work(somebody_waited(&case.participants, waits)),
        _ => vec![contributed(&case.participants, &ends, status).unwrap_or_else(|| words::status(status))],
    };
    let same = can_be_unnamed(&case.participants);
    if !same.is_empty() {
        let who = first_of(same.iter().map(|name| MessageValue::name(name)).collect(), same.len(), false);
        reasons.push(message!("view.case.who.unnamed_can_be", n = same.len(), who = who));
    }
    if ends.iter().any(End::likely_had_some) {
        reasons.push(message!("view.case.held.why_likely"));
    }
    if ends.iter().any(End::was_on_affected_object) {
        reasons.push(message!("view.case.held.why_on_affected_object"));
    }
    reasons.extend(case.participants.small_holders.as_ref().map(words::small_holders));
    for End { entry, when, known, .. } in &ends {
        for reason in case.edges_to(entry, when).filter_map(|edge| words::concluded(edge.basis, words::who(entry))) {
            if !reasons.contains(&reason) {
                reasons.push(reason);
            }
        }
        // If its work is all that confirms somebody, the first sentence says it.
        let proven = known.proven.iter().filter(|_| !is_about_its_work);
        // An amount says nothing without its statement. So it's only told beside it.
        let supported = known.supported.iter().filter(|known| !words::is_only_an_amount(known));
        let statements = proven.chain(&known.disputed).chain(supported);
        let statements = statements.flat_map(|known| words::why(known, entry));
        let narrowed = known.narrowed.iter().map(|few| words::narrowed(few));
        let gaps = entry.unproven.iter().filter(|gap| gap.when.contains(when));
        for reason in statements.chain(narrowed).chain(gaps.map(|gap| words::unproven(&gap.reason))) {
            if !reasons.contains(&reason) {
                reasons.push(reason);
            }
        }
    }
    if reasons.is_empty() {
        // The title says it all. A limit alone would look like the answer to who is responsible.
        return Vec::new();
    }
    let limits = limits_of_the_look(&case.participants);
    reasons.truncate(MOST_REASONS - limits.len());
    reasons.into_iter().chain(limits).map(Into::into).collect()
}

/// Whether the case shows anybody who had to wait, also if nobody measured for how long.
fn somebody_waited(case: &DerivedParticipants, waits: &Waits) -> bool {
    waits.impact.waiting.is_some()
        || !case.edges.is_empty()
        || !case.shared_waits.is_empty()
        || case.entries.iter().any(DerivedParticipant::is_victim)
}

/// What nobody can know from evidence that isn't in a capture: the collector looks again and again, a scan or a live view
/// only once.
fn limits_of_the_look(case: &DerivedParticipants) -> Vec<Message> {
    let origins = || case.evidence().map(|receipt| receipt.origin).filter(|origin| *origin != EvidenceOrigin::Capture);
    if origins().next().is_none() {
        return Vec::new();
    }
    let seen_at_a_moment = case.entries.iter().any(|entry| !entry.sightings.is_empty())
        || !case.edges.is_empty()
        || !case.shared_waits.is_empty();
    let mut limits = vec![if seen_at_a_moment {
        message!("view.case.limit.one_look")
    } else {
        message!("view.case.limit.one_scan")
    }];
    if origins().any(|origin| origin == EvidenceOrigin::LiveView) {
        limits.push(message!("view.case.limit.only_in_this_view"));
    }
    limits
}

/// Everybody who was seen waiting, by the time of the look.
pub(super) fn moments(case: &DerivedParticipants) -> BTreeMap<String, Moment> {
    let mut moments: BTreeMap<String, Moment> = BTreeMap::new();
    let waits = |entry: &&DerivedParticipant| entry.is_victim() || entry.is(Role::IntermediateBlocker);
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
            let moment = moments.entry(at.to_owned()).or_default();
            moment.requests += 1;
            moment.waited_ms = moment.waited_ms.saturating_add(waited.map_or(0, Counter::get));
            moment.longest_ms = moment.longest_ms.max(waited);
        }
    }
    for wait in &case.shared_waits {
        let moment = moments.entry(wait.observed_at.clone()).or_default();
        // Some of them are participants as well.
        moment.requests = moment.requests.max(waiters(wait));
        moment.waited_ms = moment.waited_ms.max(wait.longest_ms.map_or(0, Counter::get));
        moment.longest_ms = moment.longest_ms.max(wait.longest_ms);
    }
    for seen in case.entries.iter().flat_map(|entry| &entry.sightings) {
        let Some(waiters) = seen.waiters else { continue };
        let moment = moments.entry(seen.observed_at.clone()).or_default();
        // Those who are named are in the count too.
        moment.is_counted |= waiters.at_least > 0;
        moment.requests = moment.requests.max(waiters.at_least);
        moment.waited_ms = moment.waited_ms.max(waiters.longest_ms.map_or(0, Counter::get));
        moment.longest_ms = moment.longest_ms.max(waiters.longest_ms);
    }
    moments.retain(|_, moment| moment.requests > 0);
    moments.values_mut().for_each(|moment| moment.is_counted |= case.misses_waiters);
    moments
}

impl Waits {
    /// `earlier` is what an answer about the same case said before. What was seen then still happened. `later` is how long
    /// the same requests had waited at the polls after it.
    pub(super) fn of(
        case: &DerivedParticipants,
        [mut shares, mut over_day]: [Vec<RecordedShare>; 2],
        earlier: Option<&DerivedImpact>,
        later: &[StillWaiting],
    ) -> Self {
        let moments = moments(case);
        let in_the_case = moments.values().filter_map(|moment| moment.longest_ms).max();
        let longest = in_the_case.max(later.iter().map(|later| later.longest_ms).max());
        let most = moments.iter().max_by_key(|(_, moment)| moment.requests);
        let mut waiting = most.map(|(at, moment)| DerivedWaiting {
            observed_at: at.clone(),
            requests: moment.requests,
            at_least: case.omitted_entries > 0 || moment.is_counted,
            longest_ms: longest,
        });
        let waited = moments.values().map(|moment| moment.waited_ms).chain(later.iter().map(|later| later.waited_ms));
        let waited = waited.max().unwrap_or_default();
        let mut score = score(longest.map(|_| waited), shares.iter().chain(&over_day));
        let is_measured = longest.is_some() || !shares.is_empty() || !over_day.is_empty();
        if let Some(DerivedImpact { score: before, waiting: seen, shares: had, over_day: had_over_day }) = earlier {
            // An answer that had measured nothing had only guessed how bad it is.
            if !had.is_empty()
                || !had_over_day.is_empty()
                || seen.as_ref().is_some_and(|seen| seen.longest_ms.is_some())
            {
                score = if is_measured { score.max(*before) } else { *before };
            }
            // If no hour of the statement can be read any more, the earlier answer still has its shares.
            if shares.is_empty() && over_day.is_empty() {
                (shares, over_day) = (had.clone(), had_over_day.clone());
            }
            let longest = seen.iter().chain(&waiting).filter_map(|waiting| waiting.longest_ms).max();
            waiting = seen.iter().chain(&waiting).rev().max_by_key(|waiting| waiting.requests).cloned();
            waiting.iter_mut().for_each(|waiting| waiting.longest_ms = longest);
        }
        let before = earlier.and_then(|earlier| earlier.waiting.as_ref()?.longest_ms);
        let for_the_same = later.iter().filter(|later| later.for_the_same).map(|later| later.longest_ms).max();
        let longest_ms = in_the_case.max(before).max(for_the_same);
        Self { moments, longest_ms, impact: DerivedImpact { score, waiting, shares, over_day } }
    }

    /// `None` if nobody was seen waiting at that time.
    fn at(&self, when: &DerivedWhen) -> Option<&Moment> {
        self.moments.iter().find(|(at, _)| when.is_look_at(at)).map(|(_, moment)| moment)
    }
}

/// Incidents and findings are ranked together, so both keep to the same scale.
pub(super) fn within_scale(score: f64) -> f64 {
    if score.is_finite() { score.clamp(0.0, 100.0) } else { 0.0 }
}

/// The score of a finding about what a statement did. A check compares it with the rest of its hour only.
pub(super) fn of_work(score: f64, statement: &StatementFamily) -> f64 {
    let Some(own_ms) = statement.work().elapsed_ms else { return score };
    let read = |member: &FamilyMember| {
        let intervals = member.periods.iter().map(|period| &period.interval);
        intervals.map(|interval| hours(&interval.from, &interval.until)).sum::<f64>()
    };
    let hours = statement.members.iter().map(read).fold(0.0, f64::max);
    if hours > 0.0 { score.min(share_score(own_ms / (ALL_WORK_MS * hours))) } else { score }
}

/// The part that the statement had, or how little that was.
fn weight(share: &RecordedShare) -> f64 {
    let read = f64::from(share.periods) / f64::from(share.expected_periods);
    let least = match share.measure.unit() {
        Unit::Ms => ALL_WORK_MS * hours(&share.from, &share.until) * read,
        _ => 0.0,
    };
    share.own / share.whole.max(least)
}

fn hours(from: &str, until: &str) -> f64 {
    let duration = ObservationBounds::new(from, until).and_then(|bounds| bounds.duration());
    duration.map_or(0.0, |duration| duration.as_secs_f64() / 3_600.0)
}

/// The worst of what was measured: `None` if nobody measured how long it took, and no share if nobody measured the work.
fn score<'s>(waited_ms: Option<u64>, shares: impl Iterator<Item = &'s RecordedShare>) -> f64 {
    let waited = waited_ms.map(|waited| waited as f64 / ALL_WORK_MS);
    let parts = waited.into_iter().chain(shares.map(weight));
    parts.map(share_score).reduce(f64::max).unwrap_or_else(|| severity_score(Severity::Medium))
}

/// How bad the answer about a wait will be of which only the time is known so far: that of all who wait, together.
pub(crate) fn of_waiting(waited_ms: Option<u64>) -> f64 {
    score(waited_ms, [].iter())
}

/// Who was the end of the wait at one time, with those who waited then. It is the time for which most is known. Somebody
/// else can have been the end at another time, and what is known of one of them says nothing about the other.
fn headline(judged: &Case, status: Status, waits: &Waits) -> Option<Message> {
    let case = &judged.participants;
    if let Some(untaken) = untaken_rows(case) {
        return Some(untaken);
    }
    let proven = || case.parts.iter().find(|part| !part.is_only_likely());
    if status == Status::PartConfirmed
        && let Some(part) = proven()
    {
        return words::responsible_part(part, case).into_iter().next();
    }
    if status == Status::Ring {
        return case.last_ring().map(|(when, ring)| {
            let of_others = |entry: &&DerivedParticipant| ring.iter().all(|member| member.id() != entry.id());
            let others = case.entries.iter().filter(of_others).any(|entry| case.waits_in_ring(entry.id(), when));
            let said = words::ring(&ring, when, names(&ring, exactly(ring.len())));
            if others { words::with_other_rings(said) } else { said }
        });
    }
    if let Some(part) = judged.likely_part() {
        return words::responsible_part(part, case).into_iter().next();
    }
    let ends = judged.ends();
    if ends.is_empty()
        && let Some((reason, _)) = why_nobody_is_named(case)
    {
        return unnamed_queue(waits, reason);
    }
    let place = |role: Role| match role {
        Role::HeadBlocker => 3,
        Role::LastKnownBlocker => 2,
        Role::Holder | Role::Retainer => 1,
        Role::IntermediateBlocker | Role::Contributor | Role::Affected | Role::Ended | Role::Context => 0,
    };
    let waited = |end: &End| waits.at(end.when).map_or(0, |moment| moment.requests);
    let rank = |end: &End| (end.status(), place(end.role), !end.is_likely_part(), waited(end));
    let is_end = |end: &&End| !matches!(end.role, Role::Contributor | Role::IntermediateBlocker);
    // Whoever had a part of what the others waited for isn't the end of a wait, but nobody is closer to it.
    let had_a_part = |end: &&End| end.role == Role::Contributor && held_together(&[end.entry], end.when).is_some();
    let in_order = |one: &&End, other: &&End| rank(one).cmp(&rank(other)).then_with(|| one.when.in_order(other.when));
    let first = ends.iter().filter(is_end).max_by(in_order);
    let first = first.or_else(|| ends.iter().filter(had_a_part).max_by(in_order))?;
    let is_part = first.role == Role::Contributor;
    let with_first = |end: &&End| end.role == first.role && end.when == first.when && (!is_part || had_a_part(end));
    let mut named: Vec<_> = ends.iter().filter(with_first).collect();
    named.sort_by_key(|end| Reverse(end.status()));
    let named: Vec<_> = named.iter().map(|end| end.entry).collect();
    let is_named = |end: &&End| named.iter().any(|entry| entry.id() == end.entry.id());
    // The list can have lost some of them.
    let counted = judged.end_count(first.role, first.when);
    let count = counted.map_or(exactly(named.len()), |counted| Count {
        number: usize::try_from(counted.count).unwrap_or(usize::MAX),
        at_least: counted.at_least,
    });
    let who = names(&named, count);
    // If nobody else held anybody up, all who waited did so for the ones who are named, and the look that saw the most of
    // them is told. The look that names a blocker often followed only one of its waiters.
    let is_only_end = ends.iter().all(|end| is_named(&end));
    let most = waits.impact.waiting.as_ref().filter(|_| is_only_end);
    let most_at = most.map(|waiting| DerivedWhen::Look { at: waiting.observed_at.clone() });
    let most = most.map(|waiting| {
        let moment = waits.moments.get(&waiting.observed_at);
        // An earlier answer saw a look that isn't in this one.
        (waiting.requests, moment.map_or(waiting.at_least, |moment| moment.is_counted))
    });
    let waiting = most.or_else(|| waits.at(first.when).map(|moment| (moment.requests, moment.is_counted)));
    // How many waited was counted at one moment. How long they waited is only known from the last one at which they did.
    let longest = if is_only_end {
        waits.longest_ms
    } else {
        ends.iter().filter(is_named).filter_map(|end| waits.at(end.when)?.longest_ms).max()
    };
    let mut said = vec![if first.role == Role::Retainer {
        message!("view.case.headline.retains", who = who)
    } else {
        waited_for(who, is_part, waiting, longest)
    }];
    let in_front = most_at.and_then(|when| in_between(judged, &when));
    said.extend(in_front.or_else(|| in_between(judged, first.when)));
    let held = match counted {
        Some(counted) => counted.together.clone(),
        None => held_together(&named, first.when),
    };
    said.extend(held.map(|held| words::part_held(&held, count.number, count.at_least)));
    if ends.iter().filter(with_first).any(End::is_likely_part) {
        said.push(message!("view.case.held.likely"));
    }
    said.extend(had_it_at_another_time(judged, &ends, first.when));
    if ends.iter().filter(is_named).any(|end| end.is_only_candidate) {
        said.push(message!("core.blocking.headline.likely"));
    }
    if first.role == Role::LastKnownBlocker {
        said.push(message!("view.case.headline.may_go_on"));
    }
    Some(Message::paragraph(said))
}

/// Whoever most of them waited behind, if that one waited itself. A change of a table does that to everybody who comes later:
/// it isn't to blame, but without it they would have gone on.
fn in_between(judged: &Case, when: &DerivedWhen) -> Option<Message> {
    let case = &judged.participants;
    let everybody: BTreeSet<_> =
        case.edges.iter().filter(|edge| when.is_look_at(&edge.observed_at)).map(|edge| &edge.waiter).collect();
    let is_in_between = |entry: &&DerivedParticipant| {
        entry.roles.iter().any(|at| at.when.is_same(when) && at.roles.contains(&Role::IntermediateBlocker))
    };
    let behind = |entry| judged.edges_to(entry, when).map(|edge| &edge.waiter).collect::<BTreeSet<_>>().len();
    let of_each = case.entries.iter().filter(is_in_between).map(|entry| (behind(entry), entry));
    let (waited, entry) = of_each.rev().max_by_key(|(waited, _)| *waited)?;
    let is_most = waited > 1 && waited * 2 > everybody.len();
    let least = words::at_least(case.omitted_edges > 0 || case.omitted_entries > 0);
    is_most.then(|| {
        message!("view.case.headline.in_between", who = words::who(entry), least = least, n = waited, count = waited)
    })
}

/// Two reads can find different sessions with a part of what ran short. The headline is about one of the moments, so
/// whoever was seen only at the other one is told with its time.
fn had_it_at_another_time(judged: &Case, ends: &[End<'_>], when: &DerivedWhen) -> Option<Message> {
    let measured = |end: &&End| held_together(&[end.entry], end.when).is_some();
    let of_the_moment: BTreeSet<_> = ends.iter().filter(|end| end.when == when).map(|end| end.entry.id()).collect();
    let mut at_others = BTreeMap::<&str, Vec<&End<'_>>>::new();
    for end in ends.iter().filter(measured).filter(|end| !of_the_moment.contains(end.entry.id())) {
        let DerivedWhen::Look { at } = end.when else { continue };
        let seen = at_others.entry(at).or_default();
        if seen.iter().all(|other| other.entry.id() != end.entry.id()) {
            seen.push(end);
        }
    }
    let (at, seen) = at_others.into_iter().max_by_key(|(_, seen)| seen.len())?;
    let is_cut = judged.participants.counted_ends.iter().any(|counted| counted.when.is_look_at(at));
    let named: Vec<_> = seen.iter().map(|end| end.entry).collect();
    let who = names(&named, Count { number: named.len(), at_least: is_cut });
    let at = MessageValue::Timestamp(at.into());
    Some(if seen.iter().any(|end| end.is_likely_part()) {
        message!("view.case.headline.likely_had_it_at", who = who, at = at)
    } else {
        message!("view.case.headline.had_it_at", who = who, at = at)
    })
}

/// How many waited for them, and for how long. Whoever only had a part of what ran short isn't said to have kept anybody
/// waiting.
fn waited_for(who: MessageValue, had_a_part: bool, waiting: Option<(u32, bool)>, longest: Option<Counter>) -> Message {
    let Some((requests, is_counted)) = waiting else {
        return if had_a_part {
            message!("view.case.headline.had_a_part", who = who)
        } else {
            message!("view.case.headline.waited_for", who = who)
        };
    };
    let least = words::at_least(is_counted);
    let longest = longest.map(|longest| MessageValue::Duration(longest.get() as f64));
    match (had_a_part, longest) {
        (true, None) => {
            message!("view.case.headline.had_a_part_of", who = who, least = least, n = requests, count = requests)
        }
        (true, Some(longest)) => message!(
            "view.case.headline.had_a_part_of_for",
            who = who,
            least = least,
            n = requests,
            count = requests,
            longest = longest
        ),
        (false, None) => {
            message!("view.case.headline.kept_waiting", who = who, least = least, n = requests, count = requests)
        }
        (false, Some(longest)) => message!(
            "view.case.headline.kept_waiting_for",
            who = who,
            least = least,
            n = requests,
            count = requests,
            longest = longest
        ),
    }
}

/// Why nobody can say who has the lock, if that is the same for everybody who waits for it.
fn why_nobody_is_named(case: &DerivedParticipants) -> Option<(UnknownWaitOwner, Message)> {
    let of_waits = case.edges.iter().filter_map(|edge| match &edge.blocker {
        DerivedWaitBlocker::Unknown { reason, .. } => Some(*reason),
        DerivedWaitBlocker::Participant { .. } => None,
    });
    let of_counts = case.shared_waits.iter().filter_map(|wait| match &wait.waited_for {
        Contended::Unnamed(reason) => Some(*reason),
        Contended::Resource(_) | Contended::Shortage(_) | Contended::Client(_) => None,
    });
    let reason = of_waits.chain(of_counts).max()?;
    Some((reason, words::unnamed_holder(reason)?))
}

/// How many wait, if nobody can say for whom. If the server doesn't list such locks, they can be several.
fn unnamed_queue(waits: &Waits, reason: UnknownWaitOwner) -> Option<Message> {
    let n = waits.moments.values().map(|moment| moment.requests).max()?;
    let longest = waits.longest_ms.map(|longest| MessageValue::Duration(longest.get() as f64));
    Some(match (reason, longest) {
        (UnknownWaitOwner::NotListed, Some(longest)) => {
            message!("view.case.headline.not_listed_for", n = n, count = n, longest = longest)
        }
        (UnknownWaitOwner::NotListed, None) => message!("view.case.headline.not_listed", n = n, count = n),
        (_, Some(longest)) => message!("view.case.headline.long_queue_for", n = n, count = n, longest = longest),
        (_, None) => message!("view.case.headline.long_queue", n = n, count = n),
    })
}

/// Who has to act if a client doesn't take its rows: the application name that its connections give, how many of its
/// requests waited at once, from which hosts they came and how many statements they ran. Two programs can give the same
/// name, such as the one of their driver, so nothing here says that it's one application. `None` if the case is about
/// something else.
fn untaken_rows(case: &DerivedParticipants) -> Option<Message> {
    let of_a_client = case.shared_waits.iter().filter_map(|wait| match &wait.waited_for {
        Contended::Client(wait_for) => Some((waiters(wait), &wait_for.client)),
        Contended::Resource(_) | Contended::Shortage(_) | Contended::Unnamed(_) => None,
    });
    let (requests, client) = of_a_client.max_by_key(|(requests, _)| *requests)?;
    let waited = match client {
        KnownClient::Program { application, .. } => {
            let application = MessageValue::name(application);
            message!("view.case.headline.client", n = requests, count = requests, application = application)
        }
        KnownClient::Statement { .. } => message!("view.case.headline.unnamed_client", n = requests, count = requests),
    };
    let (mut hosts, mut statements) = (Vec::new(), Vec::new());
    for entry in case.entries.iter().filter(|entry| is_request_of(entry, client)) {
        let host = entry.client.as_ref().and_then(|client| client.host.as_deref());
        if let Some(host) = host.filter(|host| !host.is_empty() && !hosts.contains(host)) {
            hosts.push(host);
        }
        for statement in ran(entry) {
            if !statements.contains(&statement) {
                statements.push(statement);
            }
        }
    }
    let mut said = vec![waited];
    if !hosts.is_empty() {
        let number = hosts.len();
        let hosts = first_of(hosts.into_iter().map(MessageValue::name).collect(), number, false);
        said.push(message!("view.case.headline.client_hosts", hosts = hosts));
    }
    // The case can leave some of the requests out.
    if statements.len() > 1 {
        let count = statements.len();
        said.push(message!("view.case.headline.client_statements", n = count, count = count));
    }
    Some(Message::paragraph(said))
}

/// Somebody else in the case, such as a session that waits for a lock of this client, says nothing about the client.
fn is_request_of(entry: &DerivedParticipant, client: &KnownClient) -> bool {
    match client {
        KnownClient::Program { login, application } => {
            entry.client.as_ref().and_then(ActivityClient::program) == Some((login, application))
        }
        KnownClient::Statement { id } => ran(entry).any(|own| own == id),
    }
}

/// What the request itself ran, by the server's own name. The query history has other names for the same statement.
fn ran(entry: &DerivedParticipant) -> impl Iterator<Item = &NativeIdentity> {
    entry.statements.iter().filter_map(|known| match (known, &known.statement().identity) {
        (DerivedParticipantStatement::Previous { .. }, _) => None,
        (_, Some(DerivedStatementIdentity::Native(id))) => Some(id),
        _ => None,
    })
}

/// How many there are of something, listed or not.
#[derive(Clone, Copy)]
struct Count {
    number: usize,
    /// There can be even more.
    at_least: bool,
}

fn exactly(number: usize) -> Count {
    Count { number, at_least: false }
}

fn names(entries: &[&DerivedParticipant], count: Count) -> MessageValue {
    first_of(entries.iter().map(|entry| words::who(entry).into()).collect(), count.number, count.at_least)
}

#[cfg(test)]
mod tests;
