//! An incident can go on for hours, and each look at it adds a time, a row and its waits. Of whatever a look shows of a
//! participant, the first and the last look that show it stay. Nothing is said about the time between two looks.
use super::{
    Case, DerivedParticipant, DerivedRelation, DerivedWaitEdge, DerivedWhen, Role, Statement, holds, merge::add_new,
    proves,
};
use culprit_protocol::{
    DiagnosticEvidenceRef,
    derived_diagnosis::participants::{
        DerivedPartProof, DerivedParticipants, DerivedSharedWait, DerivedWaitBlocker, DerivedWaitResource,
        ResponsiblePart, ShownFor, forget_rows,
    },
};
use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
};

/// One time at which a participant was seen, and its part at that time.
type Look = (DerivedWhen, BTreeSet<Role>);

/// What a look can show of a participant.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Shown {
    Part(BTreeSet<Role>),
    /// It waited for somebody who waited for it.
    InRing,
    LongestWait,
    Statement {
        has_text: bool,
    },
    /// Why nothing could be proven, by its place.
    Gap(usize),
    /// It worked for the part at this place, such as a job.
    Worker(usize),
    /// A proof or a reason counts for this role.
    Known(usize, Role),
}

/// The waits with which one proof, one kind of reason or one narrowing was seen.
struct Known<'c> {
    /// The place of its statement, or behind all of them that of the narrowing.
    owner: usize,
    relations: Vec<&'c DerivedRelation>,
    shown_for: ShownFor,
    counts_for: Vec<Role>,
}

impl Case {
    pub(super) fn keep_telling_looks(&mut self) {
        let case = &self.participants;
        let kept: Vec<_> = case.entries.iter().map(|entry| case_looks(case, entry)).collect();
        let waits: Vec<_> = case.entries.iter().zip(&kept).map(|(entry, looks)| needed(case, entry, looks)).collect();
        for ((entry, looks), waits) in self.participants.entries.iter_mut().zip(kept).zip(waits) {
            let stays =
                |when: &DerivedWhen| *when == DerivedWhen::Unknown || looks.iter().any(|(kept, _)| kept == when);
            let before = entry.roles.len() + entry.sightings.len();
            entry.roles.retain(|at| stays(&at.when));
            entry.sightings.retain(|seen| stays(&DerivedWhen::look(&seen.observed_at)));
            self.participants.omits_looks |= entry.roles.len() + entry.sightings.len() < before;
            for gap in &mut entry.unproven {
                gap.when.retain(stays);
            }
            keep_waits(entry, &waits);
            entry.statements.retain(|known| {
                let seen_at = known.statement().observed_at.as_ref();
                !is_context(known) || seen_at.is_none_or(|at| stays(&DerivedWhen::look(at)))
            });
        }
        let parts = std::mem::take(&mut self.participants.parts);
        self.participants.parts = parts.into_iter().map(|part| self.with_telling_looks(part)).collect();
    }

    /// The part was at work whenever its session was seen at it.
    fn with_telling_looks(&self, part: ResponsiblePart) -> ResponsiblePart {
        let DerivedPartProof::RanAsParticipant { participant, when } = part.proof() else { return part };
        let looks = self.participants.get(participant).map_or(&[][..], |worker| &worker.roles);
        let when = when.iter().filter(|when| looks.iter().any(|at| at.when.is_same(when))).cloned().collect();
        let proof = DerivedPartProof::RanAsParticipant { participant: participant.clone(), when };
        part.clone().proven_by(proof).unwrap_or(part)
    }

    /// The row of a session shows whom it waited for as well, so a wait keeps it when that look at the session goes.
    pub(super) fn give_waits_their_rows(&mut self) {
        for place in 0..self.participants.edges.len() {
            let own: Vec<_> = self.participants.waiter_rows(&self.participants.edges[place]).cloned().collect();
            add_new(&mut self.participants.edges[place].evidence, &own);
        }
    }

    /// Lists each row once: with the session that it shows, or else with a wait. A chain has the same few rows for all
    /// of its sessions and waits, and they would take more room than its texts.
    pub(super) fn list_rows_once(&mut self) {
        for place in 0..self.participants.edges.len() {
            let own: Vec<_> = self.participants.waiter_rows(&self.participants.edges[place]).cloned().collect();
            self.participants.edges[place].evidence.retain(|row| !own.contains(row));
        }
        let listed = rows(&self.participants);
        self.participants.entries.iter_mut().for_each(|entry| keep_rows(entry, |row| !listed.contains(row)));
    }

    /// Rows that showed only what is no longer listed say nothing here any more.
    pub(super) fn forget_rows(&mut self, before: &HashSet<DiagnosticEvidenceRef>) {
        let after = rows(&self.participants);
        let is_gone = |row: &DiagnosticEvidenceRef| before.contains(row) && !after.contains(row);
        for entry in &mut self.participants.entries {
            for known in &mut entry.statements {
                if let Statement::Responsible { statement } | Statement::Disputed { statement, .. } = known {
                    statement.forget_rows(is_gone);
                }
            }
            for few in &mut entry.narrowed {
                forget_rows(&mut few.evidence, is_gone);
            }
            keep_rows(entry, |row| !is_gone(row));
        }
    }
}

/// What a case shows of one moment: a session that waited then, everybody for whom it waited, directly or through others,
/// and what is known about them for that moment. `None` if the case doesn't know for whom it waited, or no longer tells that
/// look for all of them.
pub(super) fn shown_at(case: &DerivedParticipants, waiter: &str, moment: &str) -> Option<DerivedParticipants> {
    let waits: Vec<_> = case.edges.iter().filter(|edge| edge.observed_at == moment).collect();
    let mut chain = vec![waiter];
    let mut place = 0;
    while let Some(id) = chain.get(place).copied() {
        place += 1;
        for blocker in waits.iter().filter(|edge| edge.waiter == id).filter_map(|edge| edge.blocker_id()) {
            if !chain.contains(&blocker) {
                chain.push(blocker);
            }
        }
    }
    if chain.len() < 2 {
        return None;
    }
    let is_worker = |part: &&ResponsiblePart| part.worker().is_some_and(|id| chain.contains(&id));
    let participants = DerivedParticipants {
        entries: chain.iter().filter_map(|id| Some(entry_at(case.get(id)?, moment))).collect(),
        edges: waits.into_iter().filter(|edge| chain.contains(&edge.waiter.as_str())).cloned().collect(),
        parts: case.parts.iter().filter(is_worker).cloned().collect(),
        ..DerivedParticipants::default()
    };
    let mut then = Case { participants, ..Case::default() };
    then.drop_what_counts_for_nothing();
    let parts = std::mem::take(&mut then.participants.parts);
    then.participants.parts = parts.into_iter().map(|part| then.with_telling_looks(part)).collect();
    let is_of_then = |known: &Statement| {
        let seen_at = known.statement().observed_at.as_deref();
        !is_context(known) || seen_at.is_none_or(|at| at == moment)
    };
    then.participants.entries.iter_mut().for_each(|entry| entry.statements.retain(is_of_then));
    // Without the row or the part that showed somebody then, nothing can be said about that moment.
    Case::default().merge(then.participants.clone()).ok()?;
    Some(then.participants)
}

fn entry_at(entry: &DerivedParticipant, moment: &str) -> DerivedParticipant {
    let mut entry = entry.clone();
    entry.roles.retain(|at| at.when.is_look_at(moment));
    entry.sightings.retain(|seen| seen.observed_at == moment);
    for gap in &mut entry.unproven {
        gap.when.retain(|when| when.is_look_at(moment));
    }
    entry.unproven.retain(|gap| !gap.when.is_empty());
    entry
}

/// Something has to show that it took part, so the last row stays if there is no other.
fn keep_rows(entry: &mut DerivedParticipant, stays: impl Fn(&DiagnosticEvidenceRef) -> bool) {
    let last = entry.evidence.last().cloned();
    entry.evidence.retain(stays);
    if entry.receipts().next().is_none() {
        entry.evidence.extend(last);
    }
}

/// The rows that show a session or a wait.
pub(super) fn rows(case: &DerivedParticipants) -> HashSet<DiagnosticEvidenceRef> {
    let seen = case.entries.iter().flat_map(|entry| &entry.sightings).map(|seen| &seen.evidence);
    seen.chain(case.edges.iter().flat_map(|edge| &edge.evidence)).cloned().collect()
}

/// What a session ran or waited with. The others are kept for the waits that they explain.
fn is_context(known: &Statement) -> bool {
    matches!(known, Statement::Suffered { .. } | Statement::Current { .. } | Statement::Previous { .. })
}

/// The first and the last of them. An unknown time is neither.
fn ends<'t>(times: impl IntoIterator<Item = &'t DerivedWhen>) -> impl Iterator<Item = &'t DerivedWhen> {
    let mut times: Vec<_> = times.into_iter().filter(|when| **when != DerivedWhen::Unknown).collect();
    times.sort_by(|one, other| one.in_order(other));
    let last = if times.len() > 1 { times.pop() } else { None };
    times.into_iter().next().into_iter().chain(last)
}

fn looks_of(entry: &DerivedParticipant) -> Vec<Look> {
    let mut looks: Vec<Look> = entry.roles.iter().map(|at| (at.when.clone(), at.roles.clone())).collect();
    for seen in &entry.sightings {
        if !looks.iter().any(|(when, _)| when.is_look_at(&seen.observed_at)) {
            looks.push((DerivedWhen::look(&seen.observed_at), BTreeSet::new()));
        }
    }
    looks
}

/// The looks at one participant that stay.
fn case_looks(case: &DerivedParticipants, entry: &DerivedParticipant) -> Vec<Look> {
    let mut looks = looks_of(entry);
    let mut shown: BTreeMap<Shown, Vec<&DerivedWhen>> = BTreeMap::new();
    let known = known(entry);
    let longest = longest_wait(entry);
    for (when, roles) in &looks {
        let mut shows = |what: Shown| shown.entry(what).or_default().push(when);
        shows(Shown::Part(roles.clone()));
        if case.waits_in_ring(entry.id(), when) {
            shows(Shown::InRing);
        }
        if longest.is_some_and(|at| when.is_look_at(at)) {
            shows(Shown::LongestWait);
        }
        for ran in entry.statements.iter().filter(|known| is_context(known)).map(Statement::statement) {
            if ran.observed_at.as_ref().is_some_and(|at| when.is_look_at(at)) {
                shows(Shown::Statement { has_text: ran.sql.is_available() });
            }
        }
        for (place, gap) in entry.unproven.iter().enumerate() {
            if gap.when.contains(when) {
                shows(Shown::Gap(place));
            }
        }
        for (place, part) in case.parts.iter().enumerate() {
            if let DerivedPartProof::RanAsParticipant { participant, when: worked } = part.proof()
                && participant == entry.id()
                && worked.contains(when)
            {
                shows(Shown::Worker(place));
            }
        }
        for (place, known) in known.iter().enumerate() {
            for role in known.counts_for.iter().filter(|role| roles.contains(role)) {
                if known.counts_at(case, entry, when).is_some() {
                    shows(Shown::Known(place, *role));
                }
            }
        }
    }
    let kept: Vec<DerivedWhen> = shown.into_values().flat_map(ends).cloned().collect();
    looks.retain(|(when, _)| kept.contains(when));
    looks
}

fn longest_wait(entry: &DerivedParticipant) -> Option<&str> {
    let waits = entry.sightings.iter().filter_map(|seen| Some((seen.wait.as_ref()?.elapsed_ms?, seen)));
    waits.max_by_key(|(elapsed, _)| *elapsed).map(|(_, seen)| seen.observed_at.as_str())
}

/// Everything that is known only together with the wait that it explains.
fn known(entry: &DerivedParticipant) -> Vec<Known<'_>> {
    let roles = |fits: &dyn Fn(Role) -> bool| entry.all_roles().into_iter().filter(|role| fits(*role)).collect();
    let mut all: Vec<Known<'_>> = Vec::new();
    for (owner, statement) in entry.statements.iter().enumerate() {
        match statement {
            Statement::Responsible { statement } | Statement::Disputed { statement, .. } => all.push(Known {
                owner,
                relations: statement.relations().iter().collect(),
                shown_for: statement.proof().shown_for(),
                counts_for: roles(&|role| proves(statement.proof(), role)),
            }),
            Statement::InRing { relations, .. } | Statement::InLine { relations, .. } => all.push(Known {
                owner,
                relations: relations.iter().collect(),
                shown_for: ShownFor::ThatTime,
                counts_for: roles(&|role| role == Role::IntermediateBlocker),
            }),
            Statement::Supported { support, .. } => {
                let mut kinds = Vec::new();
                for reason in support {
                    let kind = std::mem::discriminant(&reason.why);
                    if !kinds.contains(&kind) {
                        kinds.push(kind);
                        let alike = support.iter().filter(|other| std::mem::discriminant(&other.why) == kind);
                        all.push(Known {
                            owner,
                            relations: alike.flat_map(|reason| &reason.relations).collect(),
                            shown_for: reason.why.shown_for(),
                            counts_for: roles(&Role::had_part),
                        });
                    }
                }
            }
            Statement::Suffered { .. } | Statement::Current { .. } | Statement::Previous { .. } => {}
        }
    }
    let first = entry.statements.len();
    all.extend(entry.narrowed.iter().enumerate().map(|(place, few)| Known {
        owner: first + place,
        relations: few.relations.iter().collect(),
        shown_for: few.shown_for(),
        counts_for: roles(&holds),
    }));
    all
}

impl<'c> Known<'c> {
    /// With what it counts for that time. What was seen at that same time says it best.
    fn counts_at(
        &self,
        case: &DerivedParticipants,
        entry: &DerivedParticipant,
        when: &DerivedWhen,
    ) -> Option<&'c DerivedRelation> {
        let counting = |relation: &&&DerivedRelation| case.counts_at(entry, relation, self.shown_for, when);
        let mut counting = self.relations.iter().filter(counting).copied().peekable();
        let first = counting.peek().copied();
        counting.find(|relation| relation.when.is_same(when)).or(first)
    }
}

/// The waits that each statement and each narrowing has to name, so that it still counts for the looks that stay.
fn needed(case: &DerivedParticipants, entry: &DerivedParticipant, looks: &[Look]) -> Vec<Vec<DerivedRelation>> {
    let mut needed = vec![Vec::new(); entry.statements.len() + entry.narrowed.len()];
    for known in known(entry) {
        let counting = looks.iter().filter(|(_, roles)| known.counts_for.iter().any(|role| roles.contains(role)));
        let mut waits: Vec<&DerivedRelation> =
            counting.filter_map(|(when, _)| known.counts_at(case, entry, when)).collect();
        // What is in dispute stays so, even if no listed wait shows it any more.
        if waits.is_empty() {
            let ends: Vec<_> = ends(known.relations.iter().map(|relation| &relation.when)).collect();
            waits.extend(known.relations.iter().filter(|relation| ends.contains(&&relation.when)));
        }
        needed[known.owner].extend(waits.into_iter().cloned());
    }
    needed
}

fn keep_waits(entry: &mut DerivedParticipant, needed: &[Vec<DerivedRelation>]) {
    let first = entry.statements.len();
    for (known, needed) in entry.statements.iter_mut().zip(needed) {
        match known {
            Statement::Responsible { statement } | Statement::Disputed { statement, .. } => {
                if let Some(fewer) = statement.only_for(|relation| needed.contains(relation)) {
                    *statement = fewer;
                }
            }
            Statement::InRing { relations, .. } | Statement::InLine { relations, .. } => {
                relations.retain(|relation| needed.contains(relation));
            }
            Statement::Supported { support, .. } => {
                for reason in support.iter_mut() {
                    reason.relations.retain(|relation| needed.contains(relation));
                }
                support.retain(|reason| !reason.relations.is_empty());
            }
            Statement::Suffered { .. } | Statement::Current { .. } | Statement::Previous { .. } => {}
        }
    }
    for (few, needed) in entry.narrowed.iter_mut().zip(&needed[first..]) {
        few.relations.retain(|relation| needed.contains(relation));
    }
}

/// The waits without which a proof would no longer count, or a ring would be none.
pub(super) fn waits_that_prove(case: &DerivedParticipants) -> BTreeSet<usize> {
    let mut needed = BTreeSet::new();
    for entry in &case.entries {
        let looks = looks_of(entry);
        for known in known(entry) {
            for (when, _) in looks.iter().filter(|(_, roles)| known.counts_for.iter().any(|role| roles.contains(role)))
            {
                let held = known.counts_at(case, entry, when).and_then(|relation| relation.held.as_ref());
                needed.extend(held.and_then(|held| wait_for(case, entry, held, when)));
            }
        }
    }
    let is_member = |id: &str, at: &str| {
        let looks = case.get(id).into_iter().flat_map(|entry| &entry.roles).map(|at| &at.when);
        looks.filter(|when| when.is_look_at(at)).any(|when| case.waits_in_ring(id, when))
    };
    let in_ring = |edge: &DerivedWaitEdge| {
        edge.blocker_id().is_some_and(|blocker| is_member(blocker, &edge.observed_at))
            && is_member(&edge.waiter, &edge.observed_at)
    };
    needed.extend(case.edges.iter().enumerate().filter(|(_, edge)| in_ring(edge)).map(|(place, _)| place));
    needed
}

/// The longest wait for what it had. If the server didn't name it, any of that time.
fn wait_for(
    case: &DerivedParticipants,
    entry: &DerivedParticipant,
    held: &DerivedWaitResource,
    when: &DerivedWhen,
) -> Option<usize> {
    let waits = case.edges.iter().enumerate();
    let waits = waits.filter(|(_, edge)| edge.blocker_id() == Some(entry.id()) && when.is_look_at(&edge.observed_at));
    let is_named =
        |resource: Option<&DerivedWaitResource>| matches!(resource, Some(DerivedWaitResource::Identified { .. }));
    let fits = waits.filter_map(|(place, edge)| {
        let is_it = edge.resource.as_ref() == Some(held);
        (is_it || !is_named(edge.resource.as_ref())).then_some(((is_it, edge.elapsed_ms, Reverse(place)), place))
    });
    fits.max_by_key(|(rank, _)| *rank).map(|(_, place)| place)
}

/// Of what one session waited for from another, the first, the longest and the last wait.
pub(super) fn waits_that_tell(case: &DerivedParticipants) -> BTreeSet<usize> {
    let mut pairs: HashMap<_, Vec<usize>> = HashMap::new();
    for (place, edge) in case.edges.iter().enumerate() {
        let blocker = match &edge.blocker {
            DerivedWaitBlocker::Participant { id } => (true, id),
            DerivedWaitBlocker::Unknown { native_id, .. } => (false, native_id),
        };
        pairs.entry((&edge.waiter, blocker)).or_default().push(place);
    }
    let first_longest_last = |places: Vec<usize>| {
        let edge = |place: usize| &case.edges[place];
        let looks: Vec<_> = places.iter().map(|place| DerivedWhen::look(&edge(*place).observed_at)).collect();
        let ends: Vec<_> = ends(&looks).cloned().collect();
        let longest = places.iter().copied().max_by_key(|place| (edge(*place).elapsed_ms, Reverse(*place)));
        let at_ends =
            places.into_iter().zip(looks).filter(move |(_, look)| ends.contains(look)).map(|(place, _)| place);
        at_ends.chain(longest).collect::<Vec<_>>()
    };
    pairs.into_values().flat_map(first_longest_last).collect()
}

/// How many waited for one thing, at the first and the last look and when they were most.
pub(super) fn telling_counts(waits: Vec<DerivedSharedWait>) -> Vec<DerivedSharedWait> {
    let mut kept: Vec<DerivedSharedWait> = Vec::new();
    for wait in &waits {
        if kept.iter().any(|kept| kept.waited_for == wait.waited_for) {
            continue;
        }
        let alike: Vec<_> = waits.iter().filter(|other| other.waited_for == wait.waited_for).collect();
        let looks: Vec<_> = alike.iter().map(|wait| DerivedWhen::look(&wait.observed_at)).collect();
        let ends: Vec<_> = ends(&looks).collect();
        let most = alike.iter().map(|wait| waiters(wait)).max();
        let mut has_most = false;
        for (wait, look) in alike.iter().zip(&looks) {
            let is_most = !has_most && Some(waiters(wait)) == most;
            has_most |= is_most;
            if is_most || ends.contains(&look) {
                kept.push((*wait).clone());
            }
        }
    }
    kept
}

pub(super) fn waiters(wait: &DerivedSharedWait) -> u32 {
    wait.by_type.iter().map(|kind| kind.waiters).fold(0, u32::saturating_add)
}

#[cfg(test)]
mod tests;
