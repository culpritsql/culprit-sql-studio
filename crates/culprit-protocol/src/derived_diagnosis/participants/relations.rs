//! When something was so. A role belongs to one time, and a proof belongs to the wait that it explains.
//!
//! What one look shows doesn't count for another look, unless the server's own facts say that the same thing was still
//! held. That a session has the same number then says nothing about what it had.
use super::{
    DerivedParticipant, DerivedParticipants, DerivedStatementProof, DerivedStatementSupport, DerivedWaitEdge,
    DerivedWaitResource, Role, bounded, utc,
};
use crate::{DiagnosticCaptureRef, NativeRecordIdentity};
use culprit_model::{
    derived_diagnosis::DerivedWaitBasis, identity::NativeActivityIdentity, parse_utc_instant, time::ObservationBounds,
    wait_resources::ObservedWaitResource,
};
use serde::{Deserialize, Serialize};
use std::{cmp::Ordering, collections::BTreeSet};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum DerivedWhen {
    /// One look at the server.
    Look { at: String },
    /// The time over which work was measured.
    Measured { from: String, until: String },
    /// The evidence names none. Nobody can tell whether two such times are the same one.
    Unknown,
}

/// What a participant did in the case at one time.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct DerivedRolesAt {
    pub when: DerivedWhen,
    pub roles: BTreeSet<Role>,
}

/// What a proof or a reason was seen with: when, in which request and transaction, and what others waited for. What
/// nobody read stays `None`, and then it counts for this one time only.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct DerivedRelation {
    pub when: DerivedWhen,
    pub request: Option<NativeActivityIdentity>,
    pub transaction: Option<String>,
    pub held: Option<DerivedWaitResource>,
    /// The read in which the server said so, if none of its rows shows it. The answer stands with that read then, and
    /// whoever doubts it finds it there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub said_in: Option<DiagnosticCaptureRef>,
}

/// How long something stays shown after the look that showed it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShownFor {
    ThatTime,
    /// The server gives it to a request and takes it back when that request ends.
    TheRequest,
    /// A transaction keeps its locks until it ends. The other look has to show that others waited for the same one.
    TheTransaction,
}

impl DerivedStatementProof {
    pub fn shown_for(&self) -> ShownFor {
        match self {
            Self::MeasuredWork | Self::RunningTask | Self::WholeTransaction | Self::AskedForIt => ShownFor::ThatTime,
            Self::StatementReservation => ShownFor::TheRequest,
            Self::StatementTransaction { .. } => ShownFor::TheTransaction,
        }
    }
}

impl DerivedStatementSupport {
    pub fn shown_for(&self) -> ShownFor {
        match self {
            Self::WritesLog
            | Self::WritesLogAlone
            | Self::OwnPlan
            | Self::MeasuredWork
            | Self::FoundByCheck
            | Self::ChangedMostRows { .. }
            | Self::UsedStorage { .. } => ShownFor::ThatTime,
            Self::HeldScarceResource => ShownFor::TheRequest,
            Self::WritesBlockedObject
            | Self::OwnTransaction
            | Self::InRequest
            | Self::InLastRequest { .. }
            | Self::LastRequestChangesObject
            | Self::SeenOnObject { .. } => ShownFor::TheTransaction,
        }
    }
}

impl DerivedWhen {
    pub fn look(at: impl Into<String>) -> Self {
        Self::Look { at: at.into() }
    }

    /// `None` if one of them is no UTC time, or if they stand the wrong way round.
    pub fn measured(from: &str, until: &str) -> Option<Self> {
        Some(Self::Measured { from: from.into(), until: until.into() }).filter(Self::is_valid)
    }

    pub fn is_same(&self, other: &Self) -> bool {
        *self != Self::Unknown && self == other
    }

    pub fn is_look_at(&self, moment: &str) -> bool {
        matches!(self, Self::Look { at } if at == moment)
    }

    /// The end of what was measured. `None` if nobody knows it.
    pub fn until(&self) -> Option<&str> {
        match self {
            Self::Look { at: until } | Self::Measured { until, .. } => Some(until),
            Self::Unknown => None,
        }
    }

    /// By the time itself: the server writes one moment with more digits than another. An unknown time comes first.
    pub fn in_order(&self, other: &Self) -> Ordering {
        let end = |when: &Self| when.until().and_then(|until| parse_utc_instant(until).ok());
        end(self).cmp(&end(other)).then_with(|| self.cmp(other))
    }

    pub(super) fn is_valid(&self) -> bool {
        match self {
            Self::Look { at } => utc(at),
            Self::Measured { from, until } => utc(from) && utc(until) && ObservationBounds::new(from, until).is_some(),
            Self::Unknown => true,
        }
    }
}

impl DerivedRolesAt {
    /// Nobody can be known as the head and unknown as one at the same time.
    pub(super) fn is_valid(&self) -> bool {
        self.when.is_valid()
            && !self.roles.is_empty()
            && !(self.roles.contains(&Role::HeadBlocker) && self.roles.contains(&Role::LastKnownBlocker))
    }
}

impl DerivedRelation {
    pub fn at(when: DerivedWhen) -> Self {
        Self { when, request: None, transaction: None, held: None, said_in: None }
    }

    pub fn said_in(self, read: &DiagnosticCaptureRef) -> Self {
        Self { said_in: Some(read.clone()), ..self }
    }

    /// What others waited for, if the server names the thing itself and not only its kind.
    pub fn holding(self, resource: ObservedWaitResource) -> Self {
        Self { held: Some(DerivedWaitResource::Identified { resource }), ..self }
    }

    /// Whether both can be about one and the same wait: the same time, and nothing that both name differs.
    pub fn is_of_the_wait_of(&self, other: &Self) -> bool {
        self.when.is_same(&other.when) && !self.is_about_another_thing_than(other)
    }

    /// Others can wait for several things that one session has. Two locks of one kind can be the same one.
    pub fn is_about_another_thing_than(&self, other: &Self) -> bool {
        identified(self.held.as_ref()).zip(identified(other.held.as_ref())).is_some_and(|(one, other)| one != other)
    }

    pub(super) fn is_valid(&self) -> bool {
        self.when.is_valid()
            && self.request.as_ref().is_none_or(NativeActivityIdentity::is_valid)
            && self.transaction.as_deref().is_none_or(bounded)
            && self.held.as_ref().is_none_or(DerivedWaitResource::is_valid)
            && self.said_in.as_ref().is_none_or(DiagnosticCaptureRef::is_valid)
    }
}

fn same<T: PartialEq>(one: Option<&T>, other: Option<&T>) -> bool {
    one.is_some() && one == other
}

/// Two locks of one kind are two locks, so its kind alone identifies none.
fn identified(resource: Option<&DerivedWaitResource>) -> Option<&ObservedWaitResource> {
    match resource {
        Some(DerivedWaitResource::Identified { resource }) => Some(resource),
        Some(DerivedWaitResource::Lock { .. } | DerivedWaitResource::GraphLock { .. }) | None => None,
    }
}

impl DerivedParticipant {
    /// The request that it ran at that time. Only a row of the activity names one.
    fn request_at(&self, when: &DerivedWhen) -> Option<&NativeActivityIdentity> {
        let mut requests = self.sightings.iter().filter(|seen| when.is_look_at(&seen.observed_at)).map(|seen| {
            match &seen.evidence.native_key {
                NativeRecordIdentity::Activity(key) => key.request.as_ref(),
                _ => None,
            }
        });
        let first = requests.next()?;
        requests.all(|other| other == first).then_some(first)?
    }

    /// A session that runs nothing has the transaction in its key.
    fn transaction_at(&self, when: &DerivedWhen) -> Option<&String> {
        let mut open = self.sightings.iter().filter(|seen| when.is_look_at(&seen.observed_at)).map(|seen| {
            let named = match &seen.evidence.native_key {
                NativeRecordIdentity::Activity(key) => key.transaction.as_ref(),
                _ => None,
            };
            seen.transaction.as_ref().and_then(|transaction| transaction.id.as_ref()).or(named)
        });
        let first = open.next()?;
        open.all(|other| other == first).then_some(first)?
    }

    /// What its own look saw, for a proof or a reason that comes from the same look. A participant that several looks
    /// saw has none that could be meant.
    pub fn own_look(&self) -> DerivedRelation {
        let [only] = self.roles.as_slice() else { return DerivedRelation::at(DerivedWhen::Unknown) };
        DerivedRelation {
            when: only.when.clone(),
            request: self.request_at(&only.when).cloned(),
            transaction: self.transaction_at(&only.when).cloned(),
            held: None,
            said_in: None,
        }
    }
}

impl DerivedParticipants {
    /// Whether what a relation shows about `participant` counts for the time `when`. A wait that is no longer listed never
    /// makes it count for more.
    pub fn counts_at(
        &self,
        participant: &DerivedParticipant,
        relation: &DerivedRelation,
        shown_for: ShownFor,
        when: &DerivedWhen,
    ) -> bool {
        let waited_for: Vec<_> = self
            .edges
            .iter()
            .filter(|edge| edge.blocker_id() == Some(participant.id()) && when.is_look_at(&edge.observed_at))
            .map(|edge| identified(edge.resource.as_ref()))
            .collect();
        let held = identified(relation.held.as_ref());
        let is_waited_for = held.is_some() && waited_for.contains(&held);
        if relation.when.is_same(when) {
            // It can have several things at once, and others can wait for another one of them.
            return held.is_none() || is_waited_for || waited_for.contains(&None);
        }
        let contributed = |at: &DerivedRolesAt| at.when.is_same(when) && at.roles.contains(&Role::Contributor);
        match shown_for {
            ShownFor::ThatTime => false,
            // Memory or workers are no lock, so they explain no wait for one.
            ShownFor::TheRequest => {
                (is_waited_for || (held.is_none() && participant.roles.iter().any(contributed)))
                    && same(relation.request.as_ref(), participant.request_at(when))
            }
            ShownFor::TheTransaction => {
                is_waited_for && same(relation.transaction.as_ref(), participant.transaction_at(when))
            }
        }
    }

    /// Whether the waits of that moment lead from this participant back to it.
    pub fn waits_in_ring(&self, id: &str, when: &DerivedWhen) -> bool {
        self.waits_lead(id, id, when)
    }

    fn waits_lead(&self, from: &str, to: &str, when: &DerivedWhen) -> bool {
        let mut seen = BTreeSet::new();
        let mut ahead: Vec<_> = self.waited_for_by(from, when).collect();
        while let Some(one) = ahead.pop() {
            if one == to {
                return true;
            }
            if seen.insert(one) {
                ahead.extend(self.waited_for_by(one, when));
            }
        }
        false
    }

    /// Those who waited for each other at that moment, each one before the one that it waited for. It begins with the most
    /// important of them, because a ring has no first one. Empty if there was none.
    pub fn ring_at(&self, when: &DerivedWhen) -> Vec<&DerivedParticipant> {
        let Some(first) = self.entries.iter().find(|entry| self.waits_in_ring(entry.id(), when)) else {
            return Vec::new();
        };
        let mut ring: Vec<&DerivedParticipant> = Vec::new();
        let mut ahead = vec![first.id()];
        while let Some(id) = ahead.pop() {
            // Somebody for whom a member waits as well can be behind the ring, and not in it.
            if ring.iter().any(|known| known.id() == id) || !self.waits_lead(id, first.id(), when) {
                continue;
            }
            ring.extend(self.get(id));
            ahead.extend(self.waited_for_by(id, when));
        }
        ring
    }

    /// The last ring that anybody saw, and when. `None` if there was none.
    pub fn last_ring(&self) -> Option<(&DerivedWhen, Vec<&DerivedParticipant>)> {
        let looks = self.entries.iter().flat_map(|entry| &entry.roles).map(|at| &at.when);
        let rings = looks.map(|when| (when, self.ring_at(when))).filter(|(_, ring)| !ring.is_empty());
        rings.max_by(|(one, _), (other, _)| one.in_order(other))
    }

    /// Whether the server itself reported that these waited for each other. If not, the ring follows from waits that were
    /// read one by one, and one of them can have been over when the next one was read.
    pub fn server_reported(&self, ring: &[&DerivedParticipant], when: &DerivedWhen) -> bool {
        let is_member = |id: &str| ring.iter().any(|one| one.id() == id);
        let among_them = |edge: &&DerivedWaitEdge| {
            when.is_look_at(&edge.observed_at) && is_member(&edge.waiter) && edge.blocker_id().is_some_and(is_member)
        };
        let mut waits = self.edges.iter().filter(among_them).peekable();
        waits.peek().is_some() && waits.all(|edge| edge.basis == DerivedWaitBasis::DeadlockReport)
    }

    fn waited_for_by<'a>(&'a self, id: &'a str, when: &'a DerivedWhen) -> impl Iterator<Item = &'a str> {
        let waits = self.edges.iter().filter(move |edge| edge.waiter == id && when.is_look_at(&edge.observed_at));
        waits.filter_map(DerivedWaitEdge::blocker_id)
    }

    /// Whether one of these relations counts for a time at which the participant had a role that fits.
    pub fn counts_in(
        &self,
        participant: &DerivedParticipant,
        relations: &[DerivedRelation],
        shown_for: ShownFor,
        fits: impl Fn(&DerivedRolesAt) -> bool,
    ) -> bool {
        participant
            .roles
            .iter()
            .filter(|at| fits(at))
            .any(|at| relations.iter().any(|relation| self.counts_at(participant, relation, shown_for, &at.when)))
    }
}
