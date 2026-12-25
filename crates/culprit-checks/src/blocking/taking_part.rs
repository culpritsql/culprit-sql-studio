//! Who took part in a case, as one read shows it: what each session did and ran, and who waited for whom.
//!
//! It blames nobody. The end of a chain is a session, and the statement next to it is only what it ran at that moment.
use super::waits::{WaitGroup, Waits, is_own_request, session_party, waited_ms};
use culprit_model::{
    ActivityKey, Counter, Result,
    derived_diagnosis::{DerivedParticipantRole as Role, DerivedTransactionStart, DerivedUnseen, DerivedWaitBasis},
    wait_resources::ObservedWaitResource,
};
use culprit_protocol::{
    ActivityWaitOwner, DiagnosticEvidenceRef,
    activity::{ActivityFrameEvidence, ActivityIndex, ActivityLock, NativeSessionDetails, RequestPoint},
    blocking::{WaitNode, WaitPosition},
    derived_diagnosis::participants::{
        DerivedActor, DerivedParticipant, DerivedParticipants, DerivedSharedWait, DerivedWaitBlocker, DerivedWaitCount,
        DerivedWaitEdge, DerivedWaitResource, MAX_PARTICIPANTS, MAX_SHARED_WAITS, MAX_WAIT_EDGES,
    },
};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

/// The rows of one read, when they were read, and the receipt of each of them.
pub struct SeenAt<'f, 'a, Row> {
    pub index: &'f ActivityIndex<'a, Row>,
    pub receipts: &'f BTreeMap<ActivityKey, &'a DiagnosticEvidenceRef>,
    pub at: &'f str,
    pub sees_every_session: bool,
}

impl<'f, 'a, Row: culprit_protocol::activity::ActivityFrameEntry, Source>
    From<&'f ActivityFrameEvidence<'a, Row, Source>> for SeenAt<'f, 'a, Row>
{
    fn from(frame: &'f ActivityFrameEvidence<'a, Row, Source>) -> Self {
        Self {
            index: frame.index(),
            receipts: frame.references(),
            at: &frame.native().at,
            sees_every_session: frame.sees_every_session(),
        }
    }
}

/// Everybody whom waits connect with `key`, and everybody who waits for `resource`.
///
/// One case has a fixed size. The request itself comes first, then those at the end of a chain, those in the middle, and
/// the ones who waited longest. The others are counted.
pub fn taking_part<N: NativeSessionDetails + Clone, L: ActivityLock>(
    seen: &SeenAt<'_, '_, RequestPoint<N, L>>,
    key: &ActivityKey,
    resource: Option<&ObservedWaitResource>,
) -> Result<DerivedParticipants> {
    let waits = Waits::for_anything(seen.index, seen.sees_every_session);
    let own = session_party(&key.session);
    let wanted = |row: &RequestPoint<N, L>| resource.is_some_and(|resource| waits_for(row, resource));
    let concerns = |group: &&WaitGroup<'_, RequestPoint<N, L>>| {
        group.node(&own).is_some() || group.edges.iter().any(|edge| wanted(edge.waiter))
    };
    let groups: Vec<_> = waits.groups.iter().filter(concerns).collect();
    let mut candidates: Vec<_> = groups.iter().flat_map(|group| parties(seen, group)).collect();
    let known: BTreeSet<_> = candidates.iter().filter_map(|one| Some(&one.row?.key)).collect();
    let alone = |row: &&&RequestPoint<N, L>| (row.key == *key || wanted(row)) && !known.contains(&row.key);
    let alone: Vec<_> = seen.index.by_key().values().filter(alone).copied().collect();
    candidates.extend(alone.into_iter().map(Candidate::alone));
    candidates.sort_by_key(|one| (one.rank(key), Reverse(one.waiters), Reverse(one.waited()), one.label()));
    let case = Case { seen, groups, candidates };
    largest_that_fits(|most| case.listing(most))
}

/// Long texts can use up the space of a case before the number of its participants does.
pub(crate) fn largest_that_fits(listing: impl Fn(usize) -> Result<DerivedParticipants>) -> Result<DerivedParticipants> {
    let mut listed = (1..=MAX_PARTICIPANTS).rev().step_by(3).map(&listing);
    listed.find(|taken| taken.as_ref().map_or(true, DerivedParticipants::is_valid)).unwrap_or_else(|| listing(1))
}

/// The first poll and a later read of one request each show one moment. The first one counts, unless only the later one
/// names somebody whom others waited for.
pub fn first_that_names_a_blocker(first: DerivedParticipants, later: DerivedParticipants) -> DerivedParticipants {
    let names = |taken: &DerivedParticipants| taken.edges.iter().any(|edge| edge.blocker_id().is_some());
    if first.is_empty() || !names(&first) && names(&later) { later } else { first }
}

struct Case<'c, 'f, 'a, N, L> {
    seen: &'c SeenAt<'f, 'a, RequestPoint<N, L>>,
    groups: Vec<&'c WaitGroup<'a, RequestPoint<N, L>>>,
    candidates: Vec<Candidate<'a, RequestPoint<N, L>>>,
}

struct Candidate<'a, Row> {
    party: ActivityWaitOwner,
    /// `None` if only others named it, or if nothing says which of its requests they waited for.
    row: Option<&'a Row>,
    roles: Vec<Role>,
    waits: Option<bool>,
    unseen: Option<DerivedUnseen>,
    /// How many requests waited for it directly.
    waiters: usize,
    named_by: Vec<&'a DiagnosticEvidenceRef>,
}

/// The participants of one group: a blocker once, and every request that waits.
fn parties<'a, N: NativeSessionDetails, L: ActivityLock>(
    seen: &SeenAt<'_, 'a, RequestPoint<N, L>>,
    group: &WaitGroup<'a, RequestPoint<N, L>>,
) -> Vec<Candidate<'a, RequestPoint<N, L>>> {
    let mut found = Vec::new();
    for node in &group.nodes {
        let waits = |row: &&&RequestPoint<N, L>| group.edges.iter().any(|edge| edge.waiter.key == row.key);
        let waiting: Vec<_> = node.rows.iter().filter(waits).copied().collect();
        let only_row = match node.rows.as_slice() {
            [row] => Some(*row),
            _ => None,
        };
        if node.waiters > 0 {
            let affected = only_row.filter(|row| waiting.iter().any(|one| one.key == row.key) && is_own_request(row));
            let position = match node.position {
                WaitPosition::Waits => Role::IntermediateBlocker,
                WaitPosition::End => Role::HeadBlocker,
                WaitPosition::LastKnown => Role::LastKnownBlocker,
            };
            let names = |edge: &&super::waits::WaitEdge<'a, RequestPoint<N, L>>| edge.owner == Some(&node.party);
            let named_by = group.edges.iter().filter(names).filter_map(|edge| seen.receipts.get(&edge.waiter.key));
            found.push(Candidate {
                party: node.party.clone(),
                row: only_row,
                roles: std::iter::once(position).chain(affected.map(|_| Role::Affected)).collect(),
                waits: waited(node.position),
                unseen: unseen(seen, node),
                waiters: node.waiters,
                named_by: named_by.copied().collect(),
            });
        }
        if node.waiters == 0 || only_row.is_none() {
            found.extend(waiting.into_iter().map(Candidate::waiting));
        }
    }
    found
}

fn waited(position: WaitPosition) -> Option<bool> {
    match position {
        WaitPosition::Waits => Some(true),
        WaitPosition::End => Some(false),
        WaitPosition::LastKnown => None,
    }
}

/// A server names a session that others wait for by its number. It adds the login time only if this login may see the
/// session, and then a row can still be missing.
fn unseen<N: NativeSessionDetails, L: ActivityLock>(
    seen: &SeenAt<'_, '_, RequestPoint<N, L>>,
    node: &WaitNode<'_, RequestPoint<N, L>>,
) -> Option<DerivedUnseen> {
    let ActivityWaitOwner::Session { generation, .. } = &node.party else { return None };
    if !node.rows.is_empty() {
        return None;
    }
    if generation.is_none() {
        return Some(DerivedUnseen::NotVisible);
    }
    // Rows that contradict each other about the session don't say that it had none.
    let refused = node.party.session().is_some_and(|session| seen.index.session_generation_is_disqualified(&session));
    (!refused).then_some(DerivedUnseen::NotListed)
}

impl<'a, N, L> Candidate<'a, RequestPoint<N, L>> {
    fn waiting(row: &'a RequestPoint<N, L>) -> Self {
        Self { waits: Some(true), ..Self::alone(row) }
    }

    /// Nobody waited for it, and this read doesn't name whom it waited for.
    fn alone(row: &'a RequestPoint<N, L>) -> Self {
        Self {
            party: session_party(&row.key.session),
            row: Some(row),
            roles: vec![if is_own_request(row) { Role::Affected } else { Role::Context }],
            waits: None,
            unseen: None,
            waiters: 0,
            named_by: Vec::new(),
        }
    }

    fn rank(&self, key: &ActivityKey) -> u8 {
        if self.row.is_some_and(|row| row.key == *key) {
            0
        } else if self.roles.iter().any(|role| matches!(role, Role::HeadBlocker | Role::LastKnownBlocker)) {
            1
        } else if self.waiters > 0 {
            2
        } else {
            3
        }
    }

    fn waited(&self) -> Option<Counter> {
        self.row.and_then(waited_ms)
    }

    /// Keeps the order the same in every reading of the same rows.
    fn label(&self) -> (ActivityWaitOwner, Option<ActivityKey>) {
        (self.party.clone(), self.row.map(|row| row.key.clone()))
    }
}

/// The IDs of the listed ones: a blocker by its session, a request by its key.
#[derive(Default)]
struct Listed<'c> {
    blockers: BTreeMap<&'c ActivityWaitOwner, String>,
    requests: BTreeMap<&'c ActivityKey, String>,
}

impl<N: NativeSessionDetails + Clone, L: ActivityLock> Case<'_, '_, '_, N, L> {
    fn listing(&self, most: usize) -> Result<DerivedParticipants> {
        let mut taken = DerivedParticipants::default();
        let mut listed = Listed::default();
        for one in self.candidates.iter().take(most) {
            let Some(participant) = self.participant(one) else { continue };
            let id = taken.add(participant)?;
            if one.waiters > 0 {
                listed.blockers.insert(&one.party, id.clone());
            }
            if let Some(row) = one.row {
                listed.requests.insert(&row.key, id);
            }
        }
        taken.omitted_entries = count(self.candidates.len() - taken.entries.len());
        self.connect(&listed, &mut taken)?;
        self.share(&mut taken)?;
        Ok(taken)
    }

    fn participant(&self, one: &Candidate<'_, RequestPoint<N, L>>) -> Option<DerivedParticipant> {
        let roles = one.roles.iter().copied();
        let Some(row) = one.row else {
            let mut named = DerivedParticipant::new(Some(DerivedActor::WaitOwner(one.party.clone())), roles);
            named.unseen = one.unseen;
            // They all name the same session, so the first of them is enough to look it up.
            named.evidence = one.named_by.iter().take(1).map(|&reference| reference.clone()).collect();
            return Some(named);
        };
        let receipt = (*self.seen.receipts.get(&row.key)?).clone();
        let mut participant = DerivedParticipant::from_activity(row, roles, self.seen.at, one.waits, receipt);
        for transaction in participant.sightings.iter_mut().filter_map(|sighting| sighting.transaction.as_mut()) {
            transaction.id = row.open_transaction().map(str::to_owned);
            transaction.began = began(row);
        }
        Some(participant)
    }

    fn connect(&self, listed: &Listed<'_>, taken: &mut DerivedParticipants) -> Result<()> {
        for edge in self.groups.iter().flat_map(|group| &group.edges) {
            let Some(owner) = edge.owner else { continue };
            let blocker = match owner {
                ActivityWaitOwner::Unknown { native_id, reason } => {
                    Some(DerivedWaitBlocker::Unknown { native_id: native_id.clone(), reason: *reason })
                }
                known => listed.blockers.get(known).map(|id| DerivedWaitBlocker::Participant { id: id.clone() }),
            };
            let waiter = listed.requests.get(&edge.waiter.key);
            let receipt = self.seen.receipts.get(&edge.waiter.key);
            match (waiter, blocker, receipt) {
                (Some(waiter), Some(blocker), Some(&receipt)) if taken.edges.len() < MAX_WAIT_EDGES => {
                    taken.connect(self.edge(edge.waiter, waiter.clone(), blocker, receipt.clone()))?;
                }
                _ => taken.omitted_edges = taken.omitted_edges.saturating_add(1),
            }
        }
        Ok(())
    }

    fn edge(
        &self,
        row: &RequestPoint<N, L>,
        waiter: String,
        blocker: DerivedWaitBlocker,
        receipt: DiagnosticEvidenceRef,
    ) -> DerivedWaitEdge {
        let wait = row.wait.as_ref();
        let locks = wait.and_then(|wait| wait.resources.as_deref()).unwrap_or_default();
        let lock = if let [only] = locks { Some(only) } else { None };
        let resource = match wait.map(|wait| wait.identified_resources.as_slice()) {
            Some([only]) => Some(DerivedWaitResource::Identified { resource: only.clone() }),
            _ => lock.and_then(|lock| lock.resource.clone()).map(|lock| DerivedWaitResource::Lock { lock }),
        };
        DerivedWaitEdge {
            waiter,
            blocker,
            observed_at: self.seen.at.into(),
            wait_type: wait.and_then(|wait| wait.native_type.clone()),
            mode: lock.and_then(|lock| lock.mode.clone()),
            held_mode: None,
            resource,
            object: lock.and_then(|lock| lock.object.clone()),
            index: lock.and_then(|lock| lock.index.clone()),
            elapsed_ms: wait.and_then(|wait| wait.elapsed_ms),
            basis: DerivedWaitBasis::EngineReported,
            evidence: vec![receipt],
        }
    }

    /// What several requests waited for at once. All of them count, listed or not.
    fn share(&self, taken: &mut DerivedParticipants) -> Result<()> {
        let mut shared: Vec<(&ObservedWaitResource, Vec<&RequestPoint<N, L>>)> = Vec::new();
        for row in self.candidates.iter().filter_map(|one| one.row) {
            for resource in row.wait.iter().flat_map(|wait| &wait.identified_resources) {
                match shared.iter_mut().find(|(known, _)| *known == resource) {
                    Some((_, rows)) => rows.push(row),
                    None => shared.push((resource, vec![row])),
                }
            }
        }
        shared.retain(|(_, rows)| rows.len() > 1);
        shared.sort_by_key(|(resource, rows)| (Reverse(rows.len()), &resource.native.id));
        taken.omitted_shared_waits = count(shared.len().saturating_sub(MAX_SHARED_WAITS));
        for (resource, rows) in shared.into_iter().take(MAX_SHARED_WAITS) {
            let mut by_type: BTreeMap<&str, u32> = BTreeMap::new();
            for wait_type in rows.iter().filter_map(|row| row.wait.as_ref()?.native_type.as_deref()) {
                *by_type.entry(wait_type).or_default() += 1;
            }
            if by_type.is_empty() {
                continue;
            }
            let longest = rows.iter().max_by_key(|row| waited_ms(row));
            let evidence = longest.and_then(|row| self.seen.receipts.get(&row.key)).map(|&one| one.clone());
            let counted = |(wait_type, waiters): (&str, u32)| DerivedWaitCount { wait_type: wait_type.into(), waiters };
            taken.share(DerivedSharedWait {
                observed_at: self.seen.at.into(),
                resource: resource.clone(),
                object: None,
                object_seen_at: None,
                by_type: by_type.into_iter().map(counted).collect(),
                longest_ms: longest.and_then(|row| waited_ms(row)),
                evidence: evidence.into_iter().collect(),
            })?;
        }
        Ok(())
    }
}

/// Whether the transaction is older than what the session runs now. Equal times don't say which of them came first.
fn began<N, L>(row: &RequestPoint<N, L>) -> Option<DerivedTransactionStart> {
    row.key.request.as_ref()?;
    match row.transaction_age_ms?.cmp(&row.elapsed_ms?) {
        std::cmp::Ordering::Greater => Some(DerivedTransactionStart::BeforeRequest),
        std::cmp::Ordering::Less => Some(DerivedTransactionStart::DuringRequest),
        std::cmp::Ordering::Equal => None,
    }
}

fn waits_for<N, L>(row: &RequestPoint<N, L>, resource: &ObservedWaitResource) -> bool {
    row.request_wait().is_some_and(|wait| wait.identified_resources.contains(resource))
}

fn count(number: usize) -> u32 {
    u32::try_from(number).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests;
