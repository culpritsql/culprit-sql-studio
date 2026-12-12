//! A reservation belongs to the selected request only at its original generation and statement.
//! A peer must share the same source, point clock and visible admission resource.
use super::{
    ExecutionGrantObservation, MAX_REQUEST_MEMORY_OBSERVATIONS, NativeExecutionGrant, capture::GrantParticipants,
};
use crate::request_work::participant::RequestObservation;
use culprit_model::{NativeIdentity, ObservationBounds, Result};
use culprit_protocol::{CollectionStop, request_work::RequestOrigin};
use std::collections::BTreeSet;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum GrantRole {
    Subject,
    Peer,
}

/// Identity claims from a focused capture. Validate the roster even before its rows arrive.
#[derive(Clone, Copy)]
pub struct GrantRoster<'a> {
    pub subject: Option<&'a NativeIdentity>,
    pub resource: Option<&'a NativeIdentity>,
    pub peers: &'a [NativeIdentity],
}

impl GrantRoster<'_> {
    fn is_valid(self) -> bool {
        let mut identities = BTreeSet::new();
        self.subject.is_none_or(NativeIdentity::is_valid)
            && self.resource.is_none_or(NativeIdentity::is_valid)
            && (self.subject.is_some() || self.resource.is_none())
            && (self.resource.is_some() || self.peers.is_empty())
            && self.peers.len() < MAX_REQUEST_MEMORY_OBSERVATIONS
            && self
                .peers
                .iter()
                .all(|identity| identity.is_valid() && Some(identity) != self.subject && identities.insert(identity))
    }

    fn contains<Request>(self, role: GrantRole, row: &ExecutionGrantObservation<Request>) -> bool {
        self.resource == row.resource.as_ref()
            && match role {
                GrantRole::Subject => self.subject == Some(&row.identity),
                GrantRole::Peer => self.peers.contains(&row.identity),
            }
    }
}

fn original_request<Request: RequestObservation>(
    origin: RequestOrigin<'_>,
    row: &ExecutionGrantObservation<Request>,
) -> bool {
    row.request.as_ref().is_some_and(|request| {
        request.key() == origin.actor && request.statement_identity() == Some(origin.statement_identity)
    })
}

impl GrantParticipants {
    /// The live reader issues numeric grant keys. Resolve a reused number as unverified, and
    /// retain only selected rows before the provider may enrich their SQL text.
    pub fn retain_native(origin: RequestOrigin<'_>, grants: &mut Vec<NativeExecutionGrant>) -> Option<Self> {
        if origin.target.engine() != crate::ID || grants.len() > MAX_REQUEST_MEMORY_OBSERVATIONS {
            return None;
        }
        let database = &origin.target.database()?.database;
        let numeric_key = format!("{}:{}", origin.actor.session.id, origin.actor.request.as_ref()?.id);
        let mut selected = None;
        let mut unverified = false;
        for grant in grants.iter().filter(|row| row.identity.id == numeric_key) {
            if !original_request(origin, grant) {
                unverified = true;
            } else if grant.is_admission_participant(database) {
                if selected.is_some() {
                    return None;
                }
                selected = Some(grant);
            }
        }
        let Some(subject) = selected.cloned() else {
            grants.clear();
            return Some(if unverified { Self::Unverified } else { Self::NotObserved });
        };
        let mut peers = Vec::new();
        grants.retain(|row| {
            if row.identity == subject.identity {
                return true;
            }
            if subject.shares_admission_resource(row, database) {
                peers.push(row.identity.clone());
                return true;
            }
            false
        });
        Some(Self::Observed { subject: subject.identity, resource: subject.resource, peers })
    }
}

/// A retained point can contain provider-defined opaque grant identities. Its request coordinates
/// and exact read window are independent of any textual representation of those identities.
pub struct GrantPoint<'a> {
    origin: RequestOrigin<'a>,
    bounds: ObservationBounds,
    roster: Option<GrantRoster<'a>>,
}

impl<'a> GrantPoint<'a> {
    pub fn new(origin: RequestOrigin<'a>, from: &str, until: &str, roster: Option<GrantRoster<'a>>) -> Option<Self> {
        if origin.target.engine() != crate::ID
            || origin.target.database().is_none()
            || roster.is_some_and(|roster| !roster.is_valid())
        {
            return None;
        }
        Some(Self { origin, bounds: ObservationBounds::new(from, until)?, roster })
    }

    fn role<Request: RequestObservation>(&self, row: &ExecutionGrantObservation<Request>) -> Option<GrantRole> {
        if !row.is_admission_participant(&self.origin.target.database()?.database)
            || !self.bounds.contains(&row.observed_at)
        {
            return None;
        }
        if row.request.as_ref()?.key() != self.origin.actor {
            return Some(GrantRole::Peer);
        }
        original_request(self.origin, row).then_some(GrantRole::Subject)
    }

    /// Row admission never certifies the rest of the capture.
    pub fn member<Request: RequestObservation>(&self, row: &ExecutionGrantObservation<Request>) -> Option<GrantRole> {
        let roster = self.roster?;
        self.role(row).filter(|role| roster.contains(*role, row))
    }

    /// Validate every row, including peers preceding the subject. Only an empty roster
    /// permits a missing subject. The returned position indexes the original receipt order.
    pub fn subject_index<'r, Request: RequestObservation + 'r>(
        &self,
        rows: impl IntoIterator<Item = &'r ExecutionGrantObservation<Request>>,
    ) -> Result<Option<usize>> {
        let invalid = || CollectionStop::InvalidPage.error();
        let mut identities = BTreeSet::new();
        let mut first: Option<&ExecutionGrantObservation<Request>> = None;
        let mut subject = None;
        for (index, row) in rows.into_iter().enumerate() {
            if index >= MAX_REQUEST_MEMORY_OBSERVATIONS {
                return Err(invalid());
            }
            let role = self.role(row).ok_or_else(invalid)?;
            if !identities.insert(&row.identity) || first.is_some_and(|other| !row.same_resource_point(other)) {
                return Err(invalid());
            }
            first.get_or_insert(row);
            if role == GrantRole::Subject {
                if subject.is_some() {
                    return Err(invalid());
                }
                subject = Some((index, row));
            }
        }
        if first.is_some() && subject.is_none() {
            return Err(invalid());
        }
        if let Some(roster) = self.roster
            && (roster.subject != subject.map(|(_, row)| &row.identity)
                || roster.resource != subject.and_then(|(_, row)| row.resource.as_ref())
                || identities.len() != roster.peers.len() + usize::from(roster.subject.is_some())
                || !roster.peers.iter().all(|id| identities.contains(id)))
        {
            return Err(invalid());
        }
        Ok(subject.map(|(index, _)| index))
    }
}
