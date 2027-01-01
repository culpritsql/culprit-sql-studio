//! A member that is missing from the list of its MySQL group.
//!
//! A group takes out a member that it can't reach after some seconds, and nobody lists it any more. Most reads come too
//! late to see that it failed, so two lists that lack it are all there is. They don't say why it's gone.
use crate::{
    diagnostic_incident::MysqlDiagnosticIncident,
    group_replication::{GroupMemberName, MYSQL_GROUP_MEMBERS_SOURCE, MysqlGroupMember, mysql_group_point_key},
    incidents::{MysqlIncidentFamily, group_member},
    own_members::only,
};
use culprit_check_kit::{
    declared_incident::{CaseKind, CaseWords, DeclaredCase, IncidentCase},
    incident_limit::{Extent, IncidentLimit},
};
use culprit_model::{
    ObservationBounds,
    i18n::{Message, MessageValue},
    ids::valid_evidence_key as valid_key,
    message,
};
use culprit_protocol::{
    DiagnosticEvidenceRef, MAX_COUNTER_HISTORY_SPAN, NativeRecordIdentity,
    counter_history::CounterEvidence,
    diagnostic_revision::{AfterRestart, IncidentRecovery, TroubleOf},
    recipes::Asks,
};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use ts_rs::TS;

/// A server that is updated comes back after a few minutes. Two lists that are closer together can both be from that
/// time.
const RESTART: Duration = Duration::from_secs(4 * 60);

/// One row of the list. The host has checked its receipt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListedMember {
    pub reference: DiagnosticEvidenceRef,
    pub member: MysqlGroupMember,
    /// Whether it's the server that was asked for the list.
    pub is_own: bool,
    /// How many members the whole list has. `None` if the read lacks a part of it, and if the server lists only itself.
    pub members: Option<u32>,
}

impl ListedMember {
    fn read(&self) -> GroupListRead {
        GroupListRead { reference: self.reference.clone(), observed_at: self.member.observed_at.clone() }
    }

    /// It works in the group, or copies the data to do so. One that failed has an incident of its own.
    fn takes_part(&self) -> bool {
        group_member::recovered(&self.member) || self.member.state == "RECOVERING"
    }
}

/// The members of a group, as one of its servers lists them. A server that left its group, or that was cut off from it,
/// isn't online in it and knows nothing about the others.
#[derive(Clone, Debug)]
pub struct GroupList {
    own: ListedMember,
    others: Vec<ListedMember>,
    /// How many there are. `None` if one is not among these rows, so nobody can say who is missing.
    members: Option<u32>,
}

impl GroupList {
    pub fn of(rows: Vec<ListedMember>) -> Option<Self> {
        let (own, others): (Vec<_>, Vec<_>) = rows.into_iter().partition(|row| row.is_own);
        let own = only(own).filter(|own| group_member::recovered(&own.member))?;
        let members = own.members.filter(|members| *members as usize == others.len() + 1);
        Some(Self { own, others, members })
    }

    fn lists(&self, member: &str) -> bool {
        std::iter::once(&self.own).chain(&self.others).any(|row| row.member.member_id == member)
    }

    fn online(&self) -> u32 {
        1 + self.others.iter().filter(|row| group_member::recovered(&row.member)).count() as u32
    }

    fn is_by_the_same_server(&self, other: &Self) -> bool {
        let (one, other) = (&self.own.member, &other.own.member);
        one.group_id == other.group_id && one.channel == other.channel && one.member_id == other.member_id
    }

    /// The members of the list `had` that neither the next one, `before`, nor this one has. During an upgrade the members
    /// are missing one after the other, each for a short time, so one list without a member is no trouble. Neither is it
    /// one if others have taken their places by now.
    pub fn losses(&self, had: &Self, before: &Self) -> Vec<GroupMemberLoss> {
        let (Some(members), Some(_), Some(_)) = (had.members, before.members, self.members) else { return Vec::new() };
        let online = self.online();
        if !before.is_by_the_same_server(had) || !self.is_by_the_same_server(before) || online >= members {
            return Vec::new();
        }
        let is_gone = |row: &&ListedMember| {
            let member = &row.member.member_id;
            row.takes_part() && !before.lists(member) && !self.lists(member)
        };
        let loss = |row: &ListedMember| GroupMemberLoss {
            group: row.member.group_id.clone(),
            channel: row.member.channel.clone(),
            member: row.member.name(),
            members,
            online,
            listed: row.read(),
            missing: before.own.read(),
            still_missing: self.own.read(),
        };
        had.others.iter().filter(is_gone).map(loss).filter(GroupMemberLoss::is_valid).collect()
    }

    /// Whether this is the last list of the loss, or its own row in it.
    pub fn ends(&self, loss: &GroupMemberLoss) -> bool {
        loss.is_valid() && self.own.read() == loss.still_missing && !self.lists(&loss.member.id)
    }
}

/// A row of the list, and when the server read it.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct GroupListRead {
    pub reference: DiagnosticEvidenceRef,
    pub observed_at: String,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct GroupMemberLoss {
    pub group: String,
    pub channel: String,
    pub member: GroupMemberName,
    /// How many members the group had, with this one.
    pub members: u32,
    /// How many were online in the last of the three lists.
    pub online: u32,
    /// The row of the member in the last list that has it.
    pub listed: GroupListRead,
    /// The server that made the lists, in the first one without the member.
    pub missing: GroupListRead,
    /// The same server in the next one.
    pub still_missing: GroupListRead,
}

impl DeclaredCase for GroupMemberLoss {
    const KIND: CaseKind<Self> = CaseKind {
        of: TroubleOf::Server,
        opened_by: &[crate::questions::GROUP_REPLICATION],
        asks: Asks::Reads(&["mysql.group-member-log"]),
        limit: IncidentLimit::Decided("two lists lack it that are farther apart than a restart takes"),
        responsible: crate::who::MEMBER_GONE,
        names: &[],
        // The server is started again, but the other members are as they were.
        over: IncidentRecovery::CompleteScope(AfterRestart::GoesOn),
        shown_by: |loss| loss.is_valid().then(Extent::default),
        words: CaseWords {
            title: Self::title,
            next_step: Self::guidance,
            verify: |_| message!("incident.native.group.verify"),
        },
    };
}

impl IncidentCase for GroupMemberLoss {
    type Incident = MysqlDiagnosticIncident;

    fn family(&self) -> MysqlIncidentFamily {
        MysqlIncidentFamily::Group
    }

    fn accepts_identity(&self, identity: &NativeRecordIdentity) -> bool {
        identity.is_operational_from(MYSQL_GROUP_MEMBERS_SOURCE)
    }

    /// The incident is about the member, although the row of another one shows that it's gone.
    fn can_open_from(&self, identity: &NativeRecordIdentity) -> bool {
        self.listed.reference.is_of(identity)
    }

    /// The group gets and loses other members in the meantime.
    fn happens_to(&self) -> Option<Vec<&str>> {
        Some(vec![&self.member.id])
    }

    /// A new member has an ID of its own, so the one that is gone never comes back when somebody replaces it.
    fn whole_at(&self) -> Option<u32> {
        Some(self.members)
    }

    fn unlisted(&self) -> Vec<Message> {
        vec![self.end()]
    }

    fn recorded_details(&self) -> Vec<Message> {
        self.who_still_takes_part()
    }
}

impl GroupMemberLoss {
    /// Whether a row of the group's list is about this member.
    fn names(&self, member: &str, row: &NativeRecordIdentity) -> bool {
        let key = mysql_group_point_key(MYSQL_GROUP_MEMBERS_SOURCE, &self.group, &self.channel, member);
        matches!(row, NativeRecordIdentity::Operational { key: own, .. } if key.is_ok_and(|key| key == *own))
    }

    pub fn is_valid(&self) -> bool {
        let is_member = |row: &NativeRecordIdentity| self.names(&self.member.id, row);
        let reads = [&self.listed, &self.missing, &self.still_missing];
        let observer = &self.missing.reference.native_key;
        [&self.group, &self.channel].into_iter().all(|name| valid_key(name))
            && self.member.is_valid()
            && (1..self.members).contains(&self.online)
            && reads.iter().all(|read| read.is_valid())
            && reads.windows(2).all(|pair| pair[1].after(pair[0]).is_some())
            && self.still_missing.after(&self.missing).is_some_and(|between| between >= RESTART)
            && is_member(&self.listed.reference.native_key)
            && !is_member(observer)
            && *observer == self.still_missing.reference.native_key
    }

    /// Whether this is the row of the server that made the lists, in the last one.
    pub fn is_listed_by(&self, own: &MysqlGroupMember) -> bool {
        (&own.group_id, &own.channel, &own.observed_at) == (&self.group, &self.channel, &self.still_missing.observed_at)
            && self.names(&own.member_id, &self.still_missing.reference.native_key)
    }

    pub fn evidence(&self) -> CounterEvidence<'_> {
        CounterEvidence::missing(&self.listed.reference, &self.missing.reference, &self.still_missing.reference)
    }

    fn title(&self) -> Message {
        message!(
            "incident.mysql.group.gone",
            member = self.member.shown(),
            from = MessageValue::Timestamp(self.listed.observed_at.clone()),
            until = MessageValue::Timestamp(self.missing.observed_at.clone())
        )
    }

    fn guidance(&self) -> Message {
        message!("incident.mysql.group.gone.next", member = self.member.shown())
    }

    fn who_still_takes_part(&self) -> Vec<Message> {
        let count = |members: u32| MessageValue::Count(f64::from(members));
        vec![
            message!("incident.mysql.group.gone.count", members = count(self.members), online = count(self.online)),
            message!("incident.mysql.group.gone.cause"),
        ]
    }

    /// What ends the incident, as long as no list has the member again.
    fn end(&self) -> Message {
        let members = MessageValue::Count(f64::from(self.members));
        message!("incident.mysql.group.gone.end", member = self.member.shown(), members = members)
    }
}

impl GroupListRead {
    fn is_valid(&self) -> bool {
        self.reference.is_valid() && self.reference.native_key.is_operational_from(MYSQL_GROUP_MEMBERS_SOURCE)
    }

    /// How long after the other read this one was. `None` if they don't belong to one history.
    fn after(&self, before: &Self) -> Option<Duration> {
        let is_another = before.reference.capture != self.reference.capture
            && before.reference.source_scope_id == self.reference.source_scope_id;
        let between = ObservationBounds::new(&before.observed_at, &self.observed_at).filter(|_| is_another)?;
        between.duration().filter(|time| !time.is_zero() && *time <= MAX_COUNTER_HISTORY_SPAN)
    }
}

#[cfg(any(test, feature = "native-test-support"))]
pub mod test_support;
#[cfg(test)]
mod tests;
