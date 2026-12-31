//! A member of a MySQL group that failed, and that the group still lists.
use super::MysqlIncidentFamily;
use crate::{
    diagnostic_incident::MysqlDiagnosticIncident,
    group_replication::{GroupMemberName, MYSQL_GROUP_MEMBERS_SOURCE, MysqlGroupMember},
};
use culprit_check_kit::{
    declared_incident::{CaseKind, CaseWords, DeclaredCase, IncidentCase},
    incident_limit::{Extent, IncidentLimit},
};
use culprit_model::{
    i18n::{Message, MessageValue},
    message,
};
use culprit_protocol::{
    NativeRecordIdentity,
    diagnostic_revision::{AfterRestart, IncidentRecovery, TroubleOf},
    recipes::Asks,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

const ONE_LESS: IncidentLimit = IncidentLimit::Once("the group has one member less");
// The server is started again, but the other members are as they were.
const RESTARTED: AfterRestart = AfterRestart::GoesOn;

macro_rules! failed_members {
    ($($(#[$said:meta])* $case:ident),+) => {$(
        $(#[$said])*
        #[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
        #[serde(deny_unknown_fields)]
        #[engine_owners(api = culprit_model, fixed = crate::ID)]
        pub struct $case {
            pub member: GroupMemberName,
            /// How many members the group had, with this one.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            #[ts(optional)]
            pub members: Option<u32>,
        }

        impl $case {
            fn seen(&self) -> Option<Extent> {
                let is_of_a_group = self.members.is_none_or(|members| members > 1);
                (self.member.is_valid() && is_of_a_group).then(Extent::default)
            }
        }

        impl IncidentCase for $case {
            type Incident = MysqlDiagnosticIncident;

            fn family(&self) -> MysqlIncidentFamily {
                MysqlIncidentFamily::Group
            }

            fn accepts_identity(&self, identity: &NativeRecordIdentity) -> bool {
                identity.is_operational_from(MYSQL_GROUP_MEMBERS_SOURCE)
            }

            /// It doesn't say enough to name its row. The key of a member also has the name of the group.
            fn can_open_from(&self, identity: &NativeRecordIdentity) -> bool {
                self.accepts_identity(identity)
            }

            /// The group gets and loses other members in the meantime.
            fn happens_to(&self) -> Option<Vec<&str>> {
                Some(vec![&self.member.id])
            }

            /// A new member has an ID of its own, so the one that failed never comes back when somebody replaces it.
            fn whole_at(&self) -> Option<u32> {
                self.members
            }

            fn unlisted(&self) -> Vec<Message> {
                left_out(&self.member, self.members)
            }
        }
    )+};
}
failed_members!(
    /// The others don't reach it.
    MemberUnreachable,
    /// It stopped with an error.
    MemberError
);

impl DeclaredCase for MemberUnreachable {
    const KIND: CaseKind<Self> = CaseKind {
        of: TroubleOf::Server,
        opened_by: &[crate::questions::GROUP_REPLICATION],
        asks: Asks::OwnReport,
        limit: ONE_LESS,
        responsible: crate::who::CLUSTER,
        names: &[],
        over: IncidentRecovery::CompleteScope(RESTARTED),
        shown_by: Self::seen,
        words: CaseWords {
            title: |case| message!("incident.native.group.unreachable", member = case.member.shown()),
            next_step: |_| message!("incident.native.group.reachability"),
            verify: |_| message!("incident.native.group.verify"),
        },
    };
}

impl DeclaredCase for MemberError {
    const KIND: CaseKind<Self> = CaseKind {
        of: TroubleOf::Server,
        opened_by: &[crate::questions::GROUP_REPLICATION],
        asks: Asks::OwnReport,
        limit: ONE_LESS,
        responsible: crate::who::CLUSTER,
        names: &[],
        over: IncidentRecovery::CompleteScope(RESTARTED),
        shown_by: Self::seen,
        words: CaseWords {
            title: |case| message!("incident.native.group.error", member = case.member.shown()),
            next_step: |_| message!("incident.native.group.next"),
            verify: |_| message!("incident.native.group.verify"),
        },
    };
}

/// `members` is how many the whole list has, with this one. `None` if the read doesn't have all of it.
pub fn failure(member: &MysqlGroupMember, members: Option<u32>) -> Option<MysqlDiagnosticIncident> {
    let name = || member.name();
    match member.state.as_str() {
        "ERROR" => Some(MysqlDiagnosticIncident::GroupMemberError(MemberError { member: name(), members })),
        "UNREACHABLE" => {
            Some(MysqlDiagnosticIncident::GroupMemberUnreachable(MemberUnreachable { member: name(), members }))
        }
        _ => None,
    }
}

pub fn recovered(member: &MysqlGroupMember) -> bool {
    member.state == "ONLINE"
}

/// A group takes out a member that it can't reach for a few seconds, and then no server lists it. A server that left
/// its group itself doesn't list the others any more.
fn left_out(member: &GroupMemberName, members: Option<u32>) -> Vec<Message> {
    let whole =
        |members| message!("incident.mysql.group.whole_again", members = MessageValue::Count(f64::from(members)));
    [message!("incident.mysql.group.left_out", member = member.shown())].into_iter().chain(members.map(whole)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_member_that_failed_has_an_id_and_was_one_of_several() {
        let is_seen = |id: &str, members| {
            MemberError { member: GroupMemberName { id: id.into(), address: None }, members }.seen().is_some()
        };
        assert!(is_seen("a", Some(2)));
        assert!(is_seen("a", None), "nobody knows how many there were");
        assert!(!is_seen("a", Some(1)));
        assert!(!is_seen("", Some(2)));
    }
}
