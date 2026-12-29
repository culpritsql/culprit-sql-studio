//! Incidents, their original evidence and operator guidance belong to the same native owner.
use crate::{
    admission_history::MysqlConnectionRefusalInterval,
    digest_history::MysqlDigestRegression,
    group_replication::GroupMemberName,
    incidents::{GaleraFailure, GroupMemberFailure, MysqlIncidentFamily, MysqlVerdict},
    innodb_purge::InnodbPurgeBacklog,
    innodb_waits::InnodbWaitInterval,
    member_history::{ReplicationMemberCondition, ReplicationMemberIdentity, ReplicationMemberInterval},
    member_loss::GroupMemberLoss,
    replication_trends::ReplicationMemberFailure,
    thread_pool,
};
use culprit_check_kit::incident_limit::{Extent, IncidentLimit, LimitedIncident};
use culprit_model::{NativeQueryIdentity, i18n::Message, message};
use culprit_model::{ids::valid_evidence_key as valid_key, resources::LowSequenceHeadroom};
use culprit_protocol::NativeRecordIdentity;
use culprit_protocol::derived_diagnosis::responsibility::Responsibility;
use culprit_protocol::diagnostic_revision::{AfterRestart, IncidentRecovery, NativeIncident, OldMoment};
use culprit_protocol::own_incidents::{IncidentDetail, OwnIncident};
use culprit_protocol::recipes::Trigger;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum MysqlDiagnosticIncident {
    ChannelStopped(crate::incidents::MysqlChannelFailure),
    MysqlDigestRegression {
        regression: Box<MysqlDigestRegression>,
    },
    ConnectionRefusals {
        interval: Box<MysqlConnectionRefusalInterval>,
    },
    InnodbPurgeBacklog {
        crossing: Box<InnodbPurgeBacklog>,
    },
    InnodbWaits {
        interval: Box<InnodbWaitInterval>,
    },
    ReplicationMemberChange {
        interval: Box<ReplicationMemberInterval>,
    },
    AutoIncrementBoundary {
        column: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        remaining_steps: Option<std::num::NonZeroU16>,
    },
    ThreadPoolGroupStalled {
        group: u32,
    },
    GaleraNonPrimary,
    GaleraDisconnected,
    GroupMemberUnreachable {
        member: GroupMemberName,
        /// How many members the group had, with this one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        members: Option<u32>,
    },
    GroupMemberError {
        member: GroupMemberName,
        /// How many members the group had, with this one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        members: Option<u32>,
    },
    /// The group has taken it off its list, or it left the group itself. Nobody saw which of them happened.
    GroupMemberGone {
        loss: Box<GroupMemberLoss>,
    },
}

impl OwnIncident for MysqlDiagnosticIncident {
    type Family = MysqlIncidentFamily;
    type Verdict = MysqlVerdict;

    fn family(&self) -> MysqlIncidentFamily {
        match self {
            Self::ChannelStopped(_) => MysqlIncidentFamily::Channels,
            Self::MysqlDigestRegression { .. } => MysqlIncidentFamily::Digests,
            Self::AutoIncrementBoundary { .. } => MysqlIncidentFamily::Allocators,
            Self::InnodbWaits { .. } | Self::InnodbPurgeBacklog { .. } | Self::ConnectionRefusals { .. } => {
                MysqlIncidentFamily::GlobalStatus
            }
            Self::ThreadPoolGroupStalled { .. } => MysqlIncidentFamily::ThreadPool,
            Self::ReplicationMemberChange { interval } => match interval.after.member {
                ReplicationMemberIdentity::Galera { .. } => MysqlIncidentFamily::Galera,
                ReplicationMemberIdentity::MysqlGroup { .. } => MysqlIncidentFamily::Group,
            },
            Self::GaleraNonPrimary | Self::GaleraDisconnected => MysqlIncidentFamily::Galera,
            Self::GroupMemberError { .. } | Self::GroupMemberUnreachable { .. } | Self::GroupMemberGone { .. } => {
                MysqlIncidentFamily::Group
            }
        }
    }

    fn explained_by(&self, MysqlVerdict::SourcePurgedGtids: &MysqlVerdict) -> Option<IncidentDetail> {
        let Self::ChannelStopped(failure) = self else { return None };
        let purged = failure.purged_gtid_subject()?;
        Some(IncidentDetail { explanation: purged.explanation(), investigation: Some(purged.investigation()) })
    }
}

impl MysqlDiagnosticIncident {
    pub fn from_thread_group(point: &thread_pool::MariadbThreadGroup) -> Option<Self> {
        (point.is_valid() && point.stalled_with_waiters())
            .then_some(Self::ThreadPoolGroupStalled { group: point.group })
    }

    pub fn from_failure(failure: ReplicationMemberFailure) -> Self {
        match failure {
            ReplicationMemberFailure::Galera(GaleraFailure::NonPrimary) => Self::GaleraNonPrimary,
            ReplicationMemberFailure::Galera(GaleraFailure::Disconnected) => Self::GaleraDisconnected,
            ReplicationMemberFailure::Group { member, failure: GroupMemberFailure::Error, members } => {
                Self::GroupMemberError { member, members }
            }
            ReplicationMemberFailure::Group { member, failure: GroupMemberFailure::Unreachable, members } => {
                Self::GroupMemberUnreachable { member, members }
            }
        }
    }
}

impl LimitedIncident for MysqlDiagnosticIncident {
    #[deny(clippy::wildcard_enum_match_arm)]
    fn incident_limit(&self) -> IncidentLimit {
        match self {
            Self::ChannelStopped(_) => IncidentLimit::Once("the replica gets no more changes"),
            Self::MysqlDigestRegression { .. } => IncidentLimit::SLOWER,
            Self::ConnectionRefusals { .. } | Self::InnodbWaits { .. } => IncidentLimit::COUNTER,
            Self::ReplicationMemberChange { interval } => match interval.condition {
                ReplicationMemberCondition::WriteConflicts => IncidentLimit::COUNTER,
                ReplicationMemberCondition::FlowControl => {
                    IncidentLimit::Decided("the cluster stopped writes for a part of the time")
                }
            },
            Self::InnodbPurgeBacklog { .. } => IncidentLimit::Decided("the limit that the server is configured with"),
            Self::AutoIncrementBoundary { .. } => IncidentLimit::Decided("the last tenth of the numbers"),
            // The server calls a group stalled only after a while, so one look is enough to see that they wait.
            Self::ThreadPoolGroupStalled { .. } => IncidentLimit::CROWD,
            Self::GaleraNonPrimary | Self::GaleraDisconnected => {
                IncidentLimit::Once("the node answers no more queries")
            }
            Self::GroupMemberUnreachable { .. } | Self::GroupMemberError { .. } => {
                IncidentLimit::Once("the group has one member less")
            }
            Self::GroupMemberGone { .. } => {
                IncidentLimit::Decided("two lists lack it that are farther apart than a restart takes")
            }
        }
    }

    fn incident_extent(&self) -> Extent {
        let times = |count: Option<u64>| Extent { count, ..Extent::default() };
        match self {
            Self::MysqlDigestRegression { regression } => regression.more_time(),
            Self::ConnectionRefusals { interval } => times(interval.increase()),
            Self::InnodbWaits { interval } => times(interval.increase()),
            Self::ReplicationMemberChange { interval } => times(interval.conflicts()),
            _ => Extent::default(),
        }
    }
}

impl NativeIncident for MysqlDiagnosticIncident {
    fn is_valid(&self) -> bool {
        match self {
            Self::ChannelStopped(failure) => failure.is_valid(),
            Self::MysqlDigestRegression { regression } => regression.is_valid(),
            Self::AutoIncrementBoundary { column, remaining_steps } => {
                valid_key(column) && LowSequenceHeadroom::accepts_steps(*remaining_steps)
            }
            Self::InnodbWaits { interval } => interval.increase().is_some(),
            Self::InnodbPurgeBacklog { crossing } => crossing.exceeded_limit(),
            Self::ConnectionRefusals { interval } => interval.increase().is_some(),
            Self::ReplicationMemberChange { interval } => interval.is_valid(),
            Self::ThreadPoolGroupStalled { .. } | Self::GaleraNonPrimary | Self::GaleraDisconnected => true,
            Self::GroupMemberError { member, members } | Self::GroupMemberUnreachable { member, members } => {
                member.is_valid() && members.is_none_or(|members| members > 1)
            }
            Self::GroupMemberGone { loss } => loss.is_valid(),
        }
    }

    fn accepts_identity(&self, identity: &NativeRecordIdentity) -> bool {
        match self {
            Self::ChannelStopped(failure) => failure.accepts_identity(identity),
            // One row has the counters of many statements, and the next read can have this one in another row.
            Self::MysqlDigestRegression { .. } => {
                identity.is_operational_from(crate::digest_history::MYSQL_DIGEST_SOURCE)
            }
            Self::InnodbWaits { interval } => &interval.after.reference.native_key == identity,
            Self::InnodbPurgeBacklog { crossing } => &crossing.after.reference.native_key == identity,
            Self::ConnectionRefusals { interval } => &interval.after.reference.native_key == identity,
            Self::ReplicationMemberChange { interval } => &interval.after.reference.native_key == identity,
            Self::AutoIncrementBoundary { .. } => identity.is_operational_from(crate::incidents::ALLOCATOR_SOURCE),
            Self::ThreadPoolGroupStalled { .. } => {
                identity.is_operational_from(thread_pool::MARIADB_THREAD_POOL_GROUPS)
            }
            Self::GaleraNonPrimary | Self::GaleraDisconnected => {
                identity.is_operational_from(crate::galera::MARIADB_GALERA_SOURCE)
            }
            Self::GroupMemberError { .. } | Self::GroupMemberUnreachable { .. } | Self::GroupMemberGone { .. } => {
                identity.is_operational_from(crate::group_replication::MYSQL_GROUP_MEMBERS_SOURCE)
            }
        }
    }

    #[deny(clippy::wildcard_enum_match_arm)]
    fn can_open_from(&self, identity: &NativeRecordIdentity) -> bool {
        match self {
            Self::MysqlDigestRegression { regression } => &regression.end.reference.native_key == identity,
            // The incident is about the member, although the row of another one shows that it's gone.
            Self::GroupMemberGone { loss } => &loss.listed.reference.native_key == identity,
            // None of these says enough to name its row. The key of a member, for example, has the name of the group.
            Self::AutoIncrementBoundary { .. }
            | Self::ThreadPoolGroupStalled { .. }
            | Self::GaleraNonPrimary
            | Self::GaleraDisconnected
            | Self::GroupMemberError { .. }
            | Self::GroupMemberUnreachable { .. }
            // These name their row, and no other shows them.
            | Self::ChannelStopped(_)
            | Self::InnodbWaits { .. }
            | Self::InnodbPurgeBacklog { .. }
            | Self::ConnectionRefusals { .. }
            | Self::ReplicationMemberChange { .. } => self.accepts_identity(identity),
        }
    }

    fn statement(&self) -> Option<&NativeQueryIdentity> {
        match self {
            Self::MysqlDigestRegression { regression } => Some(&regression.digest),
            _ => None,
        }
    }

    /// What a column has left changes with each row that is inserted, counters change all the time, and a group gets
    /// and loses members.
    #[deny(clippy::wildcard_enum_match_arm)]
    fn happens_to(&self) -> Option<Vec<&str>> {
        match self {
            Self::AutoIncrementBoundary { column, .. } => Some(vec![column]),
            Self::MysqlDigestRegression { regression } => {
                Some(vec![&regression.digest.query_id, regression.schema().unwrap_or_default()])
            }
            Self::ConnectionRefusals { interval } => Some(vec![&interval.member]),
            Self::InnodbPurgeBacklog { crossing } => Some(vec![&crossing.after.member]),
            Self::InnodbWaits { interval } => Some(vec![interval.wait.metric(), &interval.member]),
            Self::ReplicationMemberChange { interval } => {
                Some(vec![interval.condition.name(), interval.after.member.name()])
            }
            Self::GroupMemberUnreachable { member, .. } | Self::GroupMemberError { member, .. } => {
                Some(vec![&member.id])
            }
            Self::GroupMemberGone { loss } => Some(vec![&loss.member.id]),
            Self::ChannelStopped(_)
            | Self::ThreadPoolGroupStalled { .. }
            | Self::GaleraNonPrimary
            | Self::GaleraDisconnected => None,
        }
    }

    /// A new member has an ID of its own, so the one that failed never comes back when somebody replaces it.
    fn whole_at(&self) -> Option<u32> {
        match self {
            Self::GroupMemberUnreachable { members, .. } | Self::GroupMemberError { members, .. } => *members,
            Self::GroupMemberGone { loss } => Some(loss.members),
            _ => None,
        }
    }

    fn unlisted(&self) -> Vec<Message> {
        match self {
            Self::GroupMemberUnreachable { member, members } | Self::GroupMemberError { member, members } => {
                crate::incidents::member_left_out(member, *members)
            }
            Self::GroupMemberGone { loss } => vec![loss.end()],
            _ => Vec::new(),
        }
    }

    fn recovery_policy(&self) -> IncidentRecovery {
        match self {
            Self::ThreadPoolGroupStalled { .. } => IncidentRecovery::CompleteScope(AfterRestart::Over),
            // The server is started again, but the other members and the source of a channel are as they were.
            Self::ChannelStopped(_)
            | Self::GaleraNonPrimary
            | Self::GaleraDisconnected
            | Self::GroupMemberUnreachable { .. }
            | Self::GroupMemberError { .. }
            | Self::GroupMemberGone { .. } => IncidentRecovery::CompleteScope(AfterRestart::GoesOn),
            // The server only counts these, so each is something that happened between two reads. Nothing else tells of it.
            Self::ConnectionRefusals { .. } | Self::InnodbWaits { .. } | Self::ReplicationMemberChange { .. } => {
                IncidentRecovery::Moment(OldMoment::OnlyInAnIncident)
            }
            // A statement can stay slow, and the old versions stay on the disk.
            Self::MysqlDigestRegression { .. } | Self::InnodbPurgeBacklog { .. } => {
                IncidentRecovery::Compared(AfterRestart::GoesOn)
            }
            Self::AutoIncrementBoundary { .. } => IncidentRecovery::Listed(AfterRestart::GoesOn),
        }
    }

    fn recorded_details(&self) -> Vec<Message> {
        match self {
            Self::MysqlDigestRegression { regression } => regression.recorded_details(),
            Self::ReplicationMemberChange { interval } => interval.recorded_details(),
            Self::GroupMemberGone { loss } => loss.recorded_details(),
            _ => Vec::new(),
        }
    }

    fn trigger(&self) -> Trigger {
        Trigger::Own(self.own_trigger())
    }

    fn responsible(&self) -> Responsibility {
        match self {
            Self::ChannelStopped(_) => crate::who::CHANNEL,
            Self::MysqlDigestRegression { .. } => culprit_check_kit::who::MEASURED_STATEMENT,
            Self::ConnectionRefusals { .. } => crate::who::REFUSED_CONNECTIONS,
            Self::InnodbPurgeBacklog { .. } => crate::who::OLD_VERSIONS,
            Self::InnodbWaits { .. } => crate::who::STORAGE_ENGINE_WAITS,
            Self::ReplicationMemberChange { .. } => crate::who::MEMBER_CHANGE,
            // The column is what has to change.
            Self::AutoIncrementBoundary { .. } => Responsibility::ItsSubject,
            Self::ThreadPoolGroupStalled { .. } => crate::who::THREAD_POOL,
            Self::GaleraNonPrimary
            | Self::GaleraDisconnected
            | Self::GroupMemberUnreachable { .. }
            | Self::GroupMemberError { .. } => crate::who::CLUSTER,
            Self::GroupMemberGone { .. } => crate::who::MEMBER_GONE,
        }
    }

    fn title(&self) -> Message {
        match self {
            Self::ChannelStopped(failure) => failure.title(),
            Self::ThreadPoolGroupStalled { group } => thread_pool::stalled_title(*group),
            Self::AutoIncrementBoundary { column, remaining_steps } => {
                crate::auto_increment::title(column, *remaining_steps)
            }
            Self::InnodbWaits { interval } => interval.title(),
            Self::MysqlDigestRegression { regression } => regression.title(),
            Self::InnodbPurgeBacklog { crossing } => crossing.title(),
            Self::ConnectionRefusals { interval } => interval.title(),
            Self::ReplicationMemberChange { interval } => interval.title(),
            Self::GaleraNonPrimary => GaleraFailure::NonPrimary.title(),
            Self::GaleraDisconnected => GaleraFailure::Disconnected.title(),
            Self::GroupMemberUnreachable { member, .. } => GroupMemberFailure::Unreachable.title(member),
            Self::GroupMemberError { member, .. } => GroupMemberFailure::Error.title(member),
            Self::GroupMemberGone { loss } => loss.title(),
        }
    }

    fn guidance(&self) -> Message {
        match self {
            Self::ChannelStopped(failure) => failure.guidance(),
            Self::ThreadPoolGroupStalled { .. } => thread_pool::stalled_guidance(),
            Self::AutoIncrementBoundary { .. } => {
                message!("incident.native.sequence.next")
            }
            Self::InnodbWaits { interval } => interval.wait.guidance(),
            Self::MysqlDigestRegression { regression } => regression.guidance(),
            Self::InnodbPurgeBacklog { crossing } => crossing.guidance(),
            Self::ConnectionRefusals { interval } => interval.guidance(),
            Self::ReplicationMemberChange { interval } => interval.guidance(),
            Self::GaleraNonPrimary | Self::GaleraDisconnected => GaleraFailure::guidance(),
            Self::GroupMemberUnreachable { .. } => GroupMemberFailure::Unreachable.guidance(),
            Self::GroupMemberError { .. } => GroupMemberFailure::Error.guidance(),
            Self::GroupMemberGone { loss } => loss.guidance(),
        }
    }

    fn verification(&self) -> Message {
        match self {
            Self::ChannelStopped(_) => crate::incidents::channel_failure_verification(),
            Self::ThreadPoolGroupStalled { .. } => thread_pool::stalled_verification(),
            Self::AutoIncrementBoundary { .. } => {
                message!("incident.native.sequence.verify")
            }
            Self::InnodbWaits { interval } => interval.wait.verification(),
            Self::MysqlDigestRegression { regression } => regression.verification(),
            Self::InnodbPurgeBacklog { crossing } => crossing.verification(),
            Self::ConnectionRefusals { interval } => interval.verification(),
            Self::ReplicationMemberChange { interval } => interval.verification(),
            Self::GroupMemberError { .. } | Self::GroupMemberUnreachable { .. } | Self::GroupMemberGone { .. } => {
                GroupMemberFailure::verification()
            }
            Self::GaleraNonPrimary | Self::GaleraDisconnected => GaleraFailure::verification(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_check_kit::test_support::saved_incidents;

    #[test]
    fn every_incident_keeps_its_saved_form() {
        saved_incidents::<MysqlDiagnosticIncident>(
            MysqlDiagnosticIncident::ASKS,
            include_str!("diagnostic_incident/saved.jsonl"),
        );
    }
}
