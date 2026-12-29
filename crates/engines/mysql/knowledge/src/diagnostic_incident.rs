//! The incidents that MySQL's and MariaDB's own rows show. Each line names the type beside the rule that declares it.
use crate::{
    admission_history::MysqlConnectionRefusalInterval,
    auto_increment::LastNumbers,
    digest_history::MysqlDigestRegression,
    incidents::{MysqlChannelFailure, MysqlIncidentFamily, MysqlVerdict, galera, group_member},
    innodb_purge::InnodbPurgeBacklog,
    innodb_waits::InnodbWaitInterval,
    member_history::ReplicationMemberInterval,
    member_loss::GroupMemberLoss,
    thread_pool::StalledGroup,
};
use culprit_check_kit::own_incidents;
use serde::{Deserialize, Serialize};
use std::convert::Infallible;
use ts_rs::TS;

own_incidents! {
    #[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
    #[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
    #[engine_owners(api = culprit_model, fixed = crate::ID)]
    pub enum MysqlDiagnosticIncident in MysqlIncidentFamily, explained by MysqlVerdict, dated by Infallible {
        ChannelStopped(MysqlChannelFailure),
        MysqlDigestRegression { regression: Box<MysqlDigestRegression> },
        ConnectionRefusals { interval: Box<MysqlConnectionRefusalInterval> },
        InnodbPurgeBacklog { crossing: Box<InnodbPurgeBacklog> },
        InnodbWaits { interval: Box<InnodbWaitInterval> },
        ReplicationMemberChange { interval: Box<ReplicationMemberInterval> },
        AutoIncrementBoundary(LastNumbers),
        ThreadPoolGroupStalled(StalledGroup),
        GaleraNonPrimary as galera::NonPrimary,
        GaleraDisconnected as galera::Disconnected,
        GroupMemberUnreachable(group_member::MemberUnreachable),
        GroupMemberError(group_member::MemberError),
        /// The group has taken it off its list, or it left the group itself. Nobody saw which of them happened.
        GroupMemberGone { loss: Box<GroupMemberLoss> },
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
