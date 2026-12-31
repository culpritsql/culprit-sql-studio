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
    use crate::{
        facts::MysqlFact,
        thread_pool::{MariadbThreadGroup, sessions::GroupSessions},
    };
    use culprit_check_kit::{
        declared_incident::KnownCase as _,
        test_support::{between_two_reads, extents, opens_from_its_limit_on, saved_incidents},
    };

    #[test]
    fn every_incident_keeps_its_saved_form_and_opens_from_its_limit_on() {
        let kinds = MysqlDiagnosticIncident::CASES;
        let lines = include_str!("diagnostic_incident/saved.jsonl");
        let saved = saved_incidents(kinds, lines, between_two_reads::<MysqlFact<(), (), ()>>);
        // How many wait is in the row of the group and not in the case.
        let groups = [4, 5].map(|queued| {
            let group = MariadbThreadGroup { group: 2, active: 0, standby: 0, queued, stalled: true };
            let case = group.stalled_group(None, GroupSessions::NotAsked).unwrap();
            ("ThreadPoolGroupStalled", case.limit(), group.extent())
        });
        opens_from_its_limit_on(kinds, extents(&saved).chain(groups));
    }
}
