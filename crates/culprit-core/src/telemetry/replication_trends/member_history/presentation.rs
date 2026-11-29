use super::*;
impl ReplicationMemberInterval {
    pub fn guidance(&self) -> String {
        match self.condition {
            ReplicationMemberCondition::WriteConflicts => crate::t!("incident.group.writes.action"),
            ReplicationMemberCondition::FlowControl => crate::t!("incident.galera.flow.action"),
        }
    }

    pub fn verification(&self) -> String {
        match self.condition {
            ReplicationMemberCondition::WriteConflicts => crate::t!("incident.group.writes.verify"),
            ReplicationMemberCondition::FlowControl => crate::t!("incident.galera.flow.verify"),
        }
    }

    pub fn title(&self) -> String {
        let (from, until) = (&self.before.observed_from, &self.after.observed_until);
        match self.increase() {
            Some(MemberImpact::Galera { node, certification: n, .. }) if n > 0 => {
                crate::t!(
                    "incident.galera.conflict.certification",
                    node = node,
                    count = crate::format::digits(n.to_string()),
                    n = n,
                    from = from,
                    until = until
                )
            }
            Some(MemberImpact::Galera { node, aborts: n, .. }) => {
                crate::t!(
                    "incident.galera.conflict.abort",
                    node = node,
                    count = crate::format::digits(n.to_string()),
                    n = n,
                    from = from,
                    until = until
                )
            }
            Some(MemberImpact::Group { member, count: n }) => {
                crate::t!(
                    "incident.group.local_rollbacks",
                    node = member,
                    count = crate::format::digits(n.to_string()),
                    n = n,
                    from = from,
                    until = until
                )
            }
            Some(MemberImpact::FlowControl { nanoseconds }) => crate::t!(
                "incident.galera.flow.pause",
                node = self.after.member.name(),
                seconds = crate::format::digits((nanoseconds / 1_000_000_000).to_string()),
                n = nanoseconds / 1_000_000_000,
                from = from,
                until = until
            ),
            None => String::new(),
        }
    }

    pub fn recorded_details(&self) -> Vec<String> {
        match self.increase() {
            Some(MemberImpact::Galera { certification, aborts, .. }) if certification > 0 && aborts > 0 => {
                vec![crate::t!(
                    "incident.galera.conflict.overlap",
                    count = crate::format::digits(aborts.to_string()),
                    n = aborts
                )]
            }
            _ => Vec::new(),
        }
    }
}
