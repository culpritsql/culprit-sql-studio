use super::super::mysql::membership;
use super::*;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
#[engine_owners(owner = Self::admission_owner)]
pub enum ReplicationMemberIdentity {
    Galera { node: String, cluster: String },
    MysqlGroup { member: String, group: String, channel: String, view: String },
}

impl ReplicationMemberIdentity {
    fn admission_owner(&self) -> Option<crate::EngineId> {
        match self {
            Self::Galera { .. } | Self::MysqlGroup { .. } => Some(crate::engines::admission_ids::MYSQL),
        }
    }

    pub(super) fn name(&self) -> &str {
        match self {
            Self::Galera { node, .. } => node,
            Self::MysqlGroup { member, .. } => member,
        }
    }

    pub(super) fn native_source(&self) -> &'static str {
        match self {
            Self::Galera { .. } => MARIADB_GALERA_SOURCE,
            Self::MysqlGroup { .. } => MYSQL_GROUP_STATISTICS_SOURCE,
        }
    }

    pub(super) fn source(&self) -> ProviderIncidentSource {
        match self {
            Self::Galera { .. } => ProviderIncidentSource::GaleraComponent,
            Self::MysqlGroup { .. } => ProviderIncidentSource::GroupMembership,
        }
    }

    pub(super) fn valid_for(&self, identity: &NativeRecordIdentity) -> bool {
        let NativeRecordIdentity::Operational { source, key } = identity else { return false };
        source == self.native_source()
            && membership::member_guid(self.name())
            && match self {
                Self::Galera { cluster, .. } => key == source && membership::member_guid(cluster),
                Self::MysqlGroup { member, group, channel, view } => {
                    membership::member_guid(group)
                        && valid_key(channel)
                        && valid_key(view)
                        && mysql_group_point_key(source, group, channel, member).is_ok_and(|expected| expected == *key)
                }
            }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
#[engine_owners(owner = Self::admission_owner)]
pub enum ReplicationMemberCounters {
    Galera {
        certification_failures: Option<String>,
        applier_aborts: Option<String>,
        paused_nanoseconds: Option<String>,
    },
    MysqlGroup {
        local_rollbacks: String,
    },
}

impl ReplicationMemberCounters {
    fn admission_owner(&self) -> Option<crate::EngineId> {
        match self {
            Self::Galera { .. } | Self::MysqlGroup { .. } => Some(crate::engines::admission_ids::MYSQL),
        }
    }

    pub(super) fn valid_for(&self, member: &ReplicationMemberIdentity) -> bool {
        match (self, member) {
            (
                Self::Galera { certification_failures, applier_aborts, paused_nanoseconds },
                ReplicationMemberIdentity::Galera { .. },
            ) => {
                let values = [certification_failures, applier_aborts, paused_nanoseconds];
                values.iter().any(|v| v.is_some()) && values.into_iter().flatten().all(|v| exact_counter(v))
            }
            (Self::MysqlGroup { local_rollbacks }, ReplicationMemberIdentity::MysqlGroup { .. }) => {
                exact_counter(local_rollbacks)
            }
            _ => false,
        }
    }

    pub(super) fn increase<'a>(
        &self,
        condition: ReplicationMemberCondition,
        before: &Self,
        node: &'a str,
        span: std::time::Duration,
    ) -> Option<MemberImpact<'a>> {
        match (condition, before, self) {
            (
                ReplicationMemberCondition::WriteConflicts,
                Self::Galera { certification_failures: old_cert, applier_aborts: old_aborts, .. },
                Self::Galera { certification_failures, applier_aborts, .. },
            ) => {
                let certification = matching_delta(old_cert.as_deref(), certification_failures.as_deref())?;
                let aborts = matching_delta(old_aborts.as_deref(), applier_aborts.as_deref())?;
                (certification > 0 || aborts > 0).then_some(MemberImpact::Galera { node, certification, aborts })
            }
            (
                ReplicationMemberCondition::WriteConflicts,
                Self::MysqlGroup { local_rollbacks: old },
                Self::MysqlGroup { local_rollbacks },
            ) => {
                let count = delta(old, local_rollbacks)?;
                (count > 0).then_some(MemberImpact::Group { member: node, count })
            }
            (
                ReplicationMemberCondition::FlowControl,
                Self::Galera { paused_nanoseconds: Some(old), .. },
                Self::Galera { paused_nanoseconds: Some(current), .. },
            ) => {
                let nanoseconds = delta(old, current)?;
                material_pause(nanoseconds, span).then_some(MemberImpact::FlowControl { nanoseconds })
            }
            _ => None,
        }
    }
}

fn delta(old: &str, new: &str) -> Option<u64> {
    new.parse::<u64>().ok()?.checked_sub(old.parse().ok()?)
}

// Only the mechanisms present at both endpoints participate. Changed instrumentation breaks comparison.
fn matching_delta(earlier: Option<&str>, later: Option<&str>) -> Option<u64> {
    match (earlier, later) {
        (Some(old), Some(new)) => delta(old, new),
        (None, None) => Some(0),
        _ => None,
    }
}

fn material_pause(nanoseconds: u64, acquisition_span: std::time::Duration) -> bool {
    const MINIMUM_PAUSE: std::time::Duration = std::time::Duration::from_secs(1);
    const MINIMUM_PERCENT: u128 = 20;
    let elapsed = acquisition_span.as_nanos();
    let paused = u128::from(nanoseconds);
    paused >= MINIMUM_PAUSE.as_nanos() && paused <= elapsed && paused * 100 >= elapsed * MINIMUM_PERCENT
}

pub(super) enum MemberImpact<'a> {
    Galera { node: &'a str, certification: u64, aborts: u64 },
    Group { member: &'a str, count: u64 },
    FlowControl { nanoseconds: u64 },
}
