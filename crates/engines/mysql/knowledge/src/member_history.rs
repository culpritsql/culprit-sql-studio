//! Exact native member histories for MySQL Group Replication and MariaDB Galera.
use culprit_check_kit::{
    declared_incident::{CaseKind, CaseWords, DeclaredCase, HappenedAt, IncidentCase},
    incident_limit::{Extent, IncidentLimit},
};
use culprit_model::{Counter, ObservationBounds, ids::valid_evidence_key as valid_key};
use culprit_model::{
    i18n::{Message, MessageValue},
    message,
};
use culprit_protocol::{
    DiagnosticEvidenceRef, NativeRecordIdentity,
    diagnostic_revision::{IncidentRecovery, OldMoment},
    recipes::Asks,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{
    diagnostic_incident::MysqlDiagnosticIncident,
    galera::{MARIADB_GALERA_SOURCE, MariadbGaleraPoint},
    group_replication::{MYSQL_GROUP_STATISTICS_SOURCE, MysqlGroupStatistics, mysql_group_point_key},
    incidents::MysqlIncidentFamily,
};

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub enum ReplicationMemberIdentity {
    Galera { node: String, cluster: String },
    MysqlGroup { member: String, group: String, channel: String, view: String },
}

impl ReplicationMemberIdentity {
    pub fn name(&self) -> &str {
        match self {
            Self::Galera { node, .. } => node,
            Self::MysqlGroup { member, .. } => member,
        }
    }

    pub fn native_source(&self) -> &'static str {
        match self {
            Self::Galera { .. } => MARIADB_GALERA_SOURCE,
            Self::MysqlGroup { .. } => MYSQL_GROUP_STATISTICS_SOURCE,
        }
    }

    fn valid_for(&self, identity: &NativeRecordIdentity) -> bool {
        let NativeRecordIdentity::Operational { source, key } = identity else { return false };
        source == self.native_source()
            && crate::instance::valid_uuid(self.name())
            && match self {
                Self::Galera { cluster, .. } => key == source && crate::instance::valid_uuid(cluster),
                Self::MysqlGroup { member, group, channel, view } => {
                    crate::instance::valid_uuid(group)
                        && valid_key(channel)
                        && valid_key(view)
                        && mysql_group_point_key(source, group, channel, member).is_ok_and(|expected| expected == *key)
                }
            }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub enum ReplicationMemberCounters {
    Galera {
        certification_failures: Option<Counter>,
        applier_aborts: Option<Counter>,
        paused_nanoseconds: Option<Counter>,
    },
    MysqlGroup {
        local_rollbacks: Counter,
    },
}

impl ReplicationMemberCounters {
    fn valid_for(&self, member: &ReplicationMemberIdentity) -> bool {
        match (self, member) {
            (
                Self::Galera { certification_failures, applier_aborts, paused_nanoseconds },
                ReplicationMemberIdentity::Galera { .. },
            ) => [certification_failures, applier_aborts, paused_nanoseconds].into_iter().any(Option::is_some),
            (Self::MysqlGroup { .. }, ReplicationMemberIdentity::MysqlGroup { .. }) => true,
            _ => false,
        }
    }

    fn increase<'a>(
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
                let certification = matching_delta(*old_cert, *certification_failures)?;
                let aborts = matching_delta(*old_aborts, *applier_aborts)?;
                (certification > 0 || aborts > 0).then_some(MemberImpact::Galera { node, certification, aborts })
            }
            (
                ReplicationMemberCondition::WriteConflicts,
                Self::MysqlGroup { local_rollbacks: old },
                Self::MysqlGroup { local_rollbacks },
            ) => {
                let count = delta(*old, *local_rollbacks)?;
                (count > 0).then_some(MemberImpact::Group { member: node, count })
            }
            (
                ReplicationMemberCondition::FlowControl,
                Self::Galera { paused_nanoseconds: Some(old), .. },
                Self::Galera { paused_nanoseconds: Some(current), .. },
            ) => {
                let nanoseconds = delta(*old, *current)?;
                material_pause(nanoseconds, span).then_some(MemberImpact::FlowControl { nanoseconds })
            }
            _ => None,
        }
    }
}

fn delta(old: Counter, new: Counter) -> Option<u64> {
    new.get().checked_sub(old.get())
}

// Only the mechanisms present at both endpoints participate. Changed instrumentation breaks comparison.
fn matching_delta(earlier: Option<Counter>, later: Option<Counter>) -> Option<u64> {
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

enum MemberImpact<'a> {
    Galera { node: &'a str, certification: u64, aborts: u64 },
    Group { member: &'a str, count: u64 },
    FlowControl { nanoseconds: u64 },
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct ReplicationMemberReading {
    pub reference: DiagnosticEvidenceRef,
    pub observed_from: String,
    pub observed_until: String,
    pub member: ReplicationMemberIdentity,
    pub counters: ReplicationMemberCounters,
}

impl ReplicationMemberReading {
    fn is_valid(&self) -> bool {
        self.reference.is_valid()
            && self.member.valid_for(&self.reference.native_key)
            && self.counters.valid_for(&self.member)
            && ObservationBounds::new(&self.observed_from, &self.observed_until).is_some()
    }

    pub fn intervals_since(&self, before: &Self) -> Vec<ReplicationMemberInterval> {
        ReplicationMemberCondition::ALL
            .into_iter()
            .filter_map(|condition| ReplicationMemberInterval::between(condition, before, self))
            .collect()
    }

    pub fn contains_interval(&self, interval: &ReplicationMemberInterval) -> bool {
        interval.is_valid() && self == &interval.after
    }

    pub fn matches_interval(&self, before: &Self, interval: &ReplicationMemberInterval) -> bool {
        ReplicationMemberInterval::between(interval.condition, before, self).as_ref() == Some(interval)
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub enum ReplicationMemberCondition {
    WriteConflicts,
    FlowControl,
}

impl ReplicationMemberCondition {
    pub const ALL: [Self; 2] = [Self::WriteConflicts, Self::FlowControl];

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::WriteConflicts => "write-conflicts",
            Self::FlowControl => "flow-control",
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct ReplicationMemberInterval {
    pub condition: ReplicationMemberCondition,
    pub before: ReplicationMemberReading,
    pub after: ReplicationMemberReading,
}

// The server only counts these, so each is something that happened between two reads. Nothing else tells of it.
const ONLY_COUNTED: IncidentRecovery<HappenedAt<ReplicationMemberInterval>> =
    IncidentRecovery::Moment(OldMoment::OnlyInAnIncident);
const WORDS: CaseWords<ReplicationMemberInterval> = CaseWords {
    title: ReplicationMemberInterval::title,
    next_step: ReplicationMemberInterval::guidance,
    verify: ReplicationMemberInterval::verification,
};

impl DeclaredCase for ReplicationMemberInterval {
    const KINDS: &'static [CaseKind<Self>] = &[
        CaseKind {
            opened_by: &[crate::questions::GROUP_REPLICATION, crate::questions::GALERA],
            asks: Asks::OwnReport,
            limit: IncidentLimit::COUNTER,
            responsible: crate::who::MEMBER_CHANGE,
            over: ONLY_COUNTED,
            shown_by: |interval| interval.conflicts().map(Extent::times),
            words: WORDS,
        },
        CaseKind {
            opened_by: &[crate::questions::GROUP_REPLICATION, crate::questions::GALERA],
            asks: Asks::OwnReport,
            limit: IncidentLimit::Decided("the cluster stopped writes for a part of the time"),
            responsible: crate::who::MEMBER_CHANGE,
            over: ONLY_COUNTED,
            shown_by: |interval| {
                let paused = matches!(interval.increase()?, MemberImpact::FlowControl { .. });
                paused.then(Extent::default)
            },
            words: WORDS,
        },
    ];
}

impl IncidentCase for ReplicationMemberInterval {
    type Incident = MysqlDiagnosticIncident;

    fn family(&self) -> MysqlIncidentFamily {
        match self.after.member {
            ReplicationMemberIdentity::Galera { .. } => MysqlIncidentFamily::Galera,
            ReplicationMemberIdentity::MysqlGroup { .. } => MysqlIncidentFamily::Group,
        }
    }

    fn accepts_identity(&self, identity: &NativeRecordIdentity) -> bool {
        self.after.reference.is_of(identity)
    }

    /// It names its row, and no other shows it.
    fn can_open_from(&self, identity: &NativeRecordIdentity) -> bool {
        self.accepts_identity(identity)
    }

    fn happens_to(&self) -> Option<Vec<&str>> {
        Some(vec![self.condition.name(), self.after.member.name()])
    }

    fn recorded_details(&self) -> Vec<Message> {
        self.share_of_the_transactions()
    }
}

impl ReplicationMemberInterval {
    pub fn between(
        condition: ReplicationMemberCondition,
        before: &ReplicationMemberReading,
        after: &ReplicationMemberReading,
    ) -> Option<Self> {
        Self::impact(condition, before, after)?;
        Some(Self { condition, before: before.clone(), after: after.clone() })
    }

    fn impact<'a>(
        condition: ReplicationMemberCondition,
        before: &ReplicationMemberReading,
        after: &'a ReplicationMemberReading,
    ) -> Option<MemberImpact<'a>> {
        let span = ObservationBounds::new(&before.observed_from, &after.observed_until)?.duration()?;
        if !before.is_valid()
            || !after.is_valid()
            || before.member != after.member
            || before.reference.capture == after.reference.capture
            || before.reference.source_scope_id != after.reference.source_scope_id
            || before.reference.native_key != after.reference.native_key
            || !ObservationBounds::new(&before.observed_until, &after.observed_from)?.has_positive_duration()
            || span > culprit_protocol::MAX_COUNTER_HISTORY_SPAN
        {
            return None;
        }
        after.counters.increase(condition, &before.counters, after.member.name(), span)
    }

    fn increase(&self) -> Option<MemberImpact<'_>> {
        Self::impact(self.condition, &self.before, &self.after)
    }

    pub fn is_valid(&self) -> bool {
        self.increase().is_some()
    }

    /// Transactions of this member that lost against another one's.
    fn conflicts(&self) -> Option<u64> {
        match self.increase()? {
            MemberImpact::Galera { certification, aborts, .. } => Some(certification.saturating_add(aborts)),
            MemberImpact::Group { count, .. } => Some(count),
            MemberImpact::FlowControl { .. } => None,
        }
    }

    pub fn native_source(&self) -> &'static str {
        self.after.member.native_source()
    }
}

impl ReplicationMemberInterval {
    fn guidance(&self) -> Message {
        match self.condition {
            ReplicationMemberCondition::WriteConflicts => message!("incident.group.writes.action"),
            ReplicationMemberCondition::FlowControl => message!("incident.galera.flow.action"),
        }
    }

    fn verification(&self) -> Message {
        match self.condition {
            ReplicationMemberCondition::WriteConflicts => message!("incident.group.writes.verify"),
            ReplicationMemberCondition::FlowControl => message!("incident.galera.flow.verify"),
        }
    }

    fn title(&self) -> Message {
        let (from, until) = (&self.before.observed_from, &self.after.observed_until);
        match self.increase() {
            Some(MemberImpact::Galera { node, certification: n, .. }) if n > 0 => {
                message!(
                    "incident.galera.conflict.certification",
                    node = node,
                    count = MessageValue::Digits(n.to_string()),
                    n = n,
                    from = MessageValue::Timestamp(from.clone()),
                    until = MessageValue::Timestamp(until.clone())
                )
            }
            Some(MemberImpact::Galera { node, aborts: n, .. }) => {
                message!(
                    "incident.galera.conflict.abort",
                    node = node,
                    count = MessageValue::Digits(n.to_string()),
                    n = n,
                    from = MessageValue::Timestamp(from.clone()),
                    until = MessageValue::Timestamp(until.clone())
                )
            }
            Some(MemberImpact::Group { member, count: n }) => {
                message!(
                    "incident.group.local_rollbacks",
                    node = member,
                    count = MessageValue::Digits(n.to_string()),
                    n = n,
                    from = MessageValue::Timestamp(from.clone()),
                    until = MessageValue::Timestamp(until.clone())
                )
            }
            Some(MemberImpact::FlowControl { nanoseconds }) => message!(
                "incident.galera.flow.pause",
                node = self.after.member.name(),
                seconds = MessageValue::Digits((nanoseconds / 1_000_000_000).to_string()),
                n = nanoseconds / 1_000_000_000,
                from = MessageValue::Timestamp(from.clone()),
                until = MessageValue::Timestamp(until.clone())
            ),
            None => Message::paragraph(Vec::new()),
        }
    }

    fn share_of_the_transactions(&self) -> Vec<Message> {
        match self.increase() {
            Some(MemberImpact::Galera { certification, aborts, .. }) if certification > 0 && aborts > 0 => {
                vec![message!(
                    "incident.galera.conflict.overlap",
                    count = MessageValue::Digits(aborts.to_string()),
                    n = aborts
                )]
            }
            _ => Vec::new(),
        }
    }
}

/// An original point supplies the native clock and exact counters. The caller authenticates its source and receipt.
pub(crate) fn galera_reading(
    point: &MariadbGaleraPoint,
    reference: &DiagnosticEvidenceRef,
) -> Option<ReplicationMemberReading> {
    let (node, cluster) = crate::replication_trends::galera_member(point)?;
    checked_reading(
        reference,
        &point.observed_from,
        &point.observed_until,
        ReplicationMemberIdentity::Galera { node: node.into(), cluster: cluster.into() },
        ReplicationMemberCounters::Galera {
            paused_nanoseconds: point.paused_nanoseconds,
            certification_failures: point.certification_failures,
            applier_aborts: point.applier_aborts,
        },
    )
}

pub(crate) fn group_reading(
    stats: &MysqlGroupStatistics,
    reference: &DiagnosticEvidenceRef,
) -> Option<ReplicationMemberReading> {
    checked_reading(
        reference,
        &stats.observed_at,
        &stats.observed_at,
        ReplicationMemberIdentity::MysqlGroup {
            member: stats.member_id.clone(),
            group: stats.group_id.clone(),
            channel: stats.channel.clone(),
            view: stats.view_id.clone()?,
        },
        ReplicationMemberCounters::MysqlGroup { local_rollbacks: stats.local_rollback? },
    )
}

fn checked_reading(
    reference: &DiagnosticEvidenceRef,
    from: &str,
    until: &str,
    member: ReplicationMemberIdentity,
    counters: ReplicationMemberCounters,
) -> Option<ReplicationMemberReading> {
    let reading = ReplicationMemberReading {
        reference: reference.clone(),
        observed_from: from.into(),
        observed_until: until.into(),
        member,
        counters,
    };
    reading.is_valid().then_some(reading)
}
