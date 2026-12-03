//! Local replication impacts derived from adjacent captures of one member.
use super::*;
mod counters;
mod presentation;
mod reading;
use counters::MemberImpact;
pub use counters::{ReplicationMemberCounters, ReplicationMemberIdentity};
pub use reading::ReplicationMemberReading;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub enum ReplicationMemberCondition {
    WriteConflicts,
    FlowControl,
}

impl ReplicationMemberCondition {
    pub(in crate::telemetry) const ALL: [Self; 2] = [Self::WriteConflicts, Self::FlowControl];
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct ReplicationMemberInterval {
    pub condition: ReplicationMemberCondition,
    pub before: ReplicationMemberReading,
    pub after: ReplicationMemberReading,
}

impl ReplicationMemberInterval {
    pub(in crate::telemetry) fn between(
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
            || span > std::time::Duration::from_secs(60 * MAX_REPLICATION_COMPARISON_MINUTES as u64)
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

    pub(in crate::telemetry) fn matches_after(&self, source: &CollectionDescription, record: &TelemetryRecord) -> bool {
        let row = DiagnosticOriginalRow { reference: &self.after.reference, record };
        self.is_valid()
            && replication_scope_complete(source)
            && ReplicationMemberReading::from_row(source, &row).as_ref() == Some(&self.after)
    }

    pub(in crate::telemetry) fn source(&self) -> ProviderIncidentSource {
        self.after.member.source()
    }
    pub(in crate::telemetry) fn native_source(&self) -> &'static str {
        self.after.member.native_source()
    }
}
