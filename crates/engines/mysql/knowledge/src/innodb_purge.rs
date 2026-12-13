//! The current history length and the configured purge-lag target are gauges from the same server read.
use crate::operations::{INNODB_HISTORY_LENGTH, INNODB_METRICS};
use culprit_model::{NativeIdentity, parse_utc_instant, valid_digest};
use culprit_model::{
    i18n::{Message, MessageValue},
    message,
};
use culprit_protocol::{CounterEndpoint, DiagnosticEvidenceRef, NativeRecordIdentity};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct InnodbPurgeReading {
    pub member: String,
    pub enabled_at: String,
    pub observed_at: String,
    pub limit: String,
    pub history_length: String,
    pub reference: DiagnosticEvidenceRef,
}

impl InnodbPurgeReading {
    pub fn is_valid(&self) -> bool {
        let Ok(expected) = NativeIdentity::new(INNODB_HISTORY_LENGTH).key() else { return false };
        valid_digest(&self.member)
            && culprit_model::Counter::parse(&self.limit).is_ok()
            && self.limit != "0"
            && culprit_model::Counter::parse(&self.history_length).is_ok()
            && self.reference.is_valid()
            && matches!(&self.reference.native_key, NativeRecordIdentity::Operational {source, key} if source == INNODB_METRICS && key == &expected)
            && parse_utc_instant(&self.enabled_at)
                .ok()
                .zip(parse_utc_instant(&self.observed_at).ok())
                .is_some_and(|(start, at)| start.timestamp() < at.timestamp())
    }

    fn endpoint(&self) -> CounterEndpoint<'_> {
        CounterEndpoint { reference: &self.reference, at: &self.observed_at, value: &self.history_length }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct InnodbPurgeBacklog {
    pub before: InnodbPurgeReading,
    pub after: InnodbPurgeReading,
}

impl InnodbPurgeBacklog {
    pub fn exceeded_limit(&self) -> bool {
        let (before, after) = (&self.before, &self.after);
        if !before.is_valid()
            || !after.is_valid()
            || before.member != after.member
            || before.enabled_at != after.enabled_at
            || before.limit != after.limit
        {
            return false;
        }
        let (Ok(old), Ok(current), Ok(limit)) =
            (before.history_length.parse::<u64>(), after.history_length.parse::<u64>(), after.limit.parse::<u64>())
        else {
            return false;
        };
        old <= limit && current > limit && after.endpoint().increase_from(&before.endpoint(), INNODB_METRICS).is_some()
    }

    pub fn between(before: &InnodbPurgeReading, after: &InnodbPurgeReading) -> Option<Self> {
        let change = Self { before: before.clone(), after: after.clone() };
        change.exceeded_limit().then_some(change)
    }

    pub fn guidance(&self) -> Message {
        message!("incident.innodb.purge.action")
    }

    pub fn verification(&self) -> Message {
        message!("incident.innodb.purge.verify")
    }

    pub fn title(&self) -> Message {
        message!(
            "incident.innodb.purge.backlog",
            before = MessageValue::Digits(self.before.history_length.clone()),
            after = MessageValue::Digits(self.after.history_length.clone()),
            limit = MessageValue::Digits(self.after.limit.clone()),
            from = MessageValue::Timestamp(self.before.observed_at.clone()),
            until = MessageValue::Timestamp(self.after.observed_at.clone())
        )
    }
}
