//! The immutable opening measurements stay with an episode until the same native subject returns to baseline.
use super::{
    CollectionDescription, Deserialize, NativeIdentity, ReplicationGauge, ReplicationGaugeSample, Serialize, TS,
    TelemetryRecord, replication_scope_complete, replication_trend_context,
};
use crate::telemetry::valid_key;
use crate::telemetry::{ProviderIncidentSource, exact_counter};
use culprit_model::i18n::Message;
use culprit_protocol::{DiagnosticEvidenceRef, NativeRecordIdentity};

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct ReplicationPressurePoint {
    pub reference: DiagnosticEvidenceRef,
    /// Decimal native gauge, including zero. Bytes can exceed JavaScript's safe integer range.
    pub value: String,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct ReplicationPressureTrigger {
    pub gauge: ReplicationGauge,
    pub binding: NativeIdentity,
    pub subject: String,
    pub database_writable: Option<bool>,
    pub baseline: ReplicationPressurePoint,
    pub increase: ReplicationPressurePoint,
    pub confirmation: ReplicationPressurePoint,
}

impl ReplicationPressureTrigger {
    pub fn points(&self) -> [&ReplicationPressurePoint; 3] {
        [&self.baseline, &self.increase, &self.confirmation]
    }

    pub fn is_valid(&self) -> bool {
        let [first, second, third] = self.points();
        self.binding.is_valid()
            && (valid_key(&self.subject) || self.subject.is_empty() && self.gauge == ReplicationGauge::ChannelLag)
            && self.points().iter().all(|point| {
                point.reference.is_valid()
                    && self.gauge.accepts_identity(&point.reference.native_key)
                    && point.reference.source_scope_id == first.reference.source_scope_id
                    && exact_counter(&point.value)
            })
            && first.reference.capture != second.reference.capture
            && first.reference.capture != third.reference.capture
            && second.reference.capture != third.reference.capture
            && self.above_baseline(&second.value)
            && self.above_baseline(&third.value)
    }

    fn above_baseline(&self, value: &str) -> bool {
        self.baseline
            .value
            .parse()
            .ok()
            .zip(value.parse().ok())
            .is_some_and(|(before, current)| self.gauge.observed_growth(before, current))
    }

    fn reading(&self, source: &CollectionDescription, record: &TelemetryRecord) -> Option<u64> {
        if !replication_scope_complete(source)
            || replication_trend_context(source)?.database_writable != self.database_writable
        {
            return None;
        }
        ReplicationGaugeSample::from_record(source, record)
            .into_iter()
            .find(|sample| {
                sample.gauge == self.gauge && sample.binding == self.binding && sample.subject == self.subject
            })
            .map(|sample| sample.value)
    }

    pub fn persists(&self, source: &CollectionDescription, record: &TelemetryRecord) -> bool {
        self.reading(source, record)
            .zip(self.baseline.value.parse().ok())
            .is_some_and(|(current, baseline)| self.gauge.observed_growth(baseline, current))
    }

    pub fn title(&self) -> Message {
        let name = match self.gauge {
            ReplicationGauge::ChannelLag => culprit_mysql_knowledge::incidents::channel_display_name(&self.subject),
            _ => self.subject.clone(),
        };
        let (Ok(before), Ok(after)) = (self.baseline.value.parse(), self.confirmation.value.parse()) else {
            return Message::paragraph(Vec::new());
        };
        self.gauge.change(&name, before, after)
    }
}

impl ReplicationGauge {
    pub fn incident_source(self) -> ProviderIncidentSource {
        match self {
            Self::RetainedWal | Self::SenderReplayBytes => ProviderIncidentSource::PostgresSlots,
            Self::ChannelLag => ProviderIncidentSource::MysqlChannels,
            Self::CertificationQueue | Self::ApplierQueue => ProviderIncidentSource::GroupMembership,
            Self::GaleraReceiveQueue | Self::GaleraSendQueue => ProviderIncidentSource::GaleraComponent,
        }
    }

    pub fn accepts_identity(self, key: &NativeRecordIdentity) -> bool {
        match (self, key) {
            (Self::RetainedWal, NativeRecordIdentity::Replication { source, .. }) => source == "pg_replication_slots",
            (Self::SenderReplayBytes, NativeRecordIdentity::Replication { source, .. }) => {
                source == "pg_stat_replication"
            }
            (gauge, key) => gauge.mysql_gauge().is_some_and(|native| native.accepts_identity(key)),
        }
    }
}
