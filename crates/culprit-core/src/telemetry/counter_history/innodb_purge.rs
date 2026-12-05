//! The current history length and the configured purge-lag target are gauges from the same server read.
use super::{innodb_metric::InnodbMetric, *};
use culprit_protocol::CounterEndpoint;

pub const INNODB_HISTORY_LENGTH: &str = "trx_rseg_history_len";
pub const INNODB_PURGE_LIMIT: &str = "innodb_max_purge_lag";

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct InnodbPurgeReading {
    pub member: String,
    pub enabled_at: String,
    pub observed_at: String,
    pub limit: String,
    pub history_length: String,
    pub reference: DiagnosticEvidenceRef,
}

impl InnodbPurgeReading {
    fn valid(&self) -> bool {
        let Ok(expected) = NativeIdentity::new(INNODB_HISTORY_LENGTH).key() else { return false };
        valid_digest(&self.member)
            && exact_counter(&self.limit)
            && self.limit != "0"
            && exact_counter(&self.history_length)
            && self.reference.is_valid()
            && matches!(&self.reference.native_key, NativeRecordIdentity::Operational {source, key} if source == INNODB_METRICS_SOURCE && key == &expected)
            && identity::parse_utc_instant(&self.enabled_at)
                .ok()
                .zip(identity::parse_utc_instant(&self.observed_at).ok())
                .is_some_and(|(start, at)| start.timestamp() < at.timestamp())
    }

    fn endpoint(&self) -> CounterEndpoint<'_> {
        CounterEndpoint { reference: &self.reference, at: &self.observed_at, value: &self.history_length }
    }

    pub(super) fn from_row(source: &CollectionDescription, row: &DiagnosticOriginalRow<'_>) -> Option<Self> {
        let metric = InnodbMetric::from_record(source, row.record)?;
        if metric.set.identity.id != INNODB_HISTORY_LENGTH || metric.set.properties.get("native_type")? != "value" {
            return None;
        }
        let reading = Self {
            member: metric.member.into(),
            enabled_at: metric.enabled_at.into(),
            observed_at: metric.observed_at.into(),
            limit: metric.gauge("global_variables", INNODB_PURGE_LIMIT)?.into(),
            history_length: metric.gauge(INNODB_METRICS_SOURCE, INNODB_HISTORY_LENGTH)?.into(),
            reference: row.reference.clone(),
        };
        reading.valid().then_some(reading)
    }

    pub(super) fn in_capture(
        source: &CollectionDescription,
        rows: &[DiagnosticOriginalRow<'_>],
    ) -> Result<Option<Self>> {
        let mut readings = rows.iter().filter_map(|row| Self::from_row(source, row));
        let reading = readings.next();
        if readings.next().is_some() {
            return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
        }
        Ok(reading)
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct InnodbPurgeBacklog {
    pub before: InnodbPurgeReading,
    pub after: InnodbPurgeReading,
}

impl InnodbPurgeBacklog {
    pub fn exceeded_limit(&self) -> bool {
        let (before, after) = (&self.before, &self.after);
        if !before.valid()
            || !after.valid()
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
        old <= limit
            && current > limit
            && after.endpoint().increase_from(&before.endpoint(), INNODB_METRICS_SOURCE).is_some()
    }

    pub(super) fn between(before: &InnodbPurgeReading, after: &InnodbPurgeReading) -> Option<Self> {
        let change = Self { before: before.clone(), after: after.clone() };
        change.exceeded_limit().then_some(change)
    }

    pub(super) fn matches_after(&self, source: &CollectionDescription, record: &TelemetryRecord) -> bool {
        let row = DiagnosticOriginalRow { reference: &self.after.reference, record };
        self.exceeded_limit() && InnodbPurgeReading::from_row(source, &row).as_ref() == Some(&self.after)
    }

    pub fn title(&self) -> String {
        crate::t!(
            "incident.innodb.purge.backlog",
            before = crate::format::digits(self.before.history_length.clone()),
            after = crate::format::digits(self.after.history_length.clone()),
            limit = crate::format::digits(self.after.limit.clone()),
            from = &self.before.observed_at,
            until = &self.after.observed_at
        )
    }
}
