//! A growing InnoDB wait counter proves an instance experienced waits during the sampled interval.
use super::{innodb_metric::InnodbMetric, *};
use culprit_protocol::CounterEndpoint;
use std::collections::BTreeMap;

pub const INNODB_METRICS_SOURCE: &str = "information_schema.innodb_metrics";

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub enum InnodbWait {
    RedoLogBuffer,
    FreeBufferPage,
    LockTimeout,
}

impl InnodbWait {
    fn metric(self) -> &'static str {
        match self {
            Self::RedoLogBuffer => "log_waits",
            Self::FreeBufferPage => "buffer_pool_wait_free",
            Self::LockTimeout => "lock_timeouts",
        }
    }
    pub fn from_metric(name: &str) -> Option<Self> {
        [Self::RedoLogBuffer, Self::FreeBufferPage, Self::LockTimeout].into_iter().find(|w| w.metric() == name)
    }
    fn accepts_definition(self, product: Option<&str>, native_type: Option<&str>) -> bool {
        match self {
            Self::RedoLogBuffer | Self::FreeBufferPage => native_type == Some("status_counter"),
            Self::LockTimeout => {
                matches!((product, native_type), (Some("MySQL"), Some("counter")) | (Some("MariaDB"), Some("value")))
            }
        }
    }

    pub fn verification(self) -> String {
        match self {
            Self::LockTimeout => crate::t!("incident.innodb.wait.lock_timeout.verify"),
            Self::RedoLogBuffer | Self::FreeBufferPage => crate::t!("incident.innodb.wait.verify"),
        }
    }

    pub fn guidance(self) -> String {
        match self {
            Self::RedoLogBuffer => crate::t!("incident.innodb.wait.redo.action"),
            Self::FreeBufferPage => crate::t!("incident.innodb.wait.free_page.action"),
            Self::LockTimeout => crate::t!("incident.innodb.wait.lock_timeout.action"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct CounterOwner {
    wait: InnodbWait,
    member: String,
    enabled_at: String,
    reset_at: Option<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct InnodbWaitReading {
    pub observed_at: String,
    pub value: String,
    pub reference: DiagnosticEvidenceRef,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct InnodbWaitInterval {
    pub wait: InnodbWait,
    pub member: String,
    pub enabled_at: String,
    pub reset_at: Option<String>,
    pub before: InnodbWaitReading,
    pub after: InnodbWaitReading,
}
impl InnodbWaitInterval {
    fn owner(&self) -> CounterOwner {
        CounterOwner {
            wait: self.wait,
            member: self.member.clone(),
            enabled_at: self.enabled_at.clone(),
            reset_at: self.reset_at.clone(),
        }
    }

    pub fn increase(&self) -> Option<u64> {
        let first = identity::parse_utc_instant(&self.before.observed_at).ok()?;
        // InnoDB timestamps have one-second resolution. A reset in the first read's second is ambiguous.
        let metric_key = NativeIdentity::new(self.wait.metric()).key().ok()?;
        if !matches!(&self.after.reference.native_key, NativeRecordIdentity::Operational { key, .. } if key == &metric_key)
            || !valid_digest(&self.member)
            || std::iter::once(&self.enabled_at)
                .chain(self.reset_at.as_ref())
                .any(|time| !identity::parse_utc_instant(time).is_ok_and(|t| t.timestamp() < first.timestamp()))
        {
            return None;
        }
        self.after.endpoint().increase_from(&self.before.endpoint(), INNODB_METRICS_SOURCE)
    }

    pub fn title(&self) -> String {
        let Some(n) = self.increase() else { return String::new() };
        let count = crate::format::digits(n.to_string());
        match self.wait {
            InnodbWait::RedoLogBuffer => crate::t!(
                "incident.innodb.wait.redo",
                n = n,
                count = count,
                from = &self.before.observed_at,
                until = &self.after.observed_at
            ),
            InnodbWait::LockTimeout => crate::t!(
                "incident.innodb.wait.lock_timeout",
                n = n,
                count = count,
                from = &self.before.observed_at,
                until = &self.after.observed_at
            ),
            InnodbWait::FreeBufferPage => crate::t!(
                "incident.innodb.wait.free_page",
                n = n,
                count = count,
                from = &self.before.observed_at,
                until = &self.after.observed_at
            ),
        }
    }

    pub(super) fn matches_after(&self, source: &CollectionDescription, record: &TelemetryRecord) -> bool {
        let row = DiagnosticOriginalRow { reference: &self.after.reference, record };
        diagnostic_original_source_kind(source)
            == Some(DiagnosticSourceKind::Provider(ProviderIncidentSource::MysqlOperational))
            && read(source, &row).is_some_and(|(owner, point)| owner == self.owner() && point == self.after)
    }
}

fn read(source: &CollectionDescription, row: &DiagnosticOriginalRow<'_>) -> Option<(CounterOwner, InnodbWaitReading)> {
    let metric = InnodbMetric::from_record(source, row.record)?;
    let set = metric.set;
    let wait = InnodbWait::from_metric(&set.identity.id)?;
    if !wait.accepts_definition(
        set.properties.get("product").map(String::as_str),
        set.properties.get("native_type").map(String::as_str),
    ) {
        return None;
    }
    let reset_at = set.properties.get("time_reset");
    let sample = metric.count(INNODB_METRICS_SOURCE, "count_reset", CounterNature::Cumulative)?;
    let crate::ResetMarker::At(reset) = &sample.reset else { return None };
    let MeasurementValue::Integer(value) = &sample.value else { return None };
    if reset != reset_at.map_or(metric.enabled_at, String::as_str) || !exact_counter(value) {
        return None;
    }
    Some((
        CounterOwner {
            wait,
            member: metric.member.into(),
            enabled_at: metric.enabled_at.into(),
            reset_at: reset_at.cloned(),
        },
        InnodbWaitReading {
            observed_at: metric.observed_at.into(),
            value: value.clone(),
            reference: row.reference.clone(),
        },
    ))
}

#[derive(Clone, Debug)]
pub(super) struct InnodbWaitReadings {
    readings: BTreeMap<CounterOwner, InnodbWaitReading>,
}

impl InnodbWaitReadings {
    pub(super) fn from_verified(source: &CollectionDescription, rows: &[DiagnosticOriginalRow<'_>]) -> Result<Self> {
        let mut readings = BTreeMap::new();
        for (owner, point) in rows.iter().filter_map(|row| read(source, row)) {
            if readings.insert(owner, point).is_some() {
                return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
            }
        }
        Ok(Self { readings })
    }
    pub(super) fn changes_since(&self, before: &Self) -> Vec<InnodbWaitInterval> {
        self.readings
            .iter()
            .filter_map(|(owner, after)| {
                let interval = InnodbWaitInterval {
                    wait: owner.wait,
                    member: owner.member.clone(),
                    enabled_at: owner.enabled_at.clone(),
                    reset_at: owner.reset_at.clone(),
                    before: before.readings.get(owner)?.clone(),
                    after: after.clone(),
                };
                interval.increase().map(|_| interval)
            })
            .collect()
    }
    pub(super) fn authenticates(&self, before: &Self, i: &InnodbWaitInterval) -> bool {
        let owner = i.owner();
        i.increase().is_some()
            && self.readings.get(&owner) == Some(&i.after)
            && before.readings.get(&owner) == Some(&i.before)
    }
    pub(super) fn contains_after(&self, i: &InnodbWaitInterval) -> bool {
        self.readings.get(&i.owner()) == Some(&i.after)
    }
}

impl InnodbWaitReading {
    fn endpoint(&self) -> CounterEndpoint<'_> {
        CounterEndpoint { reference: &self.reference, at: &self.observed_at, value: &self.value }
    }
}

#[cfg(test)]
mod tests {
    use super::InnodbWait;

    #[test]
    fn timeout_intervals_require_the_counter_definition_of_the_reporting_product() {
        let wait = InnodbWait::LockTimeout;
        for (product, definition, accepted) in [
            (Some("MySQL"), Some("counter"), true),
            (Some("MariaDB"), Some("value"), true),
            (Some("MySQL"), Some("value"), false),
            (Some("MariaDB"), Some("counter"), false),
            (Some("MariaDB"), None, false),
            (None, Some("counter"), false),
            (Some("unknown"), Some("value"), false),
        ] {
            assert_eq!(wait.accepts_definition(product, definition), accepted);
        }
        assert!(InnodbWait::RedoLogBuffer.accepts_definition(None, Some("status_counter")));
    }
}
