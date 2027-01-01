//! A growing InnoDB wait counter proves an instance experienced waits during the sampled interval.
use crate::{diagnostic_incident::MysqlDiagnosticIncident, incidents::MysqlIncidentFamily, operations::INNODB_METRICS};
use culprit_check_kit::{
    declared_incident::{CaseKind, CaseWords, DeclaredCase, IncidentCase},
    incident_limit::{Extent, IncidentLimit},
    named_parts::Names,
};
use culprit_model::{Counter, NativeIdentity, ObservationBounds, parse_utc_instant, valid_digest};
use culprit_model::{
    derived_diagnosis::DerivedPartKind,
    i18n::{Message, MessageValue},
    message,
};
use culprit_protocol::{
    CounterEndpoint, DiagnosticEvidenceRef, NativeRecordIdentity,
    derived_diagnosis::responsibility::{PartEvidence, PartName},
    diagnostic_revision::{IncidentRecovery, OldMoment, TroubleOf},
    recipes::Asks,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub enum InnodbWait {
    RedoLogBuffer,
    FreeBufferPage,
    LockTimeout,
}

impl InnodbWait {
    pub(crate) fn metric(self) -> &'static str {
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

    fn verification(self) -> Message {
        match self {
            Self::LockTimeout => message!("incident.innodb.wait.lock_timeout.verify"),
            Self::RedoLogBuffer | Self::FreeBufferPage => message!("incident.innodb.wait.verify"),
        }
    }

    fn guidance(self) -> Message {
        match self {
            Self::RedoLogBuffer => message!("incident.innodb.wait.redo.action"),
            Self::FreeBufferPage => message!("incident.innodb.wait.free_page.action"),
            Self::LockTimeout => message!("incident.innodb.wait.lock_timeout.action"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct InnodbWaitEpoch {
    wait: InnodbWait,
    member: String,
    enabled_at: String,
    reset_at: Option<String>,
}

impl InnodbWaitEpoch {
    pub fn from_metric(name: &str, properties: &BTreeMap<String, String>, sample_reset: &str) -> Option<Self> {
        let wait = InnodbWait::from_metric(name)?;
        let member = properties.get("counter_member")?;
        let enabled_at = properties.get("time_enabled")?;
        let reset_at = properties.get("time_reset");
        (wait.accepts_definition(
            properties.get("product").map(String::as_str),
            properties.get("native_type").map(String::as_str),
        ) && sample_reset == reset_at.unwrap_or(enabled_at)
            && valid_digest(member))
        .then(|| Self { wait, member: member.clone(), enabled_at: enabled_at.clone(), reset_at: reset_at.cloned() })
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct InnodbWaitReading {
    pub observed_at: String,
    pub value: Counter,
    pub reference: DiagnosticEvidenceRef,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct InnodbWaitInterval {
    pub wait: InnodbWait,
    pub member: String,
    pub enabled_at: String,
    pub reset_at: Option<String>,
    pub before: InnodbWaitReading,
    pub after: InnodbWaitReading,
}
impl DeclaredCase for InnodbWaitInterval {
    const KIND: CaseKind<Self> = CaseKind {
        of: TroubleOf::Server,
        opened_by: crate::questions::OPERATIONAL,
        asks: Asks::OwnReport,
        limit: IncidentLimit::COUNTER,
        responsible: crate::who::STORAGE_ENGINE_WAITS,
        // The server counts a wait for the log buffer because that was too small. A free page or a lock can be missing for
        // other reasons. https://dev.mysql.com/doc/refman/8.4/en/server-status-variables.html
        names: &[Names::Part {
            kind: DerivedPartKind::Setting,
            shown_by: PartEvidence::EngineReported,
            name: |interval| {
                (interval.wait == InnodbWait::RedoLogBuffer).then(|| PartName::new("innodb_log_buffer_size"))
            },
        }],
        // The server only counts these, so each is something that happened between two reads. Nothing else tells of it.
        over: IncidentRecovery::Moment(OldMoment::OnlyInAnIncident),
        shown_by: |interval| interval.increase().map(Extent::times),
        words: CaseWords {
            title: Self::title,
            next_step: |interval| interval.wait.guidance(),
            verify: |interval| interval.wait.verification(),
        },
    };
}

impl IncidentCase for InnodbWaitInterval {
    type Incident = MysqlDiagnosticIncident;

    fn family(&self) -> MysqlIncidentFamily {
        MysqlIncidentFamily::GlobalStatus
    }

    fn accepts_identity(&self, identity: &NativeRecordIdentity) -> bool {
        self.after.reference.is_of(identity)
    }

    /// It names its row, and no other shows it.
    fn can_open_from(&self, identity: &NativeRecordIdentity) -> bool {
        self.accepts_identity(identity)
    }

    fn happens_to(&self) -> Option<Vec<&str>> {
        Some(vec![self.wait.metric(), &self.member])
    }
}

impl InnodbWaitInterval {
    fn owner(&self) -> InnodbWaitEpoch {
        InnodbWaitEpoch {
            wait: self.wait,
            member: self.member.clone(),
            enabled_at: self.enabled_at.clone(),
            reset_at: self.reset_at.clone(),
        }
    }

    pub fn increase(&self) -> Option<u64> {
        let first = parse_utc_instant(&self.before.observed_at).ok()?;
        // InnoDB timestamps have one-second resolution. A reset in the first read's second is ambiguous.
        let metric_key = NativeIdentity::new(self.wait.metric()).key().ok()?;
        if !matches!(&self.after.reference.native_key, NativeRecordIdentity::Operational { key, .. } if key == &metric_key)
            || !valid_digest(&self.member)
            || std::iter::once(&self.enabled_at)
                .chain(self.reset_at.as_ref())
                .any(|time| !parse_utc_instant(time).is_ok_and(|t| t.timestamp() < first.timestamp()))
        {
            return None;
        }
        self.after.endpoint().increase_from(&self.before.endpoint(), INNODB_METRICS)
    }

    /// When rows were changed faster than InnoDB could write them. `None` for a lock, for which somebody waits because
    /// another one has it.
    pub fn time_of_the_writes(&self) -> Option<ObservationBounds> {
        match self.wait {
            InnodbWait::RedoLogBuffer | InnodbWait::FreeBufferPage => {
                ObservationBounds::new(&self.before.observed_at, &self.after.observed_at)
            }
            InnodbWait::LockTimeout => None,
        }
    }

    fn title(&self) -> Message {
        let Some(n) = self.increase() else { return Message::paragraph(Vec::new()) };
        let count = MessageValue::Digits(n.to_string());
        match self.wait {
            InnodbWait::RedoLogBuffer => message!(
                "incident.innodb.wait.redo",
                n = n,
                count = count,
                from = MessageValue::Timestamp(self.before.observed_at.clone()),
                until = MessageValue::Timestamp(self.after.observed_at.clone())
            ),
            InnodbWait::LockTimeout => message!(
                "incident.innodb.wait.lock_timeout",
                n = n,
                count = count,
                from = MessageValue::Timestamp(self.before.observed_at.clone()),
                until = MessageValue::Timestamp(self.after.observed_at.clone())
            ),
            InnodbWait::FreeBufferPage => message!(
                "incident.innodb.wait.free_page",
                n = n,
                count = count,
                from = MessageValue::Timestamp(self.before.observed_at.clone()),
                until = MessageValue::Timestamp(self.after.observed_at.clone())
            ),
        }
    }

    pub fn matches_reading(&self, epoch: &InnodbWaitEpoch, reading: &InnodbWaitReading) -> bool {
        &self.owner() == epoch && &self.after == reading
    }
}

#[derive(Clone, Debug, Default)]
pub struct InnodbWaitReadings {
    readings: BTreeMap<InnodbWaitEpoch, InnodbWaitReading>,
}

impl InnodbWaitReadings {
    pub(crate) fn record(&mut self, owner: InnodbWaitEpoch, point: InnodbWaitReading) -> culprit_model::Result<()> {
        if self.readings.insert(owner, point).is_some() {
            return Err(culprit_model::locate_error!(crate::invalid()));
        }
        Ok(())
    }

    pub fn changes_since(&self, before: &Self) -> Vec<InnodbWaitInterval> {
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
    pub fn authenticates(&self, before: &Self, i: &InnodbWaitInterval) -> bool {
        let owner = i.owner();
        i.increase().is_some()
            && self.readings.get(&owner) == Some(&i.after)
            && before.readings.get(&owner) == Some(&i.before)
    }
    pub fn contains_after(&self, i: &InnodbWaitInterval) -> bool {
        self.readings.get(&i.owner()) == Some(&i.after)
    }
}

impl InnodbWaitReading {
    fn endpoint(&self) -> CounterEndpoint<'_> {
        CounterEndpoint { reference: &self.reference, at: &self.observed_at, value: self.value }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connection_clients::tests::reference;
    use culprit_check_kit::named_parts::named_by;
    use culprit_model::{MeasurementScope, native_counters::NativeCounterSet};
    use culprit_protocol::derived_diagnosis::responsibility::{Named, NamedPart};

    /// A free page or a lock can be missing for other reasons than a setting that is too small.
    #[test]
    fn only_a_wait_for_the_log_buffer_names_a_setting() {
        let named = |wait: InnodbWait| {
            let set = NativeCounterSet {
                identity: NativeIdentity::new(wait.metric()),
                scope: MeasurementScope::Server,
                counters: vec![],
                ratios: vec![],
                ratio_gaps: vec![],
                properties: BTreeMap::new(),
            };
            let read = |observed_at: &str, value| InnodbWaitReading {
                observed_at: observed_at.into(),
                value: Counter::new(value),
                reference: reference(INNODB_METRICS, &set),
            };
            let interval = InnodbWaitInterval {
                wait,
                member: "member".into(),
                enabled_at: "2026-12-31T03:00:00Z".into(),
                reset_at: None,
                before: read("2026-12-31T04:00:00Z", 1),
                after: read("2026-12-31T04:05:00Z", 2),
            };
            named_by(InnodbWaitInterval::KIND.names, &interval)
        };
        let setting = NamedPart {
            kind: DerivedPartKind::Setting,
            shown_by: PartEvidence::EngineReported,
            name: PartName::new("innodb_log_buffer_size"),
        };
        assert_eq!(named(InnodbWait::RedoLogBuffer), [Named::Part(setting)]);
        assert_eq!(named(InnodbWait::FreeBufferPage), []);
        assert_eq!(named(InnodbWait::LockTimeout), []);
    }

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
