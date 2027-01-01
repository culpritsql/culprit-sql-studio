//! A shared-node warning requires five adjacent, closed native minutes from the current server lifetime.
use super::*;
use crate::{reads::declaration::RowTime, who};
use culprit_check_kit::{
    incident_limit::{Extent, IncidentLimit},
    named_parts::Names,
};
use culprit_model::{Severity, derived_diagnosis::DerivedPartKind, hide_secrets, message, redact::HiddenValues};
use culprit_protocol::{
    derived_diagnosis::responsibility::{PartEvidence, PartName},
    diagnostic_revision::{AfterRestart, IncidentRecovery, TroubleOf},
    recipes::Asks,
};

const MINUTES: usize = 5;
const HIGH_CPU: f64 = 0.90;
const LOW_HEADROOM: f64 = 0.05;
const MIN_MERGE_QUEUE: f64 = 16.;
const MIN_QUEUE_GROWTH: f64 = 8.;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub enum ClickHousePressureMetric {
    QuotaCpu,
    MemoryHeadroom,
    ReplicatedMergeQueue,
}
impl ClickHousePressureMetric {
    pub(crate) const ALL: [Self; 3] = [Self::QuotaCpu, Self::MemoryHeadroom, Self::ReplicatedMergeQueue];

    fn value(self, minute: &ClickHouseNodeMinute) -> Option<f64> {
        match self {
            Self::QuotaCpu => minute.quota_cpu_fraction,
            Self::MemoryHeadroom => {
                let limit = minute.cgroup_memory_limit_bytes?;
                (limit > 0.).then_some(minute.cgroup_headroom_bytes? / limit)
            }
            Self::ReplicatedMergeQueue => minute.queued_merges,
        }
    }
    fn exceeds(self, values: &[f64; MINUTES]) -> bool {
        if !values.iter().all(|v| v.is_finite() && *v >= 0.) {
            return false;
        }
        match self {
            Self::QuotaCpu => values.iter().all(|v| *v >= HIGH_CPU),
            Self::MemoryHeadroom => values.iter().all(|v| *v <= LOW_HEADROOM),
            Self::ReplicatedMergeQueue => {
                values.windows(2).all(|pair| pair[0] < pair[1])
                    && values[MINUTES - 1] >= MIN_MERGE_QUEUE
                    && values[MINUTES - 1] - values[0] >= MIN_QUEUE_GROWTH
            }
        }
    }
    pub(super) fn key(self) -> &'static str {
        match self {
            Self::QuotaCpu => "quota-cpu",
            Self::MemoryHeadroom => "memory-headroom",
            Self::ReplicatedMergeQueue => "replicated-merge-queue",
        }
    }
}

pub(super) const SUSTAINED: IncidentLimit = IncidentLimit::Decided("the node is under pressure for minutes in a row");

const LIMIT: &[Names<ClickHouseObservation>] = &[Names::Part {
    kind: DerivedPartKind::ServiceLimit,
    shown_by: PartEvidence::ReachedLimit,
    name: |row| {
        let ClickHouseObservation::NodePressure(row) = row else { return None };
        row.limit()
    },
}];

pub const SUSTAINED_CPU: ClickHouseKind = ClickHouseKind {
    of: TroubleOf::Server,
    opened_by: crate::questions::NODE_HEALTH,
    asks: Asks::OwnReport,
    limit: SUSTAINED,
    responsible: who::NODE_LIMIT,
    names: LIMIT,
    over: IncidentRecovery::Listed(AfterRestart::Over),
    shown_by: |row| shows(row, ClickHousePressureMetric::QuotaCpu),
    words: InClickHouse {
        title: || message!("provider.clickhouse.pressure.cpu.title"),
        next_step: || message!("provider.clickhouse.pressure.cpu.followup"),
        severity: Severity::Medium,
        own_work: ItsOwnWork::No,
    },
};

pub const LOW_MEMORY_HEADROOM: ClickHouseKind = ClickHouseKind {
    of: TroubleOf::Server,
    opened_by: crate::questions::NODE_HEALTH,
    asks: Asks::OwnReport,
    limit: SUSTAINED,
    responsible: who::NODE_LIMIT,
    names: LIMIT,
    over: IncidentRecovery::Listed(AfterRestart::Over),
    shown_by: |row| shows(row, ClickHousePressureMetric::MemoryHeadroom),
    words: InClickHouse {
        title: || message!("provider.clickhouse.pressure.memory.title"),
        next_step: || message!("provider.clickhouse.pressure.memory.followup"),
        severity: Severity::Medium,
        own_work: ItsOwnWork::No,
    },
};

pub const GROWING_MERGE_QUEUE: ClickHouseKind = ClickHouseKind {
    of: TroubleOf::Server,
    opened_by: crate::questions::NODE_HEALTH,
    asks: Asks::OwnReport,
    limit: SUSTAINED,
    responsible: who::LATE_MERGES,
    names: &[],
    over: IncidentRecovery::Listed(AfterRestart::GoesOn),
    shown_by: |row| shows(row, ClickHousePressureMetric::ReplicatedMergeQueue),
    words: InClickHouse {
        title: || message!("provider.clickhouse.pressure.merges.title"),
        next_step: || message!("provider.clickhouse.pressure.merges.followup"),
        severity: Severity::Medium,
        own_work: ItsOwnWork::No,
    },
};

fn shows(row: &ClickHouseObservation, metric: ClickHousePressureMetric) -> Option<Extent> {
    matches!(row, ClickHouseObservation::NodePressure(row) if row.metric == metric).then(|| Extent::times(1))
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ClickHouseNodePressure {
    pub node: String,
    /// Database used to observe the shared node.
    pub database: String,
    pub metric: ClickHousePressureMetric,
    pub first_minute: i64,
    pub values: [f64; 5],
}
impl ClickHouseNodePressure {
    pub fn latest<'a>(
        minutes: impl IntoIterator<Item = &'a ClickHouseObservation>,
        observed_s: i64,
        uptime_s: u32,
    ) -> Vec<ClickHouseObservation> {
        let end = observed_s.div_euclid(60) * 60;
        let first = end - MINUTES as i64 * 60;
        if first < observed_s - i64::from(uptime_s) + 1 {
            return vec![];
        }
        let mut series: Vec<_> = minutes
            .into_iter()
            .filter_map(|point| match point {
                ClickHouseObservation::NodeMinute(row) if row.minute >= first && row.minute < end => Some(row),
                _ => None,
            })
            .collect();
        series.sort_by_key(|row| row.minute);
        if series.len() != MINUTES
            || series.iter().enumerate().any(|(i, row)| {
                row.minute != first + i as i64 * 60
                    || row.node != series[0].node
                    || row.database != series[0].database
                    || !row.is_valid()
            })
        {
            return vec![];
        }
        ClickHousePressureMetric::ALL
            .into_iter()
            .filter_map(|metric| {
                let values: [f64; MINUTES] =
                    series.iter().map(|m| metric.value(m)).collect::<Option<Vec<_>>>()?.try_into().ok()?;
                metric.exceeds(&values).then(|| {
                    ClickHouseObservation::NodePressure(Self {
                        node: series[0].node.clone(),
                        database: series[0].database.clone(),
                        metric,
                        first_minute: first,
                        values,
                    })
                })
            })
            .collect()
    }
    /// What the control group of the node allows, under the name that the server gives it in its log of metrics, and the
    /// share of it that was in use in each of the minutes.
    fn limit(&self) -> Option<PartName> {
        let least = |values: [f64; MINUTES]| values.into_iter().fold(f64::INFINITY, f64::min);
        let (name, used) = match self.metric {
            ClickHousePressureMetric::QuotaCpu => ("CGroupMaxCPU", least(self.values)),
            ClickHousePressureMetric::MemoryHeadroom => {
                ("CGroupMemoryTotal", least(self.values.map(|headroom| 1. - headroom)))
            }
            ClickHousePressureMetric::ReplicatedMergeQueue => return None,
        };
        Some(PartName::new(name).reached(format!("{:.0}%", used * 100.)))
    }

    pub(crate) fn fits_capture(&self, observed_from: &str) -> bool {
        culprit_model::parse_utc_instant(observed_from).is_ok_and(|at| {
            Some(at.timestamp().div_euclid(60) * 60) == self.first_minute.checked_add(MINUTES as i64 * 60)
        })
    }
    pub fn summary(&self) -> String {
        self.summary_message().render()
    }

    pub(super) fn summary_message(&self) -> culprit_model::i18n::Message {
        use ClickHousePressureMetric::*;
        use culprit_model::i18n::MessageValue;
        match self.metric {
            QuotaCpu => culprit_model::message!(
                "provider.clickhouse.pressure.cpu.summary",
                node = self.node.as_str(),
                value = MessageValue::Percent(self.values.iter().copied().fold(f64::INFINITY, f64::min))
            ),
            MemoryHeadroom => culprit_model::message!(
                "provider.clickhouse.pressure.memory.summary",
                node = self.node.as_str(),
                value = MessageValue::Percent(self.values.iter().copied().fold(0., f64::max))
            ),
            ReplicatedMergeQueue => culprit_model::message!(
                "provider.clickhouse.pressure.merges.summary",
                node = self.node.as_str(),
                earlier = self.values[0],
                recent = self.values[MINUTES - 1]
            ),
        }
    }
}

impl SystemRow for ClickHouseNodePressure {
    const TEXTS: Texts<Self> = Texts::None;
    const TIME: RowTime<Self> = RowTime::OfTheNode(|row, from, _| row.fits_capture(from));
    const SHOWN: &'static [&'static str] = &["metric"];
    const REQUEST_IDS: fn(&mut Self) -> Vec<&mut String> = |_| vec![];

    fn identity(&self) -> NativeIdentity {
        NativeIdentity::new("clickhouse-node-pressure-v1")
            .qualified("node", &self.node)
            .qualified("metric", self.metric.key())
            .qualified("first_minute", self.first_minute.to_string())
    }

    fn is_valid(&self) -> bool {
        closed_minute(self.first_minute) && self.metric.exceeds(&self.values)
    }

    fn hide(&mut self, _: &mut HiddenValues) {
        hide_secrets([&mut self.node, &mut self.database]);
    }
}
