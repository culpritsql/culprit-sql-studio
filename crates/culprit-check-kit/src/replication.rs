//! Portable state and field contributions for a qualified replication point.

use culprit_model::i18n::Message;
use culprit_model::i18n::ReportText;
use std::{collections::BTreeMap, fmt::Display};

use culprit_model::{MeasurementScope, format, t};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use culprit_model::replication::{ReplicationCondition, ReplicationEntry, ReplicationField, ReplicationFieldGroup};

/// A member report's display contract. The owner selects its public fields for both surfaces.
pub struct MemberReportView<'a> {
    pub title: &'a str,
    pub summary: &'a str,
    pub sources: &'a [culprit_model::SourceOutcome],
    pub limitations: &'a [String],
    pub original_read_bounds: Option<(&'a str, &'a str)>,
    pub read_complete: bool,
    pub native_rows: Option<u32>,
    pub observed_rows: u32,
    pub entries_limited: bool,
    pub entries: &'a [ReplicationEntry],
    pub public_fields: &'static [&'static str],
    pub compact_only_fields: &'static [&'static str],
    pub public_group_fields: &'static [&'static str],
}

#[derive(Clone, Copy)]
pub enum MemberReportSurface {
    Text,
    Compact,
}

impl MemberReportView<'_> {
    pub fn fields<'a>(
        &self,
        entry: &'a ReplicationEntry,
        surface: MemberReportSurface,
    ) -> impl Iterator<Item = &'a ReplicationField> + use<'a> {
        let public = self.public_fields;
        let compact_only = self.compact_only_fields;
        entry.fields.iter().filter(move |field| {
            public.contains(&field.key.as_str())
                || matches!(surface, MemberReportSurface::Compact) && compact_only.contains(&field.key.as_str())
        })
    }

    pub fn group_fields<'a>(
        &self,
        group: &'a ReplicationFieldGroup,
    ) -> impl Iterator<Item = &'a ReplicationField> + use<'a> {
        let public = self.public_group_fields;
        group.fields.iter().filter(move |field| public.contains(&field.key.as_str()))
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
pub struct Details {
    pub scope: MeasurementScope,
    pub conditions: Vec<ReplicationCondition>,
    pub title: String,
    pub explanation: ReportText,
    pub fields: Vec<ReplicationField>,
    pub groups: Vec<ReplicationFieldGroup>,
    pub investigation: String,
    pub verify: String,
}

impl Details {
    pub fn new(scope: MeasurementScope, title: String, explanation: Message) -> Self {
        Self {
            scope,
            conditions: Vec::new(),
            title,
            explanation: explanation.into(),
            fields: Vec::new(),
            groups: Vec::new(),
            investigation: t!("view.replication.investigate"),
            verify: t!("view.replication.verify"),
        }
    }
}

pub struct NativeSample<'a> {
    pub source: &'a str,
    pub scope: MeasurementScope,
    pub properties: &'a BTreeMap<String, String>,
    pub counter: &'a dyn Fn(&str) -> Option<NativeScalar<'a>>,
}

pub enum NativeScalar<'a> {
    Integer(&'a str),
    Real(f64),
}

impl NativeScalar<'_> {
    pub fn integer(&self) -> Option<u64> {
        match self {
            Self::Integer(value) => value.parse().ok(),
            Self::Real(_) => None,
        }
    }
}

pub fn property<'a>(sample: &NativeSample<'a>, key: &str) -> Option<&'a str> {
    sample.properties.get(key).map(String::as_str)
}

pub fn measurement<'a>(sample: &NativeSample<'a>, key: &str) -> Option<NativeScalar<'a>> {
    (sample.counter)(key)
}

pub fn native<T: Display>(key: &str, label: String, value: Option<T>) -> ReplicationField {
    ReplicationField { key: key.into(), label, value: value.map(|value| value.to_string()) }
}

pub fn counter(key: &str, label: String, value: Option<NativeScalar<'_>>) -> ReplicationField {
    let value = value.map(|value| match value {
        NativeScalar::Integer(value) => format::digits(value.to_owned()),
        NativeScalar::Real(value) => format::digits(value.to_string()),
    });
    ReplicationField { key: key.into(), label, value }
}

/// Every gauge comes from the same authenticated server row. The reader verifies
/// its scope, unit, native counter name and gauge semantics before returning a value.
pub struct ChannelObservation<'a> {
    pub source: &'a str,
    pub identity: &'a culprit_model::NativeIdentity,
    pub properties: &'a BTreeMap<String, String>,
    pub slot: Option<&'a str>,
    pub session: Option<&'a culprit_model::NativeActivityIdentity>,
    pub bounds: Option<culprit_model::ObservationBounds>,
    pub gauge: &'a GaugeReader<'a>,
}

pub type GaugeReader<'a> = dyn Fn(&str, culprit_model::measurement::CounterUnit, &[&str]) -> Option<u64> + 'a;

impl<'a> ChannelObservation<'a> {
    pub fn property(&self, key: &str) -> Option<&'a str> {
        self.properties.get(key).map(String::as_str)
    }
}

/// A measured channel value with the native identity needed to compare two captures.
pub struct ChannelReading {
    pub binding: culprit_model::NativeIdentity,
    pub subject: String,
    pub measurement: ChannelMeasurement,
}

pub enum ChannelMeasurement {
    RetainedWalBytes(u64),
    SenderReplayBytes(u64),
    LagSeconds(u64),
}

pub struct ChannelTrend {
    pub source: &'static str,
    pub project: fn(&ChannelObservation<'_>) -> Option<ChannelReading>,
}
