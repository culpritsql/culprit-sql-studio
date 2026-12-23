//! Portable section data. The concrete report chooses its typed and native section variants.

pub mod change_capture;

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{
    Counter, DatabaseIdentity, EngineId, EngineOwners, LocalizedText, Metric, SensitiveKind, SourceId, SourceState,
    Unit, UtcInstant, i18n::Message,
};

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, EngineOwners)]
#[engine_owners(api = crate)]
#[serde(rename_all = "kebab-case")]
pub enum SectionStatus {
    Unknown,
    Collected,
    Empty,
    Partial,
    Unavailable,
    NotApplicable,
}

/// Identity projected from the admitted receipt that supplied the section.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, EngineOwners)]
#[engine_owners(api = crate)]
pub struct SectionProvenance {
    pub engine: EngineId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub scan_id: Option<String>,
    pub database: Option<DatabaseIdentity>,
    pub taken_at: UtcInstant,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, EngineOwners)]
#[engine_owners(api = crate)]
pub struct SectionSource {
    pub source: SourceId,
    /// None means the source has no recorded outcome.
    pub state: Option<SourceState>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, EngineOwners)]
#[engine_owners(api = crate)]
pub struct SectionReason {
    pub source: SourceId,
    pub message: LocalizedText,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, EngineOwners)]
#[engine_owners(api = crate)]
pub struct SectionHeader {
    pub id: String,
    pub title: LocalizedText,
    pub provenance: SectionProvenance,
    pub status: SectionStatus,
    pub sources: Vec<SectionSource>,
    /// None when the producer did not measure a count. Some(0) is an observation.
    pub observed_rows: Option<u32>,
    pub unavailable_reasons: Vec<SectionReason>,
    pub limitations: Vec<LocalizedText>,
}

impl SectionHeader {
    /// Public evidence retains the observed engine, scan and clock. The native database address belongs to the receipt.
    pub fn withhold_database_identity(&mut self) {
        self.provenance.database = None;
    }
}

/// What a value is. Its type decides how it is shown and what a shared report keeps of it. The key only names it.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, EngineOwners)]
#[engine_owners(api = crate)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum SectionCell {
    /// The source reported nothing here, which isn't zero.
    Missing,
    /// Words from the message catalog. A shared report withholds any other text.
    Text {
        text: LocalizedText,
    },
    /// A measurement, rounded for reading.
    Number {
        value: f64,
        unit: Unit,
    },
    /// A counter, with every digit.
    Counter {
        value: Counter,
    },
    /// A number that names something of the engine's own, such as a page or an error. It is never rounded or grouped.
    Code {
        code: Counter,
    },
    Time {
        at: UtcInstant,
    },
    /// A time that the source reported without its offset.
    LocalTime {
        at: String,
    },
    /// A value that says something about the user's own system. A shared report carries a token instead.
    Private {
        identity: SensitiveKind,
        value: String,
    },
}

impl SectionCell {
    pub fn private(identity: SensitiveKind, value: impl Into<String>) -> Self {
        Self::Private { identity, value: value.into() }
    }
}

impl From<Counter> for SectionCell {
    fn from(value: Counter) -> Self {
        Self::Counter { value }
    }
}

impl From<Message> for SectionCell {
    fn from(message: Message) -> Self {
        Self::Text { text: message.into() }
    }
}

impl<Value: Into<SectionCell>> From<Option<Value>> for SectionCell {
    fn from(value: Option<Value>) -> Self {
        value.map_or(Self::Missing, Into::into)
    }
}

impl From<UtcInstant> for SectionCell {
    fn from(at: UtcInstant) -> Self {
        Self::Time { at }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, EngineOwners)]
#[engine_owners(api = crate)]
pub struct SectionValue {
    pub key: String,
    pub label: LocalizedText,
    pub cell: SectionCell,
}

impl SectionValue {
    pub fn new(key: impl Into<String>, label: impl Into<LocalizedText>, cell: impl Into<SectionCell>) -> Self {
        Self { key: key.into(), label: label.into(), cell: cell.into() }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, EngineOwners)]
#[engine_owners(api = crate)]
pub struct SectionColumn {
    pub key: String,
    pub label: LocalizedText,
}

/// The column ids key each row so a public projection can remove cells by id.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, EngineOwners)]
#[engine_owners(api = crate)]
pub struct SectionTable {
    pub columns: Vec<SectionColumn>,
    pub rows: Vec<std::collections::BTreeMap<String, SectionCell>>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, EngineOwners)]
#[engine_owners(api = crate)]
pub struct SectionEntry {
    pub title: LocalizedText,
    pub explanation: LocalizedText,
    pub values: Vec<SectionValue>,
    pub investigation: Vec<LocalizedText>,
    pub verification: Vec<LocalizedText>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, EngineOwners)]
#[engine_owners(api = crate)]
pub struct SectionBody {
    pub summary: Option<LocalizedText>,
    pub values: Vec<SectionValue>,
    pub entries: Vec<SectionEntry>,
    pub tables: Vec<SectionTable>,
    pub prose: Vec<LocalizedText>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, EngineOwners)]
#[engine_owners(api = crate)]
pub struct GenericSection {
    pub header: SectionHeader,
    pub body: SectionBody,
}

impl GenericSection {
    pub fn value(&self, key: &str) -> Option<&SectionCell> {
        cell(&self.body.values, key)
    }
}

impl SectionEntry {
    pub fn value(&self, key: &str) -> Option<&SectionCell> {
        cell(&self.values, key)
    }
}

fn cell<'a>(values: &'a [SectionValue], key: &str) -> Option<&'a SectionCell> {
    values.iter().find(|value| value.key == key).map(|value| &value.cell)
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, EngineOwners)]
#[engine_owners(api = crate)]
#[serde(rename_all = "kebab-case")]
pub enum JobState {
    Running,
    Succeeded,
    Failed,
    Cancelled,
    Skipped,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum JobExecutionStatus {
    Failed,
    Succeeded,
    Retry,
    Cancelled,
    InProgress,
    Unknown,
}
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum JobExecutionLabelOrigin {
    Stored,
    StoredOrCurrent,
    CurrentDefinition,
    Unknown,
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct JobExecutionLabel {
    pub text: String,
    pub origin: JobExecutionLabelOrigin,
}

/// Public scheduler row. Engine-specific raw rows project to a public type before building a section.
pub trait JobRow {
    fn source(&self) -> &SourceId;
    fn job_id(&self) -> Option<&str>;
    fn observation_key(&self) -> &str;
    fn state(&self) -> Option<JobState>;
    fn occurred_at(&self) -> Option<&UtcInstant>;
    fn retain_metrics(&mut self, allow: &dyn Fn(&str) -> bool);
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, EngineOwners)]
#[engine_owners(api = crate)]
pub struct JobEntryRow {
    pub source: SourceId,
    pub job_id: Option<String>,
    pub observation_key: String,
    pub state: Option<JobState>,
    pub occurred_at: Option<UtcInstant>,
    pub entry: SectionEntry,
    pub metrics: Vec<Metric>,
}

impl JobEntryRow {
    pub fn from_observation(
        source: &str,
        key: &str,
        job_id: Option<String>,
        entry: SectionEntry,
        metrics: Vec<Metric>,
    ) -> crate::Result<Self> {
        Ok(Self {
            source: SourceId::parse(source)?,
            observation_key: key.to_owned(),
            job_id,
            state: None,
            occurred_at: None,
            entry,
            metrics,
        })
    }
}

impl JobRow for JobEntryRow {
    fn source(&self) -> &SourceId {
        &self.source
    }
    fn job_id(&self) -> Option<&str> {
        self.job_id.as_deref()
    }
    fn observation_key(&self) -> &str {
        &self.observation_key
    }
    fn state(&self) -> Option<JobState> {
        self.state
    }
    fn occurred_at(&self) -> Option<&UtcInstant> {
        self.occurred_at.as_ref()
    }
    fn retain_metrics(&mut self, allow: &dyn Fn(&str) -> bool) {
        self.metrics.retain(|metric| allow(&metric.key));
        self.entry.values.retain(|value| allow(&value.key));
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, EngineOwners)]
#[engine_owners(api = crate)]
pub struct JobsSection<Row> {
    pub header: SectionHeader,
    pub rows: Vec<Row>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct RetainedFailureExplanation {
    /// References one original native row in the input snapshot, without cloning its potentially large JSON.
    pub position: u32,
    pub title: crate::i18n::ReportText,
    pub explanation: crate::i18n::ReportText,
    pub investigation: crate::i18n::ReportText,
    pub verify: crate::i18n::ReportText,
    /// Catalog message whose render is `title`. Absent on older rows and on titles with no recorded arguments.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub title_message: Option<crate::i18n::Message>,
}
