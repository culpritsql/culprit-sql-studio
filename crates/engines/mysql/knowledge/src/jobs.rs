//! Event Scheduler definitions and native last starts. A definition or a start is not a run outcome.

use std::collections::BTreeSet;

use culprit_check_kit::own_schedule::ScheduleReport;
use culprit_model::{
    EngineOwners, MeasurementScope, Metric, Result, SharedResourceKind, SourceId, SourceState, UtcInstant, catalog_key,
    i18n::{MessageValue, ReportText},
    ids::valid_evidence_key,
    message, parse_utc_instant,
    reports::jobs::{JobEntry, JobEntryKind},
    sections::{JobEntryRow, SectionEntry},
    t,
    time::canonical_time,
};
use culprit_protocol::{
    CapturedReadFields, CollectionBudget, CollectionStop, CollectionTarget, ObservationFrame, SourcePartition,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{
    invalid, label,
    reads::{NativeEvidenceRow, ReadRow, Shared, Texts},
};

mod evidence;
pub mod recorded;
pub use evidence::{
    EventAcquisition, MysqlEventsMetadata, MysqlEventsSnapshot, acquire_events, capture_events, declared_event_read,
};

mod sql;
pub use sql::{COLUMNS, configuration_query, events_query, layout_query};

pub const SOURCE: &str = "mysql-scheduled-events";
pub static JOBS_SECTION: culprit_check_kit::sections::JobsDecl = culprit_check_kit::sections::JobsDecl::new(
    culprit_mysql_portable::ID,
    &[SOURCE],
    culprit_check_kit::sections::SectionTitle::new(catalog_key!("view.mysql_events.title")),
    &[
        "view.mysql_events.field.name",
        "view.mysql_events.field.schema",
        "view.mysql_events.field.observed_at",
        "view.mysql_events.field.type",
        "view.mysql_events.field.time_zone",
        "view.mysql_events.field.interval_value",
        "view.mysql_events.field.interval_field",
        "view.mysql_events.field.execute_at",
        "view.mysql_events.field.starts",
        "view.mysql_events.field.ends",
        "view.mysql_events.field.last_started",
        "view.mysql_events.field.created",
        "view.mysql_events.field.altered",
    ],
);
pub const MAX_EVENTS: u32 = 128;
const MAX_ENTRIES: usize = 256;

pub fn event_budget(requested: &CollectionBudget) -> CollectionBudget {
    requested.intersection(&budget())
}

fn budget() -> CollectionBudget {
    CollectionBudget {
        // The setup, the context three times, which asks for the rights of the login only once, the columns of the
        // catalog, and the events.
        max_queries: 7 + 5 + 2 * 4 + 1 + 2,
        max_snapshot_rows: MAX_EVENTS,
        page_rows: 32,
        page_bytes: 64 * 1024,
        total_bytes: 512 * 1024,
        statement_timeout_ms: 2_000,
        total_timeout_ms: 10_000,
        ..CollectionBudget::upper_limits()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum MysqlEventSchedulerSetting {
    On,
    Off,
    Disabled,
    Unknown,
}
impl MysqlEventSchedulerSetting {
    pub fn from_native(value: &str) -> Self {
        match value {
            "ON" => Self::On,
            "OFF" => Self::Off,
            "DISABLED" => Self::Disabled,
            _ => Self::Unknown,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum MysqlEventStatus {
    Enabled,
    Disabled,
    ReplicaSideDisabled,
    SlavesideDisabled,
    Unknown,
}
impl MysqlEventStatus {
    pub fn from_native(value: &str) -> Self {
        match value {
            "ENABLED" => Self::Enabled,
            "DISABLED" => Self::Disabled,
            "REPLICA_SIDE_DISABLED" => Self::ReplicaSideDisabled,
            "SLAVESIDE_DISABLED" => Self::SlavesideDisabled,
            _ => Self::Unknown,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum MysqlEventType {
    OneTime,
    Recurring,
    Unknown,
}
impl MysqlEventType {
    pub fn from_native(value: &str) -> Self {
        match value {
            "ONE TIME" => Self::OneTime,
            "RECURRING" => Self::Recurring,
            _ => Self::Unknown,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum MysqlEventCatalogLayout {
    Available,
    Unsupported,
    PermissionDenied,
    ReadFailed,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct JobsScope {
    /// The global configuration, even when scheduler liveness could not be established.
    pub scheduler_setting: Option<MysqlEventSchedulerSetting>,
    pub scheduler_observed_at: UtcInstant,
    pub database_event_visibility: bool,
    pub layout: MysqlEventCatalogLayout,
    pub session_time_zone: Option<String>,
    pub database_writable: bool,
}

/// One read of a database's event catalog. The description names the database and the instance that answered.
pub type EventsRead = CapturedReadFields<MysqlScheduledEvent, JobsScope>;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct MysqlScheduledEvent {
    pub observed_at: UtcInstant,
    pub schema: String,
    pub name: String,
    pub status: Option<MysqlEventStatus>,
    pub event_type: Option<MysqlEventType>,
    pub time_zone: Option<String>,
    pub interval_value: Option<String>,
    pub interval_field: Option<String>,
    pub execute_at_without_offset: Option<String>,
    pub starts_without_offset: Option<String>,
    pub ends_without_offset: Option<String>,
    /// Native LAST_EXECUTED records a start, including when its outcome is unknown.
    pub last_started_without_offset: Option<String>,
    pub created_without_offset: Option<String>,
    pub altered_without_offset: Option<String>,
}

fn bounded_native_text(value: &str, max_bytes: usize) -> bool {
    !value.is_empty() && value.len() <= max_bytes && !value.contains('\0')
}

fn native_local_time(value: &str) -> bool {
    let Some((date, time)) = value.split_once('T') else {
        return false;
    };
    let (seconds, fraction) = time.split_once('.').map_or((time, None), |(secs, fraction)| (secs, Some(fraction)));
    if date.len() != 10
        || seconds.len() != 8
        || fraction.is_some_and(|digits| digits.is_empty() || !digits.bytes().all(|digit| digit.is_ascii_digit()))
    {
        return false;
    }
    culprit_model::time::valid_local_time(value)
}

impl MysqlScheduledEvent {
    pub fn valid_for(&self, database: &str) -> bool {
        self.schema == database && self.is_valid()
    }

    pub fn understood(&self) -> bool {
        self.status.is_some_and(|status| status != MysqlEventStatus::Unknown)
            && self.event_type.is_some_and(|kind| kind != MysqlEventType::Unknown)
    }
}

impl ReadRow for MysqlScheduledEvent {
    const TEXTS: Texts<Self> = Texts::None;
    const SHARED: Shared = Shared::Never;
    const SCOPE: fn(&Self) -> MeasurementScope = |_| MeasurementScope::Database;

    /// Uniqueness inside one original catalog read only; names/coarse creation times are no incarnation.
    fn key(&self) -> Result<String> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        serde_json::to_vec(&(&self.schema, &self.name))
            .map(|bytes| culprit_model::plan::digest(&bytes))
            .map_err(|_| culprit_model::locate_error!(invalid()))
    }

    fn is_valid(&self) -> bool {
        culprit_model::time::canonical_time(self.observed_at.as_str()).is_ok()
            && bounded_native_text(&self.schema, 256)
            && bounded_native_text(&self.name, 256)
            && self.time_zone.as_ref().is_none_or(|zone| zone.len() <= 128 && valid_evidence_key(zone))
            && self.interval_value.as_deref().is_none_or(|value| bounded_native_text(value, 256))
            && self.interval_field.as_deref().is_none_or(|field| bounded_native_text(field, 64))
            && [
                &self.execute_at_without_offset,
                &self.starts_without_offset,
                &self.ends_without_offset,
                &self.last_started_without_offset,
                &self.created_without_offset,
                &self.altered_without_offset,
            ]
            .into_iter()
            .all(|clock| clock.as_deref().is_none_or(native_local_time))
    }
}

pub fn decode_event(row: &impl NativeEvidenceRow, database: &str) -> Result<MysqlScheduledEvent> {
    let text = |field| row.native_text(field)?.filter(|value| !value.is_empty()).ok_or_else(invalid);
    let schema = text("event_schema")?;
    if schema != database {
        return Err(CollectionStop::SourceChanged.error());
    }
    let event = MysqlScheduledEvent {
        observed_at: UtcInstant::try_from(canonical_time(&text("observed_at")?)?)?,
        schema,
        name: culprit_model::without_secrets(&text("event_name")?).into_owned(),
        status: row.native_text("status")?.map(|value| MysqlEventStatus::from_native(&value)),
        event_type: row.native_text("event_type")?.map(|value| MysqlEventType::from_native(&value)),
        time_zone: row.native_text("time_zone")?,
        interval_value: row.native_text("interval_value")?,
        interval_field: row.native_text("interval_field")?,
        execute_at_without_offset: row.native_text("execute_at")?,
        starts_without_offset: row.native_text("starts")?,
        ends_without_offset: row.native_text("ends")?,
        last_started_without_offset: row.native_text("last_started")?,
        created_without_offset: row.native_text("created")?,
        altered_without_offset: row.native_text("last_altered")?,
    };
    event.valid_for(database).then_some(event).ok_or_else(invalid)
}

/// A reader can turn native layout rows into a capability without guessing from a version string.
pub fn supported_layout<'a>(columns: impl IntoIterator<Item = (&'a str, &'a str)>) -> bool {
    let mut matching = BTreeSet::new();
    for (name, data_type) in columns {
        let Some((declared, clock)) = COLUMNS.iter().find(|(declared, _)| name.eq_ignore_ascii_case(declared)) else {
            return false;
        };
        if !matching.insert(*declared)
            || *clock && !matches!(data_type.to_ascii_lowercase().as_str(), "datetime" | "timestamp")
        {
            return false;
        }
    }
    matching.len() == COLUMNS.len()
}

pub fn validate_frame(read: &EventsRead, caller: &CollectionBudget) -> Result<()> {
    read.validate()?;
    let description = &read.description;
    let scope = &description.scope;
    let (
        CollectionTarget::Database(database),
        SourcePartition::InstanceLocal { member: Some(member), .. },
        ObservationFrame::Snapshot { observed_from, observed_until, sources, records },
    ) = (&description.target, &description.partition, &description.observation)
    else {
        return Err(invalid());
    };
    if database.engine != crate::ID
        || !label(&database.database)
        || !description.partition.is_valid_for(&description.target)
        || member.engine != crate::ID
        || member.kind != SharedResourceKind::Instance
        || description.source.as_str() != SOURCE
        || read.rows.iter().any(|sample| sample.source != SOURCE || !sample.row.valid_for(&database.database))
    {
        return Err(invalid());
    }
    caller.validate()?;
    if read.rows.len() > event_budget(caller).max_snapshot_rows as usize {
        return Err(CollectionStop::RowLimit.error());
    }
    let clock = parse_utc_instant(scope.scheduler_observed_at.as_str())?;
    if description.continuity != culprit_model::SourceContinuity::Unverified {
        return Err(invalid());
    }
    if *records > MAX_EVENTS
        || clock < parse_utc_instant(observed_from.as_str())?
        || clock > parse_utc_instant(observed_until.as_str())?
        || scope.session_time_zone.as_ref().is_some_and(|zone| zone.len() > 128 || !valid_evidence_key(zone))
    {
        return Err(invalid());
    }
    let [coverage] = sources.as_slice() else {
        return Err(invalid());
    };
    if coverage.source != SOURCE
        || coverage.complete_scope
            && (!scope.database_event_visibility || scope.layout != MysqlEventCatalogLayout::Available)
        || scope.layout != MysqlEventCatalogLayout::Available
            && (coverage.records != 0 || coverage.state != SourceState::Unavailable)
    {
        return Err(invalid());
    }
    let mut event_names = BTreeSet::new();
    for sample in &read.rows {
        if sample.row.observed_at != sample.observed_at || !event_names.insert((&sample.row.schema, &sample.row.name)) {
            return Err(invalid());
        }
    }
    Ok(())
}

/// An event's last observed start carries native local clocks and no outcome.
pub struct EventLastStart<'a> {
    pub schema: &'a str,
    pub name: &'a str,
    pub label: String,
    pub created_without_offset: Option<&'a str>,
    pub altered_without_offset: Option<&'a str>,
    pub started_without_offset: &'a str,
    pub event_time_zone: Option<&'a str>,
}

impl MysqlScheduledEvent {
    pub fn last_start(&self) -> Option<EventLastStart<'_>> {
        Some(EventLastStart {
            schema: &self.schema,
            name: &self.name,
            label: format!("{}.{}", self.schema, self.name),
            created_without_offset: self.created_without_offset.as_deref(),
            altered_without_offset: self.altered_without_offset.as_deref(),
            started_without_offset: self.last_started_without_offset.as_deref()?,
            event_time_zone: self.time_zone.as_deref(),
        })
    }
}

/// Event catalog rows and their limitations come from the same admitted native read.
pub fn present(
    read: &EventsRead,
    roster: &culprit_model::Roster,
    caller: &CollectionBudget,
    limit: usize,
) -> Result<ScheduleReport> {
    let rows = project(read, roster, caller, limit)?;
    let ObservationFrame::Snapshot { sources, .. } = &read.description.observation else {
        return Err(invalid());
    };
    let [coverage] = sources.as_slice() else { return Err(invalid()) };
    let scope = &read.description.scope;
    let mut limitations = vec![
        message!("view.mysql_events.limit.outcome"),
        message!("view.mysql_events.limit.scope"),
        message!("view.mysql_events.limit.clock"),
        message!("view.mysql_events.limit.setting"),
    ];
    // A login that sees only some of the events can lack a right although the server answered.
    match coverage.error_code.filter(|_| coverage.state == SourceState::Unavailable) {
        Some(culprit_model::ErrorCode::PermissionDenied) => {
            limitations.push(message!("view.mysql_events.limit.denied"))
        }
        Some(culprit_model::ErrorCode::Unsupported) => {
            limitations.push(message!("view.mysql_events.limit.unsupported"))
        }
        Some(_) => limitations.push(message!("view.mysql_events.limit.failed")),
        None => {}
    }
    if !scope.database_event_visibility {
        limitations.push(message!("view.mysql_events.limit.visibility"));
    }
    if !read.read_complete {
        limitations.push(message!("view.jobs.limit.read"));
    }
    if coverage.state == SourceState::Partial {
        limitations.push(message!("view.mysql_events.limit.partial"));
    }
    if read.rows.len() > limit {
        limitations.push(message!("view.jobs.limit.presentation"));
    }
    Ok(ScheduleReport {
        title: JOBS_SECTION.title().display(),
        summary: message!(
            "view.mysql_events.summary",
            setting = setting_label(scope.scheduler_setting),
            at = MessageValue::Timestamp(scope.scheduler_observed_at.as_str().into()),
            zone = scope.session_time_zone.as_ref().map(MessageValue::from).unwrap_or_else(unknown)
        )
        .into(),
        limitations: limitations.into_iter().map(ReportText::from).collect(),
        entries: rows.into_iter().map(|row| JobEntry { kind: JobEntryKind::State, row }).collect(),
    })
}

fn unknown() -> MessageValue {
    message!("view.mysql_events.unknown").into()
}

fn setting_label(setting: Option<MysqlEventSchedulerSetting>) -> MessageValue {
    match setting {
        Some(MysqlEventSchedulerSetting::On) => "ON".into(),
        Some(MysqlEventSchedulerSetting::Off) => "OFF".into(),
        Some(MysqlEventSchedulerSetting::Disabled) => "DISABLED".into(),
        _ => unknown(),
    }
}

pub fn project(
    read: &EventsRead,
    roster: &culprit_model::Roster,
    caller: &CollectionBudget,
    max_entries: usize,
) -> Result<Vec<JobEntryRow>> {
    validate_frame(read, caller)?;
    read.admit_in(roster)?;
    let mut samples = read.rows.iter().collect::<Vec<_>>();
    samples.sort_by(|a, b| a.key.cmp(&b.key));
    let source = SourceId::parse(SOURCE)?;
    Ok(samples
        .into_iter()
        .take(max_entries.min(MAX_ENTRIES))
        .map(|sample| {
            let event = &sample.row;
            let unknown = t!("view.mysql_events.unknown");
            let event_type = match event.event_type {
                Some(MysqlEventType::OneTime) => t!("view.mysql_events.type.one_time"),
                Some(MysqlEventType::Recurring) => t!("view.mysql_events.type.recurring"),
                _ => unknown.clone(),
            };
            let mut metrics = vec![
                Metric::said_text(catalog_key!("view.mysql_events.field.type"), event_type),
                Metric::said_text(catalog_key!("view.mysql_events.field.name"), &event.name),
                Metric::said_text(catalog_key!("view.mysql_events.field.schema"), &event.schema),
                Metric::said_text(catalog_key!("view.mysql_events.field.observed_at"), event.observed_at.as_str()),
            ];
            for (key, value) in [
                (catalog_key!("view.mysql_events.field.time_zone"), event.time_zone.as_deref()),
                (catalog_key!("view.mysql_events.field.interval_value"), event.interval_value.as_deref()),
                (catalog_key!("view.mysql_events.field.interval_field"), event.interval_field.as_deref()),
                (catalog_key!("view.mysql_events.field.execute_at"), event.execute_at_without_offset.as_deref()),
                (catalog_key!("view.mysql_events.field.starts"), event.starts_without_offset.as_deref()),
                (catalog_key!("view.mysql_events.field.ends"), event.ends_without_offset.as_deref()),
                (catalog_key!("view.mysql_events.field.last_started"), event.last_started_without_offset.as_deref()),
                (catalog_key!("view.mysql_events.field.created"), event.created_without_offset.as_deref()),
                (catalog_key!("view.mysql_events.field.altered"), event.altered_without_offset.as_deref()),
            ] {
                metrics.push(Metric::said_text(key, value.unwrap_or(&unknown)));
            }
            let explanation = match event.status {
                Some(MysqlEventStatus::Enabled) => message!("view.mysql_events.event.enabled"),
                Some(MysqlEventStatus::Disabled) => message!("view.mysql_events.event.disabled"),
                Some(MysqlEventStatus::ReplicaSideDisabled | MysqlEventStatus::SlavesideDisabled) => {
                    message!("view.mysql_events.event.replica_disabled")
                }
                _ => message!("view.mysql_events.event.unknown"),
            };
            JobEntryRow {
                source: source.clone(),
                observation_key: sample.key.clone(),
                job_id: None,
                state: None,
                occurred_at: None,
                metrics,
                entry: SectionEntry {
                    title: message!("view.mysql_events.event.title").into(),
                    explanation: explanation.into(),
                    values: vec![],
                    investigation: vec![message!("view.mysql_events.investigate").into()],
                    verification: vec![message!("view.mysql_events.verify").into()],
                },
            }
        })
        .collect())
}
