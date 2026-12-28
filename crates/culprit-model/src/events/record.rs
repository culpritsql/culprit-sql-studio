//! A shared timeline retains the original event clock and any native job reference.
use super::{EventAction, EventKind, EventSource, EventTable, TimelineEvent};
use crate::{
    LocalizedText,
    changes::epoch,
    reports::jobs::{JobExecutionEvent, JobTimeline, NativeJobIdentity},
    time::{ObservationBounds, canonical_time},
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// One thing that changed, and when.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct ChangeEvent<Identity> {
    /// Opaque identity for matching an event across reads.
    pub id: String,
    pub kind: EventKind,
    pub source: EventSource,
    pub action: Option<EventAction>,
    /// When it happened (UTC, ISO 8601). For changes noticed between scans, the scan that noticed it; episodes start here.
    pub at: String,
    /// Noticed between scans: it happened after this scan and before `at`.
    pub after: Option<String>,
    /// Episodes (throttling) last until here.
    pub until: Option<String>,
    /// One plain sentence, without the time: "Index ix_orders_status was dropped from public.orders".
    pub title: LocalizedText,
    /// Before → after, a definition, what it means.
    pub detail: Option<LocalizedText>,
    /// The table it touches, with the original component boundaries.
    pub table: Option<EventTable>,
    /// The object it is about, when that isn't a table (a procedure, a view, a setting).
    pub object: Option<String>,
    /// Routine upkeep rather than news (statistics updates): shown with the queries it may explain, never flagged alone.
    pub minor: bool,
    /// Marks: who put it there ("cli", "app" or the coding agent's name).
    pub by: Option<String>,
    /// Original identifier for removing a mark in its connection. Absent for historical or shared events.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub mark_id: Option<String>,
    /// Original native slot and acquisition namespace; historical worker/definition ownership is not inferred.
    pub job_execution: Option<JobExecutionEvent<Identity>>,
}

const FOLDED_SETTINGS_SUBJECT: &str = "many";

fn event_id(kind: EventKind, subject: &str, at: &str) -> String {
    format!("{}:{}:{at}", kind.slug(), subject.to_ascii_lowercase())
}

impl<Identity> ChangeEvent<Identity> {
    /// An event at an exact time from `source`; `subject` makes the id unique among events of its kind.
    pub fn new(
        kind: EventKind,
        source: EventSource,
        subject: &str,
        at: &str,
        title: impl Into<crate::i18n::Message>,
    ) -> Self {
        ChangeEvent {
            id: event_id(kind, subject, at),
            kind,
            source,
            action: None,
            at: at.to_string(),
            after: None,
            until: None,
            title: LocalizedText::new(title.into()),
            detail: None,
            table: None,
            object: None,
            minor: false,
            by: None,
            mark_id: None,
            job_execution: None,
        }
    }

    pub fn has_subject(&self, subject: &str) -> bool {
        self.id == event_id(self.kind, subject, &self.at)
    }

    /// One projected configuration name or a single summary for the whole comparison.
    pub fn settings_change(
        name: Option<&str>,
        (after, at): (&str, &str),
        title: impl Into<crate::i18n::Message>,
    ) -> Self {
        let subject = name.unwrap_or(FOLDED_SETTINGS_SUBJECT);
        let mut event = Self::new(EventKind::Setting, EventSource::Scans, subject, at, title)
            .action(EventAction::Changed)
            .between(after);
        event.object = name.map(str::to_owned);
        event
    }

    /// The projected name can be qualified by its owner independently of the raw catalog key.
    pub fn matches_settings_comparison(&self, after: &str, at: &str) -> bool {
        let subject = self.object.as_deref().unwrap_or(FOLDED_SETTINGS_SUBJECT);
        self.kind == EventKind::Setting
            && self.source == EventSource::Scans
            && self.action == Some(EventAction::Changed)
            && self.after.as_deref() == Some(after)
            && self.at == at
            && self.until.is_none()
            && self.table.is_none()
            && !subject.is_empty()
            && self.has_subject(subject)
    }

    pub fn from_catalog_change(change: crate::catalog::CatalogChangeEvent) -> Self {
        use crate::catalog::{CatalogEventAction, CatalogEventKind};
        let kind = match change.kind {
            CatalogEventKind::Index => EventKind::Index,
            CatalogEventKind::Table => EventKind::Table,
            CatalogEventKind::Code => EventKind::Code,
            CatalogEventKind::Setting => EventKind::Setting,
            CatalogEventKind::NotCompared => EventKind::NotCompared,
        };
        let mut event = Self::new(kind, EventSource::Database, &change.subject, &change.at, change.title);
        event.action = change.action.map(|action| match action {
            CatalogEventAction::Created => EventAction::Created,
            CatalogEventAction::Changed => EventAction::Changed,
        });
        if let Some(detail) = change.detail {
            event = event.detail(detail);
        }
        event.table = change.table;
        event.object = change.object;
        event
    }

    pub fn action(mut self, action: EventAction) -> Self {
        self.action = Some(action);
        self
    }

    pub fn table(mut self, table: EventTable) -> Self {
        self.table = Some(table);
        self
    }

    pub fn object(mut self, object: impl Into<String>) -> Self {
        self.object = Some(object.into());
        self
    }

    pub fn detail(mut self, detail: impl Into<crate::i18n::Message>) -> Self {
        self.detail = Some(LocalizedText::new(detail.into()));
        self
    }

    pub fn refresh_language(&mut self) {
        self.title.render();
        if let Some(detail) = &mut self.detail {
            detail.render();
        }
    }

    pub fn clear_rendered_text(&mut self) {
        self.title.clear_rendered();
        if let Some(detail) = &mut self.detail {
            detail.clear_rendered();
        }
    }

    pub fn minor(mut self) -> Self {
        self.minor = true;
        self
    }

    /// Noticed between two scans: it happened after `after`.
    pub fn between(mut self, after: &str) -> Self {
        self.after = Some(after.to_string());
        self
    }

    pub fn until(mut self, until: &str) -> Self {
        self.until = Some(until.to_string());
        self
    }

    /// Move an event to the moment, or the window between two scans, that something else gives it.
    pub fn redate(&mut self, after: Option<&str>, at: &str) {
        self.id = format!("{}{at}", self.id.strip_suffix(self.at.as_str()).unwrap_or(&self.id));
        self.at = at.to_owned();
        self.after = after.map(str::to_owned);
    }

    /// The original clock for ordering events. An inferred change starts at the earlier scan.
    pub fn start_instant(&self) -> Option<chrono::DateTime<chrono::Utc>> {
        crate::parse_utc_instant(self.after.as_deref().unwrap_or(&self.at)).ok()
    }

    /// Exact inclusive bounds for a point, an observed episode or a change between scans.
    fn overlaps(&self, from: chrono::DateTime<chrono::Utc>, until: chrono::DateTime<chrono::Utc>) -> bool {
        let end = self.until.as_deref().unwrap_or(&self.at);
        self.start_instant().is_some_and(|start| {
            start <= until && crate::parse_utc_instant(end).is_ok_and(|end| end >= from && start <= end)
        })
    }

    /// Earliest moment it may have happened (epoch seconds).
    pub fn start(&self) -> f64 {
        self.after.as_deref().and_then(epoch).or_else(|| epoch(&self.at)).unwrap_or(0.0)
    }

    /// Latest moment it may have happened, or when the episode ended (epoch seconds).
    pub fn end(&self) -> f64 {
        self.until.as_deref().and_then(epoch).or_else(|| epoch(&self.at)).unwrap_or(0.0)
    }

    /// Native job timeline identity is a recorded UTC history slot or source-qualified active window, never a current action/worker authority.
    pub fn job_execution_is_valid(&self) -> bool
    where
        Identity: NativeJobIdentity,
    {
        let Some(job) = &self.job_execution else {
            return self.kind != EventKind::JobExecution;
        };
        let Ok((key, subject)) = job.reference.verified() else { return false };
        let Ok(instant) = canonical_time(&self.at) else { return false };
        // Projection stamps the ID in UTC. A saved timestamp may carry an equivalent offset.
        let prefix = format!("{}:{key}:", EventKind::JobExecution.slug());
        let Some(stamp) = self.id.strip_prefix(&prefix) else { return false };
        if self.kind != EventKind::JobExecution
            || self.source != EventSource::Database
            || self.after.is_some()
            || self.action.is_some()
            || self.table.is_some()
            || self.object.is_some()
            || (stamp != self.at && stamp != instant)
        {
            return false;
        }
        match subject.timeline {
            JobTimeline::RecordedStart(started_at) => {
                let Ok(started_at) = canonical_time(started_at) else {
                    return false;
                };
                instant == started_at
                    && self.until.as_deref().is_none_or(|until| ObservationBounds::new(&self.at, until).is_some())
            }
            JobTimeline::ObservedActive => {
                let Some(until) = self.until.as_deref() else {
                    return false;
                };
                let original = &job.reference.acquisition;
                job.status == crate::JobExecutionStatus::InProgress
                    && ObservationBounds::new(&self.at, until).is_some()
                    && ObservationBounds::new(&original.observed_from, &self.at).is_some()
                    && ObservationBounds::new(until, &original.observed_until).is_some()
            }
            JobTimeline::Unplaced => false,
        }
    }

    /// "at Tue 14:05 UTC", "between the Tue 13:00 and 14:00 UTC scans", "from Tue 14:02 to 15:10 UTC". Agents and the
    /// CLI read UTC; the app formats the same fields in local time.
    pub fn when(&self) -> String {
        super::event_when(self.after.as_deref(), self.until.as_deref(), &self.at)
    }
}

impl<Identity> TimelineEvent for ChangeEvent<Identity> {
    fn id(&self) -> &str {
        &self.id
    }
    fn kind(&self) -> EventKind {
        self.kind
    }
    fn source(&self) -> EventSource {
        self.source
    }
    fn action(&self) -> Option<EventAction> {
        self.action
    }
    fn at(&self) -> &str {
        &self.at
    }
    fn after(&self) -> Option<&str> {
        self.after.as_deref()
    }
    fn until(&self) -> Option<&str> {
        self.until.as_deref()
    }
    fn title(&self) -> &LocalizedText {
        &self.title
    }
    fn table(&self) -> Option<&EventTable> {
        self.table.as_ref()
    }
    fn object(&self) -> Option<&str> {
        self.object.as_deref()
    }
    fn minor(&self) -> bool {
        self.minor
    }
}

/// Events in `[start, end]` (epoch seconds), oldest first, without duplicates.
pub fn in_range<Identity: NativeJobIdentity>(
    events: Vec<ChangeEvent<Identity>>,
    start: f64,
    end: f64,
) -> Vec<ChangeEvent<Identity>> {
    selected_events(events, |event| event.end() >= start && event.start() <= end)
}

/// Select at the precision of the recorded UTC clocks before reconciling native identities.
pub fn in_utc_range<Identity: NativeJobIdentity>(
    events: Vec<ChangeEvent<Identity>>,
    from: chrono::DateTime<chrono::Utc>,
    until: chrono::DateTime<chrono::Utc>,
) -> Vec<ChangeEvent<Identity>> {
    if from > until {
        return Vec::new();
    }
    selected_events(events, |event| event.overlaps(from, until))
}

fn selected_events<Identity: NativeJobIdentity>(
    events: Vec<ChangeEvent<Identity>>,
    selected: impl Fn(&ChangeEvent<Identity>) -> bool,
) -> Vec<ChangeEvent<Identity>> {
    let mut out = reconcile_records(events.into_iter().filter(selected).collect());
    out.sort_by_cached_key(|event| (event.start_instant(), event.kind));
    out
}

/// Reobserving one native job slot updates its recorded verdict only under a later original read clock.
/// Equal-clock conflicting native verdicts have no selected survivor; all other existing event kinds retain first-id semantics.
pub fn reconcile_records<Identity: NativeJobIdentity>(
    events: Vec<ChangeEvent<Identity>>,
) -> Vec<ChangeEvent<Identity>> {
    let mut positions = std::collections::BTreeMap::new();
    let mut output: Vec<EventSelection<Identity>> = Vec::new();
    for event in events {
        if !event.job_execution_is_valid() {
            continue;
        }
        let Some(&position) = positions.get(&event.id) else {
            positions.insert(event.id.clone(), output.len());
            output.push(EventSelection { event, conflicting_native_verdict: false });
            continue;
        };
        output[position].consider(event);
    }
    output
        .into_iter()
        .filter(|selection| !selection.conflicting_native_verdict)
        .map(|selection| selection.event)
        .collect()
}

struct EventSelection<Identity> {
    event: ChangeEvent<Identity>,
    conflicting_native_verdict: bool,
}
impl<Identity> EventSelection<Identity> {
    fn consider(&mut self, event: ChangeEvent<Identity>) {
        let (Some(before), Some(after)) = (&self.event.job_execution, &event.job_execution) else { return };
        let clock = |job: &JobExecutionEvent<Identity>| {
            crate::parse_utc_instant(&job.reference.acquisition.observed_until).ok()
        };
        match clock(before).zip(clock(after)).map(|(a, b)| a.cmp(&b)) {
            Some(std::cmp::Ordering::Less) => {
                self.event = event;
                self.conflicting_native_verdict = false;
            }
            Some(std::cmp::Ordering::Equal) if before.status != after.status || self.event.until != event.until => {
                self.conflicting_native_verdict = true;
            }
            _ => {}
        }
    }
}
