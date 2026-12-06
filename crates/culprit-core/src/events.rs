//! What changed around a database, on one timeline: marks (a deploy, a migration), schema and index changes, code,
//! settings, upgrades, restarts, statistics updates and cloud throttling.
//!
//! Every event says when it happened as precisely as its source can: the database's own timestamp, the moment someone
//! marked, or "between two of Culprit's scans". [`correlate`] then ties events to the queries that got slower or faster
//! around them, so "it got slow" comes with "and this is what changed", ranked by how directly each event touches the
//! query (an index dropped from the table it reads beats a restart).

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::changes::{ChangeStatus, Changes, QueryChange, epoch, short_time};
use crate::{LocalizedText, catalog_key, format, t};

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub enum EventKind {
    /// Someone put it on the timeline (`culprit mark`, the app, a coding agent): a deploy, a migration, a config push.
    Mark,
    /// An index was created, dropped, disabled or redefined.
    Index,
    /// A table was created or dropped, or its columns changed.
    Table,
    /// A procedure, view, function or trigger was created or altered.
    Code,
    /// A server or database setting changed, or the configuration was reloaded.
    Setting,
    /// The server was upgraded or patched.
    Version,
    /// The server restarted: caches start cold and every plan compiles again.
    Restart,
    /// The workload statistics were reset (pg_stat_statements_reset, a performance_schema truncate).
    StatsReset,
    /// Optimizer statistics on a table were updated (ANALYZE, UPDATE STATISTICS, auto-stats), which can change plans.
    Statistics,
    /// The cloud held the server back: CPU or IO credits ran out, or a tier limit was hit.
    Throttle,
    /// One retained native job execution record with a qualified UTC clock, never query causality.
    JobExecution,
    /// Two owner-qualified native observations of replica lag or backlog.
    Replication,
    /// A timestamp reported by an explicitly selected event XML artifact, without native feed/owner authentication.
    NativeEvent,
}

impl EventKind {
    pub fn slug(self) -> &'static str {
        match self {
            EventKind::Mark => "mark",
            EventKind::Index => "index",
            EventKind::Table => "table",
            EventKind::Code => "code",
            EventKind::Setting => "setting",
            EventKind::Version => "version",
            EventKind::Restart => "restart",
            EventKind::StatsReset => "stats-reset",
            EventKind::Statistics => "statistics",
            EventKind::Throttle => "throttle",
            EventKind::JobExecution => "job-execution",
            EventKind::Replication => "replication",
            EventKind::NativeEvent => "native-event",
        }
    }
}

/// Where the event's time comes from, which says how exact it is.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub enum EventSource {
    /// Someone marked it.
    Mark,
    /// The database recorded when it happened (object alter dates, statistics dates, its start time).
    Database,
    /// Culprit noticed it between two of its scans: it happened after `after` and before `at`.
    Scans,
    /// The cloud provider's metrics (CloudWatch, Azure Monitor).
    Cloud,
    /// The supplied artifact reports this time; its native origin and retention continuity are unverified.
    ImportedArtifact,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub enum EventAction {
    Created,
    Dropped,
    Changed,
}

/// One thing that changed, and when.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct ChangeEvent {
    /// Stable id: `<kind>:<subject>:<time>`.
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
    /// The table it touches (`schema.table`, as the database names it), so it can be tied to the queries that use it.
    pub table: Option<String>,
    /// The object it is about, when that isn't a table (a procedure, a view, a setting).
    pub object: Option<String>,
    /// Routine upkeep rather than news (statistics updates): shown with the queries it may explain, never flagged alone.
    pub minor: bool,
    /// Marks: who put it there ("cli", "app" or the coding agent's name).
    pub by: Option<String>,
    /// Original native slot and acquisition namespace; historical worker/definition ownership is not inferred.
    pub job_execution: Option<crate::JobExecutionEvent>,
}

impl ChangeEvent {
    /// An event at an exact time from `source`; `subject` makes the id unique among events of its kind.
    pub fn new(
        kind: EventKind,
        source: EventSource,
        subject: &str,
        at: &str,
        title: impl Into<crate::i18n::Message>,
    ) -> ChangeEvent {
        ChangeEvent {
            id: format!("{}:{}:{at}", kind.slug(), subject.to_ascii_lowercase()),
            kind,
            source,
            action: None,
            at: at.to_string(),
            after: None,
            until: None,
            title: LocalizedText::new(title),
            detail: None,
            table: None,
            object: None,
            minor: false,
            by: None,
            job_execution: None,
        }
    }

    pub(crate) fn from_catalog_change(change: culprit_model::catalog::CatalogChangeEvent) -> Self {
        use culprit_model::catalog::{CatalogEventAction, CatalogEventKind};
        let kind = match change.kind {
            CatalogEventKind::Index => EventKind::Index,
            CatalogEventKind::Table => EventKind::Table,
            CatalogEventKind::Code => EventKind::Code,
            CatalogEventKind::Setting => EventKind::Setting,
        };
        let action = match change.action {
            CatalogEventAction::Created => EventAction::Created,
            CatalogEventAction::Changed => EventAction::Changed,
        };
        let mut event =
            Self::new(kind, EventSource::Database, &change.subject, &change.at, change.title).action(action);
        if let Some(detail) = change.detail {
            event = event.detail(detail);
        }
        event.table = change.table;
        event.object = change.object;
        event
    }

    pub fn action(mut self, action: EventAction) -> ChangeEvent {
        self.action = Some(action);
        self
    }

    pub fn table(mut self, table: impl Into<String>) -> ChangeEvent {
        self.table = Some(table.into());
        self
    }

    pub fn object(mut self, object: impl Into<String>) -> ChangeEvent {
        self.object = Some(object.into());
        self
    }

    pub fn detail(mut self, detail: impl Into<crate::i18n::Message>) -> ChangeEvent {
        self.detail = Some(LocalizedText::new(detail));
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

    pub fn minor(mut self) -> ChangeEvent {
        self.minor = true;
        self
    }

    /// Noticed between two scans: it happened after `after`.
    pub fn between(mut self, after: &str) -> ChangeEvent {
        self.after = Some(after.to_string());
        self
    }

    pub fn until(mut self, until: &str) -> ChangeEvent {
        self.until = Some(until.to_string());
        self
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
    pub fn job_execution_is_valid(&self) -> bool {
        let Some(job) = &self.job_execution else {
            return self.kind != EventKind::JobExecution;
        };
        if self.kind != EventKind::JobExecution
            || self.source != EventSource::Database
            || !job.reference.is_valid()
            || self.after.is_some()
            || self.action.is_some()
            || self.table.is_some()
            || self.object.is_some()
            || !job.reference.key().is_ok_and(|key| self.id == format!("job-execution:{key}:{}", self.at))
        {
            return false;
        }
        match &job.reference.native {
            crate::JobExecutionIdentity::TimescaleHistory { started_at, .. } => {
                crate::telemetry::canonical_time(&self.at).ok() == crate::telemetry::canonical_time(started_at).ok()
                    && self
                        .until
                        .as_deref()
                        .is_none_or(|until| crate::telemetry::ObservationBounds::new(&self.at, until).is_some())
            }
            crate::JobExecutionIdentity::MssqlAgentActive { started_without_offset, .. } => {
                let Some(until) = self.until.as_deref() else {
                    return false;
                };
                job.status == crate::JobExecutionStatus::InProgress
                    && chrono::DateTime::parse_from_rfc3339(started_without_offset).is_err()
                    && crate::telemetry::ObservationBounds::new(&self.at, until).is_some()
                    && crate::telemetry::ObservationBounds::new(&job.reference.acquisition.observed_from, &self.at)
                        .is_some()
                    && crate::telemetry::ObservationBounds::new(until, &job.reference.acquisition.observed_until)
                        .is_some()
            }
            _ => false,
        }
    }

    /// "at Tue 14:05 UTC", "between the Tue 13:00 and 14:00 UTC scans", "from Tue 14:02 to 15:10 UTC". Agents and the
    /// CLI read UTC; the app formats the same fields in local time.
    pub fn when(&self) -> String {
        match (&self.after, &self.until) {
            (Some(after), _) => t!("core.events.when.between_scans", from = short_time(after), to = clock(&self.at)),
            (None, Some(until)) => t!("core.events.when.from_to", from = short_time(&self.at), to = clock(until)),
            (None, None) => t!("core.events.when.at", time = short_time(&self.at)),
        }
    }
}

/// "14:05 UTC".
fn clock(iso: &str) -> String {
    chrono::DateTime::parse_from_rfc3339(iso)
        .map(|t| t!("core.events.clock", time = t.with_timezone(&chrono::Utc).format("%H:%M").to_string()))
        .unwrap_or_else(|_| iso.to_string())
}

/// An event that may explain a query's change, and why.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct EventLink {
    /// The event's id in `Changes::events`.
    pub event: String,
    /// How it relates to this query, without a time: "this query reads public.orders", "it's this query's procedure".
    pub why: String,
    /// Touches this query directly (its table, its procedure) or lines up with what happened to it; otherwise it only
    /// happened around the same time.
    pub strong: bool,
}

/// Events in `[start, end]` (epoch seconds), oldest first, without duplicates.
pub fn in_range(events: Vec<ChangeEvent>, start: f64, end: f64) -> Vec<ChangeEvent> {
    let mut out =
        reconcile_records(events.into_iter().filter(|event| event.end() >= start && event.start() <= end).collect());
    out.sort_by(|a, b| a.start().total_cmp(&b.start()).then(a.kind.cmp(&b.kind)));
    out
}

/// Reobserving one native job slot updates its recorded verdict only under a later original read clock.
/// Equal-clock conflicting native verdicts have no selected survivor; all other existing event kinds retain first-id semantics.
pub fn reconcile_records(events: Vec<ChangeEvent>) -> Vec<ChangeEvent> {
    let mut positions = std::collections::BTreeMap::new();
    let mut output: Vec<EventSelection> = Vec::new();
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

struct EventSelection {
    event: ChangeEvent,
    conflicting_native_verdict: bool,
}
impl EventSelection {
    fn consider(&mut self, event: ChangeEvent) {
        let (Some(before), Some(after)) = (&self.event.job_execution, &event.job_execution) else { return };
        let clock = |job: &crate::JobExecutionEvent| {
            chrono::DateTime::parse_from_rfc3339(&job.reference.acquisition.observed_until).ok()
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

/// Correlate with the admitted grammar of this comparison's measured source.
pub fn correlate_in(
    changes: &mut Changes,
    events: Vec<ChangeEvent>,
    engine: crate::ResolvedEngine,
) -> crate::Result<()> {
    crate::EngineAccess::admitted(engine).require_owner(&changes.engine)?;
    correlate_for_grammar(changes, events, engine.grammar());
    Ok(())
}

fn correlate_for_grammar(changes: &mut Changes, events: Vec<ChangeEvent>, grammar: &crate::dialect::GrammarProfile) {
    let (Some(b0), Some(r0), Some(r1)) =
        (epoch(&changes.baseline.start), epoch(&changes.recent.start), epoch(&changes.recent.end))
    else {
        return;
    };
    let events = in_range(events, b0, r1);
    let mut used = BTreeSet::new();
    for q in changes.queries.iter_mut() {
        if !matches!(
            q.status,
            ChangeStatus::Regressed | ChangeStatus::Improved | ChangeStatus::New | ChangeStatus::Stopped
        ) {
            continue;
        }
        let tables = crate::sql::tables_in_for_grammar(&q.text, grammar);
        // When the query changed, if anything says so exactly: the moment its new plan first ran.
        let exact = q.plan_switch.as_ref().and_then(|s| s.at.as_deref()).and_then(epoch);
        let mut links: Vec<(f64, &ChangeEvent, EventLink)> = events
            .iter()
            .filter_map(|e| link(e, q, &tables, exact, (r0, r1)).map(|(score, l)| (score, e, l)))
            .collect();
        links.sort_by(|a, b| b.0.total_cmp(&a.0));
        links.truncate(3);
        if let Some((_, e, l)) = links.first().filter(|(_, _, l)| l.strong) {
            let around = t!("core.events.around_then.query", event = e.title.text(), when = e.when(), why = &l.why);
            q.headline = [q.headline.clone(), around].join(" ");
        }
        for (_, e, _) in &links {
            used.insert(e.id.clone());
        }
        q.context = links.into_iter().map(|(_, _, l)| l).collect();
    }
    let events: Vec<ChangeEvent> = events.into_iter().filter(|e| !e.minor || used.contains(&e.id)).collect();
    if let Some(words) = around_then(&events) {
        changes.summary = [changes.summary.clone(), t!("core.events.around_then.summary", events = words)].join(" ");
    }
    changes.events = events;
}

/// Table names compare by their last part, case-insensitively: `orders`, `public.orders` and `shop.orders` all match.
fn same_table(a: &str, b: &str) -> bool {
    let leaf = |t: &str| t.rsplit('.').next().unwrap_or(t).trim_matches(['"', '`', '[', ']']).to_ascii_lowercase();
    leaf(a) == leaf(b)
}

fn leaf(name: &str) -> &str {
    name.rsplit('.').next().unwrap_or(name)
}

/// How likely `e` explains `q`'s change (0–1, before timing), and why. `None` when it doesn't concern the query.
fn link(
    e: &ChangeEvent,
    q: &QueryChange,
    tables: &[String],
    exact: Option<f64>,
    recent: (f64, f64),
) -> Option<(f64, EventLink)> {
    if e.source == EventSource::ImportedArtifact {
        return None;
    }
    use ChangeStatus::{Improved, New, Regressed, Stopped};
    let touched = e.table.as_deref().and_then(|t| tables.iter().find(|q| same_table(q, t)).map(|_| t));
    let own_object = e.object.as_deref().zip(q.object_name.as_deref()).is_some_and(|(a, b)| same_table(a, b));
    let reads = |t: &str| t!("core.events.why.uses", table = t);
    let (score, why, strong) = match (e.kind, q.status) {
        (EventKind::Index, status) => {
            let table = touched?;
            let score = match (e.action, status) {
                (Some(EventAction::Dropped), Regressed) | (Some(EventAction::Created), Improved) => 0.95,
                (Some(EventAction::Created), Regressed) | (Some(EventAction::Changed), _) => 0.7,
                (Some(EventAction::Dropped), Improved) => 0.3,
                _ => 0.5,
            };
            (score, reads(table), score >= 0.7)
        }
        // A table's definition changing (columns, its indexes) outranks fresh statistics, which often follow from it.
        (EventKind::Table, status) => {
            let table = touched?;
            let score = match (e.action, status) {
                (Some(EventAction::Created), New) => 0.9,
                (Some(EventAction::Created), _) => 0.5,
                (Some(EventAction::Dropped), Stopped) => 0.9,
                (_, Regressed | Improved) => 0.9,
                _ => 0.6,
            };
            (score, reads(table), score >= 0.7)
        }
        (EventKind::Code, _) if own_object => (0.95, t!("core.events.why.own_procedure"), true),
        (EventKind::Code, _) => match touched {
            // A trigger runs with every write to its table.
            Some(table) => (0.7, t!("core.events.why.trigger", table = table), true),
            None => {
                let object = e.object.as_deref().filter(|o| tables.iter().any(|t| same_table(t, o)))?;
                (0.8, t!("core.events.why.reads", object = leaf(object)), true)
            }
        },
        // Fresh statistics are the usual reason a plan changes; without a plan change they rarely matter.
        (EventKind::Statistics, Regressed | Improved) if q.plan_switch.is_some() => {
            let table = touched?;
            (0.85, t!("core.events.why.statistics", table = table), true)
        }
        (EventKind::Statistics, _) => return None,
        (EventKind::Mark, New | Stopped) => (0.8, t!("core.events.why.deploy"), true),
        (EventKind::Mark, _) => (0.6, t!("core.events.why.marked"), true),
        (EventKind::JobExecution, Regressed | Improved) => (0.2, t!("core.events.why.job_execution"), false),
        (EventKind::Setting, Regressed | Improved) => (0.5, t!("core.events.why.setting"), false),
        (EventKind::Version, Regressed | Improved) => (0.6, t!("core.events.why.version"), true),
        (EventKind::Restart, Regressed) => (0.4, t!("core.events.why.restart"), false),
        // Throttling slows queries without changing their plans; it has to overlap the recent period to matter.
        (EventKind::Throttle, Regressed) if q.plan_switch.is_none() => {
            if e.end() < recent.0 || e.start() > recent.1 {
                return None;
            }
            (0.75, t!("core.events.why.throttle"), true)
        }
        _ => return None,
    };
    if e.kind == EventKind::Throttle {
        return Some((score, EventLink { event: e.id.clone(), why, strong }));
    }
    // Something that happened after the query had already changed can't have caused it.
    if exact.is_some_and(|t| e.start() > t + 60.0) {
        return None;
    }
    // Closer to the change is likelier, fading over hours. Without an exact moment, anything in the recent period is as
    // close as the boundary between the periods.
    let distance = match exact {
        Some(t) => (t.clamp(e.start(), e.end()) - t).abs(),
        None if e.end() >= recent.0 => 0.0,
        None => recent.0 - e.end(),
    };
    let timing = 1.0 / (1.0 + distance / 3600.0 / 3.0);
    Some((score * timing, EventLink { event: e.id.clone(), why, strong }))
}

/// "1 mark (\"deploy v1.4.2\"), 2 index changes and a restart".
fn around_then(events: &[ChangeEvent]) -> Option<String> {
    // How many of a kind, as its message says them: "an index change", "2 index changes".
    let counted =
        |kind: EventKind, key: crate::i18n::CatalogKey<'_>| match events.iter().filter(|e| e.kind == kind).count() {
            0 => None,
            n => Some(crate::i18n::t(key, &[("n", n.into()), ("count", n.to_string().into())])),
        };
    let marks: Vec<&ChangeEvent> = events.iter().filter(|e| e.kind == EventKind::Mark).collect();
    let mark_words = match marks.as_slice() {
        [] => None,
        [one] => Some(t!("core.events.around.mark", title = clip(one.title.text(), 60))),
        many => Some(t!("core.events.around.marks", n = many.len(), count = many.len().to_string())),
    };
    let parts: Vec<String> = [
        mark_words,
        counted(EventKind::Index, catalog_key!("core.events.around.index")),
        counted(EventKind::Table, catalog_key!("core.events.around.table")),
        counted(EventKind::Code, catalog_key!("core.events.around.code")),
        counted(EventKind::Setting, catalog_key!("core.events.around.setting")),
        counted(EventKind::Version, catalog_key!("core.events.around.version")),
        counted(EventKind::Restart, catalog_key!("core.events.around.restart")),
        counted(EventKind::StatsReset, catalog_key!("core.events.around.stats_reset")),
        counted(EventKind::Statistics, catalog_key!("core.events.around.statistics")),
        counted(EventKind::Throttle, catalog_key!("core.events.around.throttle")),
        counted(EventKind::Replication, catalog_key!("core.events.around.replication")),
        counted(EventKind::JobExecution, catalog_key!("core.events.around.job_execution")),
        counted(EventKind::NativeEvent, catalog_key!("core.events.around.native_event")),
    ]
    .into_iter()
    .flatten()
    .collect();
    (!parts.is_empty()).then(|| format::list(&parts))
}

fn clip(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    format!("{}…", text.chars().take(max - 1).collect::<String>())
}

#[cfg(test)]
mod tests {
    use super::{
        BTreeSet, ChangeEvent, ChangeStatus, Changes, EventAction, EventKind, EventSource, QueryChange, around_then,
        correlate_for_grammar, correlate_in, link,
    };
    use crate::changes::{CompareOptions, Period, PeriodData, PeriodStats, PlanPeriods, QueryPeriods};
    use crate::model::TimelineSource;

    fn stats(runs: f64, mean: f64) -> PeriodStats {
        PeriodStats::measured(runs, runs * mean)
    }

    fn changes(queries: Vec<QueryPeriods>) -> Changes {
        let roster = culprit_portable_roster::builtin_subset(&[crate::engine_ids::POSTGRES]).unwrap();
        let mut recent_total = PeriodStats::measured(0.0, 0.0);
        let mut baseline_total = PeriodStats::measured(0.0, 0.0);
        for q in &queries {
            q.baseline.iter().for_each(|s| baseline_total.add(s));
            q.recent.iter().for_each(|s| recent_total.add(s));
        }
        let data = PeriodData {
            population: None,
            source: TimelineSource::Scans,
            baseline: Period { start: "2026-10-11T08:00:00Z".into(), end: "2026-10-11T12:00:00Z".into() },
            recent: Period { start: "2026-10-11T12:00:00Z".into(), end: "2026-10-11T16:00:00Z".into() },
            baseline_total,
            recent_total,
            baseline_coverage: 1.0,
            queries,
            notes: vec![],
            unavailable: None,
            periods_from_scans: None,
        };
        crate::changes::compare_in(
            "shop",
            crate::test_support::engine(&roster, &crate::engine_ids::POSTGRES),
            data,
            &CompareOptions::default(),
        )
    }

    fn query(id: &str, text: &str, b: Option<PeriodStats>, r: Option<PeriodStats>) -> QueryPeriods {
        QueryPeriods { query_id: id.into(), text: text.into(), baseline: b, recent: r, ..Default::default() }
    }

    fn dropped(table: &str, at: &str) -> ChangeEvent {
        ChangeEvent::new(
            EventKind::Index,
            EventSource::Scans,
            &format!("{table}.ix"),
            at,
            format!("Index ix was dropped from {table}"),
        )
        .action(EventAction::Dropped)
        .table(table)
        .between("2026-10-11T11:00:00Z")
    }

    #[test]
    fn scoped_event_correlation_matches_saved_for_each_engine() {
        let mut expected = [
            r#"Changes { connection: "shop", engine: EngineId("mssql"), source: Scans, population: None, baseline: Period { start: "2026-10-11T08:00:00Z", end: "2026-10-11T12:00:00Z" }, recent: Period { start: "2026-10-11T12:00:00Z", end: "2026-10-11T16:00:00Z" }, baseline_total: PeriodStats { executions: Some(100.0), total_ms: Some(200.0), mean_ms: Some(2.0), min_ms: None, max_ms: None }, recent_total: PeriodStats { executions: Some(100.0), total_ms: Some(8000.0), mean_ms: Some(80.0), min_ms: None, max_ms: None }, baseline_coverage: 1.0, min_executions: 10.0, threshold: 1.5, summary: "Database time per hour rose 40×: 50 ms → 2.0 s. 1 query got slower. Around then: an index change.", queries: [QueryChange { query_id: "orders", text: "SELECT id FROM shop.orders", object_name: None, status: Regressed, baseline: Some(PeriodStats { executions: Some(100.0), total_ms: Some(200.0), mean_ms: Some(2.0), min_ms: None, max_ms: None }), recent: Some(PeriodStats { executions: Some(100.0), total_ms: Some(8000.0), mean_ms: Some(80.0), min_ms: None, max_ms: None }), ratio: Some(40.0), impact_ms: 7800.0, recent_share: 1.0, plan_switch: None, same_plan: false, headline: "Got 40× slower (2.0 ms → 80 ms per run). Around then: Index ix was dropped from shop.orders between the Sun 11:00 UTC and 12:15 UTC scans (this query uses shop.orders).", reason: None, context: [EventLink { event: "index:shop.orders.ix:2026-10-11T12:15:00Z", why: "this query uses shop.orders", strong: true }] }], unchanged: 0, notes: [], periods_from_scans: None, events: [ChangeEvent { id: "index:shop.orders.ix:2026-10-11T12:15:00Z", kind: Index, source: Scans, action: Some(Dropped), at: "2026-10-11T12:15:00Z", after: Some("2026-10-11T11:00:00Z"), until: None, title: LocalizedText { text: "Index ix was dropped from shop.orders", source: None }, detail: None, table: Some("shop.orders"), object: None, minor: false, by: None, job_execution: None }] }"#,
            r#"Changes { connection: "shop", engine: EngineId("postgres"), source: Scans, population: None, baseline: Period { start: "2026-10-11T08:00:00Z", end: "2026-10-11T12:00:00Z" }, recent: Period { start: "2026-10-11T12:00:00Z", end: "2026-10-11T16:00:00Z" }, baseline_total: PeriodStats { executions: Some(100.0), total_ms: Some(200.0), mean_ms: Some(2.0), min_ms: None, max_ms: None }, recent_total: PeriodStats { executions: Some(100.0), total_ms: Some(8000.0), mean_ms: Some(80.0), min_ms: None, max_ms: None }, baseline_coverage: 1.0, min_executions: 10.0, threshold: 1.5, summary: "Database time per hour rose 40×: 50 ms → 2.0 s. 1 query got slower. Around then: an index change.", queries: [QueryChange { query_id: "orders", text: "SELECT id FROM shop.orders", object_name: None, status: Regressed, baseline: Some(PeriodStats { executions: Some(100.0), total_ms: Some(200.0), mean_ms: Some(2.0), min_ms: None, max_ms: None }), recent: Some(PeriodStats { executions: Some(100.0), total_ms: Some(8000.0), mean_ms: Some(80.0), min_ms: None, max_ms: None }), ratio: Some(40.0), impact_ms: 7800.0, recent_share: 1.0, plan_switch: None, same_plan: false, headline: "Got 40× slower (2.0 ms → 80 ms per run). Around then: Index ix was dropped from shop.orders between the Sun 11:00 UTC and 12:15 UTC scans (this query uses shop.orders).", reason: None, context: [EventLink { event: "index:shop.orders.ix:2026-10-11T12:15:00Z", why: "this query uses shop.orders", strong: true }] }], unchanged: 0, notes: [], periods_from_scans: None, events: [ChangeEvent { id: "index:shop.orders.ix:2026-10-11T12:15:00Z", kind: Index, source: Scans, action: Some(Dropped), at: "2026-10-11T12:15:00Z", after: Some("2026-10-11T11:00:00Z"), until: None, title: LocalizedText { text: "Index ix was dropped from shop.orders", source: None }, detail: None, table: Some("shop.orders"), object: None, minor: false, by: None, job_execution: None }] }"#,
            r#"Changes { connection: "shop", engine: EngineId("yugabyte"), source: Scans, population: None, baseline: Period { start: "2026-10-11T08:00:00Z", end: "2026-10-11T12:00:00Z" }, recent: Period { start: "2026-10-11T12:00:00Z", end: "2026-10-11T16:00:00Z" }, baseline_total: PeriodStats { executions: Some(100.0), total_ms: Some(200.0), mean_ms: Some(2.0), min_ms: None, max_ms: None }, recent_total: PeriodStats { executions: Some(100.0), total_ms: Some(8000.0), mean_ms: Some(80.0), min_ms: None, max_ms: None }, baseline_coverage: 1.0, min_executions: 10.0, threshold: 1.5, summary: "Database time per hour rose 40×: 50 ms → 2.0 s. 1 query got slower. Around then: an index change.", queries: [QueryChange { query_id: "orders", text: "SELECT id FROM shop.orders", object_name: None, status: Regressed, baseline: Some(PeriodStats { executions: Some(100.0), total_ms: Some(200.0), mean_ms: Some(2.0), min_ms: None, max_ms: None }), recent: Some(PeriodStats { executions: Some(100.0), total_ms: Some(8000.0), mean_ms: Some(80.0), min_ms: None, max_ms: None }), ratio: Some(40.0), impact_ms: 7800.0, recent_share: 1.0, plan_switch: None, same_plan: false, headline: "Got 40× slower (2.0 ms → 80 ms per run). Around then: Index ix was dropped from shop.orders between the Sun 11:00 UTC and 12:15 UTC scans (this query uses shop.orders).", reason: None, context: [EventLink { event: "index:shop.orders.ix:2026-10-11T12:15:00Z", why: "this query uses shop.orders", strong: true }] }], unchanged: 0, notes: [], periods_from_scans: None, events: [ChangeEvent { id: "index:shop.orders.ix:2026-10-11T12:15:00Z", kind: Index, source: Scans, action: Some(Dropped), at: "2026-10-11T12:15:00Z", after: Some("2026-10-11T11:00:00Z"), until: None, title: LocalizedText { text: "Index ix was dropped from shop.orders", source: None }, detail: None, table: Some("shop.orders"), object: None, minor: false, by: None, job_execution: None }] }"#,
            r#"Changes { connection: "shop", engine: EngineId("mysql"), source: Scans, population: None, baseline: Period { start: "2026-10-11T08:00:00Z", end: "2026-10-11T12:00:00Z" }, recent: Period { start: "2026-10-11T12:00:00Z", end: "2026-10-11T16:00:00Z" }, baseline_total: PeriodStats { executions: Some(100.0), total_ms: Some(200.0), mean_ms: Some(2.0), min_ms: None, max_ms: None }, recent_total: PeriodStats { executions: Some(100.0), total_ms: Some(8000.0), mean_ms: Some(80.0), min_ms: None, max_ms: None }, baseline_coverage: 1.0, min_executions: 10.0, threshold: 1.5, summary: "Database time per hour rose 40×: 50 ms → 2.0 s. 1 query got slower. Around then: an index change.", queries: [QueryChange { query_id: "orders", text: "SELECT id FROM shop.orders", object_name: None, status: Regressed, baseline: Some(PeriodStats { executions: Some(100.0), total_ms: Some(200.0), mean_ms: Some(2.0), min_ms: None, max_ms: None }), recent: Some(PeriodStats { executions: Some(100.0), total_ms: Some(8000.0), mean_ms: Some(80.0), min_ms: None, max_ms: None }), ratio: Some(40.0), impact_ms: 7800.0, recent_share: 1.0, plan_switch: None, same_plan: false, headline: "Got 40× slower (2.0 ms → 80 ms per run). Around then: Index ix was dropped from shop.orders between the Sun 11:00 UTC and 12:15 UTC scans (this query uses shop.orders).", reason: None, context: [EventLink { event: "index:shop.orders.ix:2026-10-11T12:15:00Z", why: "this query uses shop.orders", strong: true }] }], unchanged: 0, notes: [], periods_from_scans: None, events: [ChangeEvent { id: "index:shop.orders.ix:2026-10-11T12:15:00Z", kind: Index, source: Scans, action: Some(Dropped), at: "2026-10-11T12:15:00Z", after: Some("2026-10-11T11:00:00Z"), until: None, title: LocalizedText { text: "Index ix was dropped from shop.orders", source: None }, detail: None, table: Some("shop.orders"), object: None, minor: false, by: None, job_execution: None }] }"#,
            r#"Changes { connection: "shop", engine: EngineId("sqlite"), source: Scans, population: None, baseline: Period { start: "2026-10-11T08:00:00Z", end: "2026-10-11T12:00:00Z" }, recent: Period { start: "2026-10-11T12:00:00Z", end: "2026-10-11T16:00:00Z" }, baseline_total: PeriodStats { executions: Some(100.0), total_ms: Some(200.0), mean_ms: Some(2.0), min_ms: None, max_ms: None }, recent_total: PeriodStats { executions: Some(100.0), total_ms: Some(8000.0), mean_ms: Some(80.0), min_ms: None, max_ms: None }, baseline_coverage: 1.0, min_executions: 10.0, threshold: 1.5, summary: "Database time per hour rose 40×: 50 ms → 2.0 s. 1 query got slower. Around then: an index change.", queries: [QueryChange { query_id: "orders", text: "SELECT id FROM shop.orders", object_name: None, status: Regressed, baseline: Some(PeriodStats { executions: Some(100.0), total_ms: Some(200.0), mean_ms: Some(2.0), min_ms: None, max_ms: None }), recent: Some(PeriodStats { executions: Some(100.0), total_ms: Some(8000.0), mean_ms: Some(80.0), min_ms: None, max_ms: None }), ratio: Some(40.0), impact_ms: 7800.0, recent_share: 1.0, plan_switch: None, same_plan: false, headline: "Got 40× slower (2.0 ms → 80 ms per run). Around then: Index ix was dropped from shop.orders between the Sun 11:00 UTC and 12:15 UTC scans (this query uses shop.orders).", reason: None, context: [EventLink { event: "index:shop.orders.ix:2026-10-11T12:15:00Z", why: "this query uses shop.orders", strong: true }] }], unchanged: 0, notes: [], periods_from_scans: None, events: [ChangeEvent { id: "index:shop.orders.ix:2026-10-11T12:15:00Z", kind: Index, source: Scans, action: Some(Dropped), at: "2026-10-11T12:15:00Z", after: Some("2026-10-11T11:00:00Z"), until: None, title: LocalizedText { text: "Index ix was dropped from shop.orders", source: None }, detail: None, table: Some("shop.orders"), object: None, minor: false, by: None, job_execution: None }] }"#,
            r#"Changes { connection: "shop", engine: EngineId("clickhouse"), source: Scans, population: None, baseline: Period { start: "2026-10-11T08:00:00Z", end: "2026-10-11T12:00:00Z" }, recent: Period { start: "2026-10-11T12:00:00Z", end: "2026-10-11T16:00:00Z" }, baseline_total: PeriodStats { executions: Some(100.0), total_ms: Some(200.0), mean_ms: Some(2.0), min_ms: None, max_ms: None }, recent_total: PeriodStats { executions: Some(100.0), total_ms: Some(8000.0), mean_ms: Some(80.0), min_ms: None, max_ms: None }, baseline_coverage: 1.0, min_executions: 10.0, threshold: 1.5, summary: "Database time per hour rose 40×: 50 ms → 2.0 s. 1 query got slower. Around then: an index change.", queries: [QueryChange { query_id: "orders", text: "SELECT id FROM shop.orders", object_name: None, status: Regressed, baseline: Some(PeriodStats { executions: Some(100.0), total_ms: Some(200.0), mean_ms: Some(2.0), min_ms: None, max_ms: None }), recent: Some(PeriodStats { executions: Some(100.0), total_ms: Some(8000.0), mean_ms: Some(80.0), min_ms: None, max_ms: None }), ratio: Some(40.0), impact_ms: 7800.0, recent_share: 1.0, plan_switch: None, same_plan: false, headline: "Got 40× slower (2.0 ms → 80 ms per run). Around then: Index ix was dropped from shop.orders between the Sun 11:00 UTC and 12:15 UTC scans (this query uses shop.orders).", reason: None, context: [EventLink { event: "index:shop.orders.ix:2026-10-11T12:15:00Z", why: "this query uses shop.orders", strong: true }] }], unchanged: 0, notes: [], periods_from_scans: None, events: [ChangeEvent { id: "index:shop.orders.ix:2026-10-11T12:15:00Z", kind: Index, source: Scans, action: Some(Dropped), at: "2026-10-11T12:15:00Z", after: Some("2026-10-11T11:00:00Z"), until: None, title: LocalizedText { text: "Index ix was dropped from shop.orders", source: None }, detail: None, table: Some("shop.orders"), object: None, minor: false, by: None, job_execution: None }] }"#,
        ].into_iter();
        let roster = culprit_portable_roster::builtin_roster();
        for owner in roster.engines() {
            let mut scoped = changes(vec![query(
                "orders",
                "SELECT id FROM shop.orders",
                Some(stats(100.0, 2.0)),
                Some(stats(100.0, 80.0)),
            )]);
            scoped.engine = owner.id();
            let event = dropped("shop.orders", "2026-10-11T12:15:00Z");
            correlate_in(&mut scoped, vec![event], owner).unwrap();
            assert!(!scoped.queries[0].context.is_empty());
            assert_eq!(format!("{:?}", scoped), expected.next().unwrap(), "{:?}", owner.id());
        }
        assert!(expected.next().is_none());
    }

    #[test]
    fn scoped_event_correlation_uses_quoted_relations_and_checks_owner_first() {
        let mut expected = [
            r#"Changes { connection: "shop", engine: EngineId("mysql"), source: Scans, population: None, baseline: Period { start: "2026-10-11T08:00:00Z", end: "2026-10-11T12:00:00Z" }, recent: Period { start: "2026-10-11T12:00:00Z", end: "2026-10-11T16:00:00Z" }, baseline_total: PeriodStats { executions: Some(100.0), total_ms: Some(200.0), mean_ms: Some(2.0), min_ms: None, max_ms: None }, recent_total: PeriodStats { executions: Some(100.0), total_ms: Some(8000.0), mean_ms: Some(80.0), min_ms: None, max_ms: None }, baseline_coverage: 1.0, min_executions: 10.0, threshold: 1.5, summary: "Database time per hour rose 40×: 50 ms → 2.0 s. 1 query got slower. Around then: an index change.", queries: [QueryChange { query_id: "orders", text: "SELECT id FROM `shop`.`orders`", object_name: None, status: Regressed, baseline: Some(PeriodStats { executions: Some(100.0), total_ms: Some(200.0), mean_ms: Some(2.0), min_ms: None, max_ms: None }), recent: Some(PeriodStats { executions: Some(100.0), total_ms: Some(8000.0), mean_ms: Some(80.0), min_ms: None, max_ms: None }), ratio: Some(40.0), impact_ms: 7800.0, recent_share: 1.0, plan_switch: None, same_plan: false, headline: "Got 40× slower (2.0 ms → 80 ms per run). Around then: Index ix was dropped from shop.orders between the Sun 11:00 UTC and 12:15 UTC scans (this query uses shop.orders).", reason: None, context: [EventLink { event: "index:shop.orders.ix:2026-10-11T12:15:00Z", why: "this query uses shop.orders", strong: true }] }], unchanged: 0, notes: [], periods_from_scans: None, events: [ChangeEvent { id: "index:shop.orders.ix:2026-10-11T12:15:00Z", kind: Index, source: Scans, action: Some(Dropped), at: "2026-10-11T12:15:00Z", after: Some("2026-10-11T11:00:00Z"), until: None, title: LocalizedText { text: "Index ix was dropped from shop.orders", source: None }, detail: None, table: Some("shop.orders"), object: None, minor: false, by: None, job_execution: None }] }"#,
            r#"Changes { connection: "shop", engine: EngineId("mssql"), source: Scans, population: None, baseline: Period { start: "2026-10-11T08:00:00Z", end: "2026-10-11T12:00:00Z" }, recent: Period { start: "2026-10-11T12:00:00Z", end: "2026-10-11T16:00:00Z" }, baseline_total: PeriodStats { executions: Some(100.0), total_ms: Some(200.0), mean_ms: Some(2.0), min_ms: None, max_ms: None }, recent_total: PeriodStats { executions: Some(100.0), total_ms: Some(8000.0), mean_ms: Some(80.0), min_ms: None, max_ms: None }, baseline_coverage: 1.0, min_executions: 10.0, threshold: 1.5, summary: "Database time per hour rose 40×: 50 ms → 2.0 s. 1 query got slower. Around then: an index change.", queries: [QueryChange { query_id: "orders", text: "SELECT id FROM [shop].[orders]", object_name: None, status: Regressed, baseline: Some(PeriodStats { executions: Some(100.0), total_ms: Some(200.0), mean_ms: Some(2.0), min_ms: None, max_ms: None }), recent: Some(PeriodStats { executions: Some(100.0), total_ms: Some(8000.0), mean_ms: Some(80.0), min_ms: None, max_ms: None }), ratio: Some(40.0), impact_ms: 7800.0, recent_share: 1.0, plan_switch: None, same_plan: false, headline: "Got 40× slower (2.0 ms → 80 ms per run). Around then: Index ix was dropped from shop.orders between the Sun 11:00 UTC and 12:15 UTC scans (this query uses shop.orders).", reason: None, context: [EventLink { event: "index:shop.orders.ix:2026-10-11T12:15:00Z", why: "this query uses shop.orders", strong: true }] }], unchanged: 0, notes: [], periods_from_scans: None, events: [ChangeEvent { id: "index:shop.orders.ix:2026-10-11T12:15:00Z", kind: Index, source: Scans, action: Some(Dropped), at: "2026-10-11T12:15:00Z", after: Some("2026-10-11T11:00:00Z"), until: None, title: LocalizedText { text: "Index ix was dropped from shop.orders", source: None }, detail: None, table: Some("shop.orders"), object: None, minor: false, by: None, job_execution: None }] }"#,
        ].into_iter();
        let roster = culprit_portable_roster::builtin_roster();
        let foreign = roster.require(&crate::engine_ids::POSTGRES).unwrap();
        for (engine, text) in [
            (crate::engine_ids::MYSQL, "SELECT id FROM `shop`.`orders`"),
            (crate::engine_ids::MSSQL, "SELECT id FROM [shop].[orders]"),
        ] {
            let owner = roster.require(&engine).unwrap();
            let mut initial = changes(vec![query("orders", text, Some(stats(100.0, 2.0)), Some(stats(100.0, 80.0)))]);
            initial.engine = engine.clone();
            let events = vec![dropped("shop.orders", "2026-10-11T12:15:00Z")];

            let mut control = initial.clone();
            correlate_for_grammar(&mut control, events.clone(), foreign.grammar());
            assert!(control.queries[0].context.is_empty());
            let mut scoped = initial.clone();
            correlate_in(&mut scoped, events.clone(), owner).unwrap();
            assert_eq!(scoped.queries[0].context.len(), 1);
            assert_eq!(format!("{:?}", scoped), expected.next().unwrap());

            let expected = crate::EngineAccess::admitted(foreign).require_owner(engine).unwrap_err();
            let before = serde_json::to_vec(&initial).unwrap();
            let error = correlate_in(&mut initial, events.clone(), foreign).unwrap_err();
            assert_eq!(serde_json::to_vec(&error).unwrap(), serde_json::to_vec(&expected).unwrap());
            assert_eq!(serde_json::to_vec(&initial).unwrap(), before);

            initial.baseline.start.clear();
            let before = serde_json::to_vec(&initial).unwrap();
            correlate_in(&mut initial, events.clone(), owner).unwrap();
            let error = correlate_in(&mut initial, events, foreign).unwrap_err();
            assert_eq!(serde_json::to_vec(&error).unwrap(), serde_json::to_vec(&expected).unwrap());
            assert_eq!(serde_json::to_vec(&initial).unwrap(), before);
        }
        assert!(expected.next().is_none());
    }

    #[test]
    fn an_index_dropped_from_the_table_a_query_reads_explains_it() {
        let roster = culprit_portable_roster::builtin_roster();
        let mut c = changes(vec![
            query(
                "orders",
                "SELECT * FROM public.orders o WHERE o.status = $1",
                Some(stats(100.0, 2.0)),
                Some(stats(100.0, 9.0)),
            ),
            query("users", "SELECT * FROM users WHERE id = $1", Some(stats(100.0, 2.0)), Some(stats(100.0, 9.0))),
        ]);
        let events = vec![
            dropped("public.orders", "2026-10-11T12:00:00Z"),
            ChangeEvent::new(
                EventKind::Statistics,
                EventSource::Database,
                "public.users",
                "2026-10-11T11:30:00Z",
                "Statistics on public.users were updated",
            )
            .table("public.users")
            .minor(),
            ChangeEvent::new(EventKind::Mark, EventSource::Mark, "deploy", "2026-10-11T02:00:00Z", "deploy v1.4.1"),
        ];
        {
            let owner = crate::test_support::engine(&roster, &c.engine);
            crate::events::correlate_in(&mut c, events, owner).unwrap()
        };
        let orders = c.queries.iter().find(|q| q.query_id == "orders").unwrap();
        assert_eq!(orders.context.len(), 1);
        assert!(orders.context[0].strong);
        assert!(orders.headline.contains("Around then: Index ix was dropped from public.orders between the Sun 11:00 UTC and 12:00 UTC scans (this query uses public.orders)."), "{}", orders.headline);
        let users = c.queries.iter().find(|q| q.query_id == "users").unwrap();
        assert!(users.context.is_empty(), "statistics without a plan change don't explain it");
        // The mark is outside both periods; the unused statistics update is routine, so neither is listed.
        assert_eq!(c.events.len(), 1, "{:?}", c.events);
        assert!(c.summary.ends_with("Around then: an index change."), "{}", c.summary);
    }

    #[test]
    fn throttling_explains_slower_runs_with_the_same_plan_only() {
        let roster = culprit_portable_roster::builtin_roster();
        let mut same = query("same", "SELECT 1 FROM t", Some(stats(100.0, 2.0)), Some(stats(100.0, 9.0)));
        same.plans = vec![PlanPeriods {
            id: "a".into(),
            baseline: Some(stats(100.0, 2.0)),
            recent: Some(stats(100.0, 9.0)),
            ..Default::default()
        }];
        let mut switched = query("switched", "SELECT 2 FROM t", Some(stats(100.0, 2.0)), Some(stats(100.0, 9.0)));
        switched.plans = vec![
            PlanPeriods { id: "a".into(), baseline: Some(stats(100.0, 2.0)), ..Default::default() },
            PlanPeriods {
                id: "b".into(),
                recent: Some(stats(100.0, 9.0)),
                first_recent: Some("2026-10-11T12:30:00Z".into()),
                ..Default::default()
            },
        ];
        let mut c = changes(vec![same, switched]);
        let throttle = ChangeEvent::new(
            EventKind::Throttle,
            EventSource::Cloud,
            "cpu-credits",
            "2026-10-11T13:00:00Z",
            "CPU credits ran out",
        )
        .until("2026-10-11T14:10:00Z");
        {
            let owner = crate::test_support::engine(&roster, &c.engine);
            crate::events::correlate_in(&mut c, vec![throttle], owner).unwrap()
        };
        let same = c.queries.iter().find(|q| q.query_id == "same").unwrap();
        assert_eq!(same.context.len(), 1);
        assert!(same.headline.contains("CPU credits ran out from Sun 13:00 UTC to 14:10 UTC"), "{}", same.headline);
        let switched = c.queries.iter().find(|q| q.query_id == "switched").unwrap();
        assert!(switched.context.is_empty(), "a plan change is the better explanation");
    }

    // When an event happened, why it may explain a query and what changed around then, word for word: the messages
    // come from locales/en.json.
    #[test]
    fn events_say_what_changed_in_english() {
        let roster = culprit_portable_roster::builtin_roster();
        let at = "2026-10-11T12:00:00Z";
        let kinds = [
            EventKind::Mark,
            EventKind::Index,
            EventKind::Table,
            EventKind::Code,
            EventKind::Setting,
            EventKind::Version,
            EventKind::Restart,
            EventKind::StatsReset,
            EventKind::Statistics,
            EventKind::Throttle,
        ];
        let mark = ChangeEvent::new(EventKind::Mark, EventSource::Mark, "m", at, "deploy");
        let mut out = vec![
            mark.when(),
            mark.clone().between("2026-10-11T11:00:00Z").when(),
            mark.clone().until("2026-10-11T14:10:00Z").when(),
        ];
        let mut whys = BTreeSet::new();
        let tables = vec!["public.orders".to_string()];
        for kind in kinds {
            for status in [ChangeStatus::Regressed, ChangeStatus::Improved, ChangeStatus::New, ChangeStatus::Stopped] {
                for action in [None, Some(EventAction::Created), Some(EventAction::Dropped), Some(EventAction::Changed)]
                {
                    for (table, object) in
                        [(Some("public.orders"), None), (None, Some("dbo.p")), (None, Some("orders"))]
                    {
                        for switched in [false, true] {
                            let mut e = ChangeEvent::new(kind, EventSource::Database, "s", at, "t");
                            e.action = action;
                            e.table = table.map(str::to_string);
                            e.object = object.map(str::to_string);
                            let q = QueryChange {
                                query_id: "q".into(),
                                text: "SELECT * FROM public.orders".into(),
                                object_name: Some("dbo.p".into()),
                                status,
                                baseline: None,
                                recent: None,
                                ratio: None,
                                impact_ms: 0.0,
                                recent_share: 0.0,
                                plan_switch: switched.then(|| crate::changes::PlanSwitch {
                                    from: "a".into(),
                                    to: "b".into(),
                                    from_label: None,
                                    to_label: None,
                                    at: None,
                                    what: None,
                                }),
                                same_plan: false,
                                headline: String::new(),
                                reason: None,
                                context: vec![],
                            };
                            if let Some((_, l)) = link(&e, &q, &tables, None, (0.0, f64::MAX)) {
                                whys.insert(format!("{} ({})", l.why, l.strong));
                            }
                        }
                    }
                }
            }
        }
        out.extend(whys);
        let event = |kind: EventKind, title: &str| ChangeEvent::new(kind, EventSource::Database, title, at, title);
        for kind in kinds {
            out.push(around_then(&[event(kind, "deploy v1.4.2")]).unwrap_or_default());
            out.push(around_then(&[event(kind, "a"), event(kind, "b")]).unwrap_or_default());
        }
        let long = "a mark whose title goes on and on well past the sixty characters a summary quotes";
        out.push(around_then(&[event(EventKind::Mark, long)]).unwrap_or_default());
        out.push(around_then(&kinds.map(|k| event(k, "x"))).unwrap_or_default());
        out.push(around_then(&[event(EventKind::Index, "x"), event(EventKind::Restart, "y")]).unwrap_or_default());
        let mut c = changes(vec![query(
            "orders",
            "SELECT * FROM public.orders o WHERE o.status = $1",
            Some(stats(100.0, 2.0)),
            Some(stats(100.0, 9.0)),
        )]);
        {
            let owner = crate::test_support::engine(&roster, &c.engine);
            crate::events::correlate_in(&mut c, vec![dropped("public.orders", "2026-10-11T12:00:00Z")], owner).unwrap()
        };
        out.push(c.queries[0].headline.clone());
        out.push(c.summary.clone());
        let got = out.join("\n");
        assert_eq!(
            got,
            r#"at Sun 12:00 UTC
between the Sun 11:00 UTC and 12:00 UTC scans
from Sun 12:00 UTC to 14:10 UTC
a new version can plan queries differently (true)
a trigger on public.orders runs with this query (true)
after a restart caches are cold and plans compile again (false)
it's this query's procedure or function (true)
marked on the timeline (true)
queries that start or stop usually ship with a deploy (true)
settings apply to every query (false)
statistics on public.orders feed this query's plan, which changed (true)
the cloud held the server back while this query ran slower (true)
this query reads orders (true)
this query uses public.orders (false)
this query uses public.orders (true)
a mark ("deploy v1.4.2")
2 marks
an index change
2 index changes
a table change
2 table changes
a procedure or view change
2 procedure or view changes
a setting change
2 setting changes
an upgrade
2 upgrades
a restart
2 restarts
a statistics reset
2 statistics resets
a statistics update
2 statistics updates
cloud throttling
2 throttling episodes
a mark ("a mark whose title goes on and on well past the sixty chara…")
a mark ("x"), an index change, a table change, a procedure or view change, a setting change, an upgrade, a restart, a statistics reset, a statistics update and cloud throttling
an index change and a restart
Got 4.5× slower (2.0 ms → 9.0 ms per run). Around then: Index ix was dropped from public.orders between the Sun 11:00 UTC and 12:00 UTC scans (this query uses public.orders).
Database time per hour rose 4.5×: 50 ms → 225 ms. 1 query got slower. Around then: an index change."#
        );
    }

    #[test]
    fn events_after_the_change_dont_explain_it() {
        let roster = culprit_portable_roster::builtin_roster();
        let mut q = query("q", "SELECT * FROM orders", Some(stats(100.0, 2.0)), Some(stats(100.0, 9.0)));
        q.plans = vec![
            PlanPeriods { id: "a".into(), baseline: Some(stats(100.0, 2.0)), ..Default::default() },
            PlanPeriods {
                id: "b".into(),
                recent: Some(stats(100.0, 9.0)),
                first_recent: Some("2026-10-11T12:30:00Z".into()),
                ..Default::default()
            },
        ];
        let mut c = changes(vec![q]);
        {
            let owner = crate::test_support::engine(&roster, &c.engine);
            crate::events::correlate_in(
                &mut c,
                vec![ChangeEvent::new(EventKind::Mark, EventSource::Mark, "late", "2026-10-11T15:00:00Z", "rollback")],
                owner,
            )
            .unwrap()
        };
        assert!(c.queries[0].context.is_empty(), "the plan changed at 12:30, before the mark");
        assert_eq!(c.events.len(), 1, "it is still listed for the period");
    }

    #[test]
    fn imported_native_events_are_visible_but_cannot_establish_query_cause_by_overlap_or_object_name() {
        let roster = culprit_portable_roster::builtin_roster();
        let mut changes =
            changes(vec![query("q", "SELECT * FROM orders", Some(stats(100.0, 2.0)), Some(stats(100.0, 9.0)))]);
        let mut imported = ChangeEvent::new(
            EventKind::NativeEvent,
            EventSource::ImportedArtifact,
            "artifact:0",
            "2026-10-11T11:55:00Z",
            crate::message!("native_logs.mssql.attention.title"),
        );
        imported.table = Some("orders".into());
        assert!(link(&imported, &changes.queries[0], &["orders".into()], None, (0.0, f64::MAX)).is_none());
        let mut forged_kind = imported.clone();
        forged_kind.kind = EventKind::Table;
        assert!(link(&forged_kind, &changes.queries[0], &["orders".into()], None, (0.0, f64::MAX)).is_none());
        {
            let owner = crate::test_support::engine(&roster, &changes.engine);
            crate::events::correlate_in(&mut changes, vec![imported.clone()], owner).unwrap()
        };
        assert!(changes.queries[0].context.is_empty());
        assert_eq!(changes.events, [imported]);
    }

    #[test]
    fn new_queries_line_up_with_deploys_and_procedures_with_their_queries() {
        let roster = culprit_portable_roster::builtin_roster();
        let mut proc = query("proc", "EXEC dbo.GetOrders @id", Some(stats(100.0, 2.0)), Some(stats(100.0, 9.0)));
        proc.object_name = Some("dbo.GetOrders".into());
        let mut c = changes(vec![query("new", "SELECT * FROM invoices", None, Some(stats(400.0, 3.0))), proc]);
        let events = vec![
            ChangeEvent::new(EventKind::Mark, EventSource::Mark, "deploy", "2026-10-11T11:50:00Z", "deploy v1.4.2"),
            ChangeEvent::new(
                EventKind::Code,
                EventSource::Database,
                "dbo.getorders",
                "2026-10-11T11:55:00Z",
                "Procedure dbo.GetOrders was altered",
            )
            .object("dbo.GetOrders")
            .action(EventAction::Changed),
        ];
        {
            let owner = crate::test_support::engine(&roster, &c.engine);
            crate::events::correlate_in(&mut c, events, owner).unwrap()
        };
        let new = c.queries.iter().find(|q| q.query_id == "new").unwrap();
        assert_eq!(new.context[0].event, "mark:deploy:2026-10-11T11:50:00Z");
        let proc = c.queries.iter().find(|q| q.query_id == "proc").unwrap();
        assert!(proc.context[0].why.contains("procedure"), "{:?}", proc.context);
        assert!(c.summary.contains("a mark (\"deploy v1.4.2\") and a procedure or view change"), "{}", c.summary);
    }
}

#[cfg(test)]
mod saved_text;

#[cfg(test)]
mod job_execution_tests;
