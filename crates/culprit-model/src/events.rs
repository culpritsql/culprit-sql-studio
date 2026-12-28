//! Timeline event classification, links, correlation, and formatting helpers.

mod record;
mod table;
pub use record::{ChangeEvent, in_range, in_utc_range, reconcile_records};
pub use table::{EventTable, lost_catalog_visibility, qualified_subject};

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::changes::{ChangeStatus, QueryChange, epoch, short_time};
use crate::dialect::GrammarProfile;
use crate::i18n::{LocalizedText, Message, ReportText, recipe};
use crate::{format, message, t};

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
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
    /// A list that a scan didn't see in full, so changes to it can be missing here.
    NotCompared,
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
            EventKind::NotCompared => "not-compared",
        }
    }
}

/// Where the event's time comes from, which says how exact it is.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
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
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum EventAction {
    Created,
    Dropped,
    Changed,
}

/// An event that may explain a query's change, and why.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct EventLink {
    /// The event's id in `Changes::events`.
    pub event: String,
    /// How it relates to this query, without a time: "this query reads public.orders", "it's this query's procedure".
    #[ts(as = "String")]
    pub why: ReportText,
    /// Touches this query directly (its table, its procedure) or lines up with what happened to it; otherwise it only
    /// happened around the same time.
    pub strong: bool,
}

/// "14:05 UTC".
pub fn clock(iso: &str) -> String {
    crate::parse_utc_instant(iso)
        .map(|t| t!("core.events.clock", time = format::moment(&t.format("%H:%M").to_string())))
        .unwrap_or_else(|_| iso.to_string())
}

/// Table names compare by their last part, case-insensitively: `orders`, `public.orders` and `shop.orders` all match.
pub fn same_table(a: &str, b: &str) -> bool {
    let leaf = |t: &str| t.rsplit('.').next().unwrap_or(t).trim_matches(['"', '`', '[', ']']).to_ascii_lowercase();
    leaf(a) == leaf(b)
}

pub fn leaf(name: &str) -> &str {
    name.rsplit('.').next().unwrap_or(name)
}

pub fn clip(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    format!("{}…", text.chars().take(max - 1).collect::<String>())
}

/// "at Tue 14:05 UTC", "between the Tue 13:00 and 14:00 UTC scans", "from Tue 14:02 to 15:10 UTC". Agents and the
/// CLI read UTC; the app formats the same fields in local time.
pub fn event_when(after: Option<&str>, until: Option<&str>, at: &str) -> String {
    match (after, until) {
        (Some(after), _) => t!("core.events.when.between_scans", from = short_time(after), to = clock(at)),
        (None, Some(until)) => t!("core.events.when.from_to", from = short_time(at), to = clock(until)),
        (None, None) => t!("core.events.when.at", time = short_time(at)),
    }
}

/// Read-only view of a timeline event for portable query correlation and summary wording.
pub trait TimelineEvent {
    fn id(&self) -> &str;
    fn kind(&self) -> EventKind;
    fn source(&self) -> EventSource;
    fn action(&self) -> Option<EventAction>;
    fn at(&self) -> &str;
    fn after(&self) -> Option<&str>;
    fn until(&self) -> Option<&str>;
    fn title(&self) -> &LocalizedText;
    fn table(&self) -> Option<&EventTable>;
    fn object(&self) -> Option<&str>;
    fn minor(&self) -> bool;

    fn start(&self) -> f64 {
        self.after().and_then(epoch).or_else(|| epoch(self.at())).unwrap_or(0.0)
    }

    fn end(&self) -> f64 {
        self.until().and_then(epoch).or_else(|| epoch(self.at())).unwrap_or(0.0)
    }

    fn when(&self) -> String {
        event_when(self.after(), self.until(), self.at())
    }
}

/// Correlate reconciled timeline events with query changes using the source's grammar.
pub fn correlate_events_for_grammar<E: TimelineEvent>(
    recent_start: &str,
    recent_end: &str,
    queries: &mut [QueryChange],
    summary: &mut ReportText,
    events: Vec<E>,
    grammar: &GrammarProfile,
) -> Vec<E> {
    let (Some(r0), Some(r1)) = (epoch(recent_start), epoch(recent_end)) else {
        return Vec::new();
    };
    let mut used = BTreeSet::new();
    for q in queries.iter_mut() {
        if !matches!(
            q.status,
            ChangeStatus::Regressed | ChangeStatus::Improved | ChangeStatus::New | ChangeStatus::Stopped
        ) {
            continue;
        }
        let tables = EventTable::mentioned_in(&q.text, grammar);
        // When the query changed, if anything says so exactly: the moment its new plan first ran.
        let exact = q.plan_switch.as_ref().and_then(|s| s.at.as_deref()).and_then(epoch);
        let mut links: Vec<(f64, &E, EventLink)> = events
            .iter()
            .filter_map(|e| link(e, q, &tables, exact, (r0, r1)).map(|(score, l)| (score, e, l)))
            .collect();
        links.sort_by(|a, b| b.0.total_cmp(&a.0));
        links.truncate(3);
        if let Some((_, e, l)) = links.first().filter(|(_, _, l)| l.strong) {
            let title = e.title();
            let words = |event: String| {
                t!("core.events.around_then.query", event = event, when = e.when(), why = l.why.message().render())
            };
            // An event is a name in other sentences. A title that Culprit didn't write can hold anything.
            let around = match title.source() {
                Some(_) => recipe(|| words(title.message().render())),
                None => Message::Text { text: words(title.text().to_owned()) },
            };
            q.headline = Message::append_paragraph(q.headline.message(), around).into();
        }
        for (_, e, _) in &links {
            used.insert(e.id().to_string());
        }
        q.context = links.into_iter().map(|(_, _, l)| l).collect();
    }
    let events: Vec<E> = events.into_iter().filter(|e| !e.minor() || used.contains(e.id())).collect();
    if around_then(&events).is_some() {
        let words = || around_then(&events).unwrap_or_default();
        let around = recipe(|| t!("core.events.around_then.summary", events = words()));
        *summary = Message::append_paragraph(summary.message(), around).into();
    }
    events
}

/// How likely `e` explains `q`'s change (0–1, before timing), and why. `None` when it doesn't concern the query.
pub fn link<E: TimelineEvent>(
    e: &E,
    q: &QueryChange,
    tables: &[EventTable],
    exact: Option<f64>,
    recent: (f64, f64),
) -> Option<(f64, EventLink)> {
    if e.source() == EventSource::ImportedArtifact {
        return None;
    }
    use ChangeStatus::{Improved, New, Regressed, Stopped};
    let touched =
        e.table().filter(|table| tables.iter().any(|query| table.referenced_by(query))).map(EventTable::qualified);
    let touched = touched.as_deref();
    let own_object = e.object().zip(q.object_name.as_deref()).is_some_and(|(a, b)| same_table(a, b));
    let reads = |table: &str| message!("core.events.why.uses", table = table);
    let (score, why, strong) = match (e.kind(), q.status) {
        (EventKind::Index, status) => {
            let table = touched?;
            let score = match (e.action(), status) {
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
            let score = match (e.action(), status) {
                (Some(EventAction::Created), New) => 0.9,
                (Some(EventAction::Created), _) => 0.5,
                (Some(EventAction::Dropped), Stopped) => 0.9,
                (_, Regressed | Improved) => 0.9,
                _ => 0.6,
            };
            (score, reads(table), score >= 0.7)
        }
        (EventKind::Code, _) if own_object => (0.95, message!("core.events.why.own_procedure"), true),
        (EventKind::Code, _) => match touched {
            // A trigger runs with every write to its table.
            Some(table) => (0.7, message!("core.events.why.trigger", table = table), true),
            None => {
                let object = e.object().filter(|o| tables.iter().any(|t| t.name.eq_ignore_ascii_case(leaf(o))))?;
                (0.8, message!("core.events.why.reads", object = leaf(object)), true)
            }
        },
        // Fresh statistics are the usual reason a plan changes; without a plan change they rarely matter.
        (EventKind::Statistics, Regressed | Improved) if q.plan_switch.is_some() => {
            let table = touched?;
            (0.85, message!("core.events.why.statistics", table = table), true)
        }
        (EventKind::Statistics, _) => return None,
        (EventKind::Mark, New | Stopped) => (0.8, message!("core.events.why.deploy"), true),
        (EventKind::Mark, _) => (0.6, message!("core.events.why.marked"), true),
        (EventKind::JobExecution, Regressed | Improved) => (0.2, message!("core.events.why.job_execution"), false),
        (EventKind::Setting, Regressed | Improved) => (0.5, message!("core.events.why.setting"), false),
        (EventKind::Version, Regressed | Improved) => (0.6, message!("core.events.why.version"), true),
        (EventKind::Restart, Regressed) => (0.4, message!("core.events.why.restart"), false),
        // Throttling slows queries without changing their plans; it has to overlap the recent period to matter.
        (EventKind::Throttle, Regressed) if q.plan_switch.is_none() => {
            if e.end() < recent.0 || e.start() > recent.1 {
                return None;
            }
            (0.75, message!("core.events.why.throttle"), true)
        }
        _ => return None,
    };
    let why = ReportText::from(why);
    if e.kind() == EventKind::Throttle {
        return Some((score, EventLink { event: e.id().to_string(), why, strong }));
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
    Some((score * timing, EventLink { event: e.id().to_string(), why, strong }))
}

/// "1 mark (\"deploy v1.4.2\"), 2 index changes and a restart".
pub fn around_then<E: TimelineEvent>(events: &[E]) -> Option<String> {
    // How many of a kind, as its message says them: "an index change", "2 index changes".
    let count_of = |kind: EventKind| events.iter().filter(|e| e.kind() == kind).count();
    let marks: Vec<&E> = events.iter().filter(|e| e.kind() == EventKind::Mark).collect();
    let mut parts: Vec<String> = Vec::new();
    match marks.as_slice() {
        [] => {}
        [one] => parts.push(t!("core.events.around.mark", title = format::name(&clip(one.title().text(), 60)))),
        many => {
            parts.push(t!("core.events.around.marks", n = many.len(), count = format::digits(many.len().to_string())))
        }
    }
    let mut push = |kind: EventKind, render: fn(usize, String) -> String| {
        let n = count_of(kind);
        if n > 0 {
            parts.push(render(n, n.to_string()));
        }
    };
    push(EventKind::Index, |n, count| t!("core.events.around.index", n = n, count = count));
    push(EventKind::Table, |n, count| t!("core.events.around.table", n = n, count = count));
    push(EventKind::Code, |n, count| t!("core.events.around.code", n = n, count = count));
    push(EventKind::Setting, |n, count| t!("core.events.around.setting", n = n, count = count));
    push(EventKind::Version, |n, count| t!("core.events.around.version", n = n, count = count));
    push(EventKind::Restart, |n, count| t!("core.events.around.restart", n = n, count = count));
    push(EventKind::StatsReset, |n, count| t!("core.events.around.stats_reset", n = n, count = count));
    push(EventKind::Statistics, |n, count| t!("core.events.around.statistics", n = n, count = count));
    push(EventKind::Throttle, |n, count| t!("core.events.around.throttle", n = n, count = count));
    push(EventKind::Replication, |n, count| t!("core.events.around.replication", n = n, count = count));
    push(EventKind::JobExecution, |n, count| t!("core.events.around.job_execution", n = n, count = count));
    push(EventKind::NativeEvent, |n, count| t!("core.events.around.native_event", n = n, count = count));
    (!parts.is_empty()).then(|| format::list(&parts))
}

/// Correlate with the admitted grammar of this comparison's measured source.
pub fn correlate_in<Identity: crate::reports::jobs::NativeJobIdentity>(
    changes: &mut crate::changes::Changes<Identity>,
    events: Vec<ChangeEvent<Identity>>,
    engine: crate::Engine,
) -> crate::error::Result<()> {
    crate::engine_access::EngineAccess::admitted(engine).require_owner(&changes.engine)?;
    correlate_for_grammar(changes, events, engine.grammar());
    Ok(())
}

pub fn correlate_for_grammar<Identity: crate::reports::jobs::NativeJobIdentity>(
    changes: &mut crate::changes::Changes<Identity>,
    events: Vec<ChangeEvent<Identity>>,
    grammar: &GrammarProfile,
) {
    let (Some(b0), Some(_r0), Some(r1)) =
        (epoch(&changes.baseline.start), epoch(&changes.recent.start), epoch(&changes.recent.end))
    else {
        return;
    };
    let events = in_range(events, b0, r1);
    changes.events = correlate_events_for_grammar(
        &changes.recent.start,
        &changes.recent.end,
        &mut changes.queries,
        &mut changes.summary,
        events,
        grammar,
    );
}

#[cfg(test)]
mod ordering_tests {
    use super::{ChangeEvent, EventKind, EventSource, in_range, in_utc_range};

    #[test]
    fn a_settings_event_stays_bound_to_the_named_subject_and_the_exact_observation_pair() {
        let (after, at) = ("2026-10-12T10:00:00Z", "2026-10-12T11:00:00Z");
        let mut event = ChangeEvent::<()>::settings_change(Some("max_connections"), (after, at), "Limit changed");
        assert!(event.matches_settings_comparison(after, at));
        assert!(!event.matches_settings_comparison(at, after));
        event.object = Some("work_mem".into());
        assert!(!event.matches_settings_comparison(after, at));
        event.object = None;
        assert!(!event.matches_settings_comparison(after, at));
        let folded = ChangeEvent::<()>::settings_change(None, (after, at), "Several limits changed");
        assert!(folded.matches_settings_comparison(after, at));
    }

    fn event(time: &str) -> ChangeEvent<()> {
        ChangeEvent::new(
            EventKind::Restart,
            EventSource::Database,
            "server",
            time,
            crate::message!("engine.history.restarted"),
        )
    }

    #[test]
    fn exact_window_uses_inclusive_instant_edges_and_requires_ordered_clocks() {
        let before = "2026-03-04T10:00:00Z";
        let from = "2026-03-04T10:00:00.000000001Z";
        let until = "2026-03-04T10:00:00.000000002Z";
        let after = "2026-03-04T10:00:00.000000003Z";
        let spanning = event(before).until(after);
        let edge = event("2026-03-04T12:00:00.000000002+02:00");
        let select = |events| {
            in_utc_range(events, crate::parse_utc_instant(from).unwrap(), crate::parse_utc_instant(until).unwrap())
        };
        assert_eq!(
            select(vec![event(after), edge.clone(), event(from), spanning.clone()]),
            [spanning.clone(), event(from), edge]
        );
        assert!(
            select(vec![
                event(before),
                event(until).until(from),
                event(from).until("unknown"),
                event(from).between("unknown")
            ])
            .is_empty()
        );
        assert!(
            in_utc_range(
                vec![spanning],
                crate::parse_utc_instant(until).unwrap(),
                crate::parse_utc_instant(from).unwrap()
            )
            .is_empty()
        );
    }

    #[test]
    fn retained_history_orders_submillisecond_events_and_uses_the_start_of_an_inferred_window() {
        let first = "2026-03-04T10:00:00Z";
        let last = "2026-03-04T12:00:00.000000002+02:00";
        let inferred = event("2026-03-04T10:10:00Z").between("2026-03-04T10:00:00.000000001Z");
        let ordered = in_range(vec![event(last), inferred.clone(), event(first)], 0.0, f64::MAX);
        assert_eq!(ordered, [event(first), inferred, event(last)]);
    }
}

#[cfg(test)]
mod saved_text_tests {
    use super::{ChangeEvent, EventAction, EventKind, EventSource, EventTable};

    fn catalog_event() -> ChangeEvent<()> {
        let mut event = ChangeEvent::new(
            EventKind::Restart,
            EventSource::Database,
            "DbO.Items",
            "2026-11-21T10:00:00Z",
            crate::message!("engine.history.restarted"),
        )
        .detail(crate::message!("engine.history.restart_detail"))
        .action(EventAction::Changed)
        .table(EventTable::new("DbO", "Items"))
        .object("native-instance")
        .between("2026-11-21T09:59:00Z")
        .until("2026-11-21T10:00:01Z")
        .minor();
        event.by = Some("recorded-owner".into());
        event
    }

    #[test]
    #[cfg(feature = "locales")]
    fn saved_event_serde_preserves_cached_words_until_explicit_reading_without_changing_native_evidence() {
        let original = crate::i18n::scope("en", catalog_event);
        assert_eq!(original.id, "restart:dbo.items:2026-11-21T10:00:00Z");
        assert_eq!(original.title.text(), "The server restarted");
        let bytes = serde_json::to_vec(&original).unwrap();
        let mut french: ChangeEvent<()> = crate::i18n::scope("fr", || serde_json::from_slice(&bytes).unwrap());
        assert_eq!(french, original);
        assert_eq!(serde_json::to_vec(&french).unwrap(), bytes);
        crate::i18n::scope("fr", || french.refresh_language());
        assert_ne!(french.title.text(), original.title.text());
        assert_eq!(french.title.source(), original.title.source());
        assert_eq!(french.detail.as_ref().unwrap().source(), original.detail.as_ref().unwrap().source());
        french.title = original.title.clone();
        french.detail = original.detail.clone();
        assert_eq!(french, original, "rendering cannot change event identity or native fields");
    }

    #[test]
    fn key_shaped_raw_event_words_are_neither_translated_nor_discarded_by_storage() {
        let event = ChangeEvent::<()>::new(
            EventKind::Mark,
            EventSource::Mark,
            "native-mark",
            "2026-11-21T10:00:00Z",
            "engine.history.restarted",
        )
        .detail("native <value> \"quoted\" unchanged");
        assert!(event.title.source().is_none());
        assert!(event.detail.as_ref().unwrap().source().is_none());
        let mut replayed: ChangeEvent<()> = serde_json::from_slice(&serde_json::to_vec(&event).unwrap()).unwrap();
        crate::i18n::scope("de", || replayed.refresh_language());
        replayed.clear_rendered_text();
        assert_eq!(replayed, event);
    }

    #[test]
    #[cfg(feature = "locales")]
    fn clearing_cached_event_words_retains_each_source_and_an_atomic_raw_replacement_removes_it() {
        let original = crate::i18n::scope("en", catalog_event);
        let mut cleared = original.clone();
        cleared.clear_rendered_text();
        assert_eq!(cleared.title.text(), "");
        assert_eq!(cleared.detail.as_ref().unwrap().text(), "");
        assert_eq!(cleared.title.source(), original.title.source());
        assert_eq!(cleared.detail.as_ref().unwrap().source(), original.detail.as_ref().unwrap().source());
        let bytes = serde_json::to_vec(&cleared).unwrap();
        let mut restored: ChangeEvent<()> = crate::i18n::scope("fr", || serde_json::from_slice(&bytes).unwrap());
        assert_eq!(restored, cleared);
        crate::i18n::scope("en", || restored.refresh_language());
        assert_eq!(restored, original);
        restored.title.set("raw title".into());
        restored = restored.detail("raw detail");
        crate::i18n::scope("es", || restored.refresh_language());
        assert_eq!(restored.title.text(), "raw title");
        assert!(restored.title.source().is_none());
        assert_eq!(restored.detail.as_ref().unwrap().text(), "raw detail");
        assert!(restored.detail.as_ref().unwrap().source().is_none());
    }

    #[test]
    fn event_deserialization_rejects_stale_independent_message_fields_and_flat_saved_words() {
        let original = serde_json::to_value(catalog_event()).unwrap();
        for field in ["title_message", "detail_message"] {
            let mut stale = original.clone();
            stale[field] = serde_json::Value::Null;
            assert!(serde_json::from_value::<ChangeEvent<()>>(stale).is_err(), "{field}");
        }
        let mut stale = original;
        stale["title"] = "The server restarted".into();
        assert!(serde_json::from_value::<ChangeEvent<()>>(stale).is_err());
    }
}
