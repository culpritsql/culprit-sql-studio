//! Portable scan-to-scan change timeline diffing and reconciliation with database-recorded events.

use std::collections::{BTreeMap, BTreeSet};

use culprit_check_kit::index_definition::{
    IndexDefinition, IndexDefinitionMatch, RedactedFilterComparison, compare_index_definition,
};
use culprit_model::{
    Profile, SourceOutcome, SourceState,
    catalog::{ColumnInfo, ConstraintIssue, ForeignKey, Setting, StatisticsInfo},
    dialect::GrammarProfile,
    events::{EventAction, EventKind, EventSource},
    i18n::Message,
    message,
    period::epoch,
    sql,
};

use culprit_model::reports::drift::server_label;

/// Clocks drift by a second or two between readings of the same start time.
pub const SAME_TIME: f64 = 120.0;
/// Subject of the events that say usage counters started over.
pub const USAGE: &str = "index usage";
/// Default timeline lookback window in days when no prior scan exists.
pub const HISTORY_DAYS: f64 = 30.0;

/// Optimizer statistics updates kept per scan (tables the heaviest queries use, most recent first).
const MAX_STATISTICS: usize = 200;
/// Setting changes in one scan beyond this are folded into one event.
const MAX_SETTINGS: usize = 12;

/// Portable representation of a scan-derived change event before Core wraps it in `ChangeEvent`.
#[derive(Clone, Debug)]
pub struct HistoryEvent {
    pub id: String,
    pub kind: EventKind,
    pub source: EventSource,
    pub action: Option<EventAction>,
    pub at: String,
    pub after: Option<String>,
    pub title: Message,
    pub detail: Option<Message>,
    pub table: Option<String>,
    pub object: Option<String>,
    pub minor: bool,
}

impl HistoryEvent {
    fn new(kind: EventKind, source: EventSource, subject: &str, at: &str, title: Message) -> Self {
        Self {
            id: format!("{}:{}:{at}", kind.slug(), subject.to_ascii_lowercase()),
            kind,
            source,
            action: None,
            at: at.to_string(),
            after: None,
            title,
            detail: None,
            table: None,
            object: None,
            minor: false,
        }
    }

    fn action(mut self, action: EventAction) -> Self {
        self.action = Some(action);
        self
    }

    fn table(mut self, table: String) -> Self {
        self.table = Some(table);
        self
    }

    fn object(mut self, object: String) -> Self {
        self.object = Some(object);
        self
    }

    fn detail(mut self, detail: Message) -> Self {
        self.detail = Some(detail);
        self
    }

    fn minor(mut self) -> Self {
        self.minor = true;
        self
    }

    fn between(mut self, after: &str) -> Self {
        self.after = Some(after.to_string());
        self
    }

    fn start(&self) -> f64 {
        self.after.as_deref().and_then(epoch).or_else(|| epoch(&self.at)).unwrap_or(0.0)
    }

    fn end(&self) -> f64 {
        epoch(&self.at).unwrap_or(0.0)
    }
}

/// Summary of an already-recorded database/job event used to reconcile scan-derived events.
pub struct RecordedEventView<'a> {
    pub kind: EventKind,
    pub action: Option<EventAction>,
    pub at: &'a str,
    pub start: f64,
    pub end: f64,
    pub table: Option<&'a str>,
    pub object: Option<&'a str>,
}

pub struct HistoryTable<'a> {
    pub schema: &'a str,
    pub name: &'a str,
    pub seq_scans: Option<f64>,
    pub index_scans: Option<f64>,
    pub inserts: Option<f64>,
    pub updates: Option<f64>,
    pub deletes: Option<f64>,
    pub last_analyze: Option<&'a str>,
    pub triggers: Vec<(&'a str, &'a str)>,
}

impl HistoryTable<'_> {
    fn qualified(&self) -> String {
        format!("{}.{}", self.schema, self.name)
    }
}

pub struct HistoryIndex<'a> {
    pub schema: &'a str,
    pub table: &'a str,
    pub name: &'a str,
    pub kind: &'a str,
    pub columns: &'a [String],
    pub opclasses: Option<&'a [String]>,
    pub include: &'a [String],
    pub filter: Option<&'a str>,
    pub has_filter_facts: bool,
    pub is_unique: bool,
    pub is_primary_key: bool,
    pub is_disabled: bool,
    pub definition: Option<&'a str>,
    pub reads: Option<f64>,
    pub writes: Option<f64>,
    pub seeks: Option<f64>,
    pub scans: Option<f64>,
    pub lookups: Option<f64>,
}

impl<'a> HistoryIndex<'a> {
    fn qualified_table(&self) -> String {
        format!("{}.{}", self.schema, self.table)
    }

    fn as_definition(&self) -> IndexDefinition<'a> {
        IndexDefinition {
            schema: self.schema,
            table: self.table,
            kind: self.kind,
            is_unique: self.is_unique,
            is_primary_key: self.is_primary_key,
            is_disabled: self.is_disabled,
            columns: self.columns,
            opclasses: self.opclasses,
            filter: self.filter,
            has_filter_facts: self.has_filter_facts,
            include: self.include,
        }
    }
}

pub struct HistoryQuery<'a> {
    pub text: &'a str,
    pub total_time_ms: f64,
}

pub struct HistoryWorkload<'a> {
    pub windowed: bool,
    pub window_start: Option<&'a str>,
    pub source: &'a str,
    pub source_message: Message,
    pub queries: Vec<HistoryQuery<'a>>,
}

pub struct HistorySnapshot<'a> {
    pub taken_at: &'a str,
    pub product: &'a str,
    pub version: &'a str,
    pub started_at: Option<&'a str>,
    pub has_index_usage: bool,
    pub uptime_hours: Option<f64>,
    pub sources: &'a [SourceOutcome],
    pub tables: &'a [HistoryTable<'a>],
    pub columns: &'a [ColumnInfo],
    pub indexes: &'a [HistoryIndex<'a>],
    pub foreign_keys: &'a [ForeignKey],
    pub constraints: &'a [ConstraintIssue],
    pub settings: &'a [Setting],
    pub statistics: &'a [StatisticsInfo],
    pub workload: Option<HistoryWorkload<'a>>,
}

impl HistorySnapshot<'_> {
    fn setting(&self, name: &str) -> Option<&Setting> {
        self.settings.iter().find(|s| s.name.eq_ignore_ascii_case(name))
    }

    fn table(&self, schema: &str, name: &str) -> Option<&HistoryTable<'_>> {
        self.tables.iter().find(|t| t.schema.eq_ignore_ascii_case(schema) && t.name.eq_ignore_ascii_case(name))
    }

    fn source_outcome(&self, name: &str) -> Option<&SourceOutcome> {
        self.sources.iter().find(|s| s.source == name)
    }
}

pub struct HistoryDiffInput<'a> {
    pub previous: Option<&'a HistorySnapshot<'a>>,
    pub current: &'a HistorySnapshot<'a>,
    pub same_database: bool,
    pub profile: &'a Profile,
    pub grammar: &'a dyn Fn() -> &'static GrammarProfile,
    /// Measurement settings excluded from configuration diffs, supplied by the engine policy.
    pub non_config_settings: &'a [&'a str],
    pub foreign_key_sources: &'a [&'a str],
    pub constraint_sources: &'a [&'a str],
    /// Engine-native sharding comparison for two indexes `(previous_index_pos, current_index_pos)`.
    pub compare_sharding: &'a dyn Fn(usize, usize) -> IndexDefinitionMatch,
}

/// Result of reconciling scan-derived events against recorded database/job events.
pub struct DiffPlan {
    pub scan_events: Vec<HistoryEvent>,
    /// Indices into the caller's `recorded` slice that should be retained alongside `scan_events`.
    pub kept_recorded: Vec<usize>,
}

pub fn diff(input: HistoryDiffInput<'_>, recorded: &[RecordedEventView<'_>]) -> DiffPlan {
    let current = input.current;
    let now = epoch(current.taken_at).unwrap_or(0.0);
    let previous = input.previous.filter(|p| input.same_database && epoch(p.taken_at).is_some_and(|t| t < now));
    let since = previous.and_then(|p| epoch(p.taken_at)).unwrap_or(now - HISTORY_DAYS * 86_400.0);
    let mut out = Vec::new();
    if let Some(p) = previous {
        let at = (p.taken_at, current.taken_at);
        schema(
            p,
            current,
            at,
            &mut out,
            input.profile.grammar(),
            input.foreign_key_sources,
            input.constraint_sources,
            input.compare_sharding,
        );
        settings(p, current, at, input.non_config_settings, &mut out);
        version(p, current, at, &mut out);
        usage_reset(p, current, at, &mut out);
    }
    restart(previous, current, since, &mut out);
    stats_reset(previous, current, since, &mut out, input.profile);
    statistics(previous, current, since, &mut out, input.grammar);

    // Filter recorded events to the relevant window.
    let in_window: Vec<usize> = recorded
        .iter()
        .enumerate()
        .filter(|(_, event)| {
            event.start <= now + 60.0
                && if event.kind == EventKind::JobExecution {
                    // A history row can arrive after a later scan, or record the end of an older run.
                    // Its original UTC window belongs in retained history; collection time does not date it.
                    event.end >= now - HISTORY_DAYS * 86_400.0
                } else {
                    event.start > since
                }
        })
        .map(|(idx, _)| idx)
        .collect();

    let mut explained = vec![false; in_window.len()];
    for (slot, &rec_idx) in in_window.iter().enumerate() {
        let r = &recorded[rec_idx];
        let matches: Vec<usize> = out
            .iter()
            .enumerate()
            .filter(|(_, e)| e.source == EventSource::Scans && explains(r, e))
            .map(|(j, _)| j)
            .collect();
        if matches.is_empty() {
            continue;
        }
        explained[slot] = true;
        // One reload applies every setting it changed; one table alter date only dates one change.
        if matches.len() == 1 || r.kind == EventKind::Setting {
            for j in matches {
                let e = &mut out[j];
                // Ids end with the time; keep them unique and stable under the exact one.
                e.id = format!("{}{}", e.id.strip_suffix(e.at.as_str()).unwrap_or(&e.id), r.at);
                e.at = r.at.to_string();
                e.after = None;
                e.source = EventSource::Database;
            }
        }
    }
    // A runtime SET of one setting is only news when the scans saw its global value change (sessions set them too).
    let kept_recorded = in_window
        .into_iter()
        .zip(explained)
        .filter(|&(rec_idx, done)| {
            let r = &recorded[rec_idx];
            !done && !(r.kind == EventKind::Setting && r.object.is_some())
        })
        .map(|(rec_idx, _)| rec_idx)
        .collect();
    DiffPlan { scan_events: out, kept_recorded }
}

fn explains(recorded: &RecordedEventView<'_>, e: &HistoryEvent) -> bool {
    let inside = recorded.start >= e.start() - 1.0 && recorded.start <= e.end() + 1.0;
    let same_table = recorded.table.zip(e.table.as_deref()).is_some_and(|(a, b)| a.eq_ignore_ascii_case(b));
    inside
        && match (recorded.kind, e.kind) {
            // A table create/alter timestamp moves on create and alter alike, so "changed" dates either.
            (EventKind::Table, EventKind::Table) => {
                same_table && (recorded.action == e.action || recorded.action == Some(EventAction::Changed))
            }
            // A table's alter date moves when its columns or indexes change.
            (EventKind::Table, EventKind::Index) => same_table && recorded.action == Some(EventAction::Changed),
            (EventKind::Index, EventKind::Index) => {
                same_table
                    && recorded.action == e.action
                    && recorded.object.zip(e.object.as_deref()).is_some_and(|(a, b)| a.eq_ignore_ascii_case(b))
            }
            (EventKind::Code, EventKind::Code) => {
                same_table
                    && (recorded.action == e.action || recorded.action == Some(EventAction::Changed))
                    && recorded.object.zip(e.object.as_deref()).is_some_and(|(a, b)| {
                        let a_leaf = a.rsplit('.').next().unwrap_or(a);
                        let b_leaf = b.rsplit('.').next().unwrap_or(b);
                        a_leaf.eq_ignore_ascii_case(b_leaf)
                    })
            }
            (EventKind::Setting, EventKind::Setting) => match (recorded.object, e.object.as_deref()) {
                (None, _) => true,
                (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
                _ => false,
            },
            _ => false,
        }
}

fn key(schema: &str, name: &str) -> String {
    format!("{}.{}", schema.to_ascii_lowercase(), name.to_ascii_lowercase())
}

fn scans(event: HistoryEvent, after: &str) -> HistoryEvent {
    event.between(after)
}

#[allow(clippy::too_many_arguments)]
fn schema(
    p: &HistorySnapshot<'_>,
    c: &HistorySnapshot<'_>,
    (after, at): (&str, &str),
    out: &mut Vec<HistoryEvent>,
    grammar: &GrammarProfile,
    foreign_key_sources: &[&str],
    constraint_sources: &[&str],
    compare_sharding: &dyn Fn(usize, usize) -> IndexDefinitionMatch,
) {
    if p.tables.is_empty() || c.tables.is_empty() {
        return;
    }
    let tables = |s: &HistorySnapshot<'_>| -> BTreeMap<String, String> {
        s.tables.iter().map(|t| (key(t.schema, t.name), t.qualified())).collect()
    };
    let (ta, tb) = (tables(p), tables(c));
    let gone = ta.keys().filter(|k| !tb.contains_key(*k)).count();
    if ta.len() > 20 && gone * 2 > ta.len() {
        return;
    }
    for (k, name) in &tb {
        if !ta.contains_key(k) {
            out.push(scans(
                HistoryEvent::new(
                    EventKind::Table,
                    EventSource::Scans,
                    name,
                    at,
                    message!("engine.history.table_created", table = name),
                )
                .action(EventAction::Created)
                .table(name.clone()),
                after,
            ));
        }
    }
    for (k, name) in &ta {
        if !tb.contains_key(k) {
            out.push(scans(
                HistoryEvent::new(
                    EventKind::Table,
                    EventSource::Scans,
                    name,
                    at,
                    message!("engine.history.table_dropped", table = name),
                )
                .action(EventAction::Dropped)
                .table(name.clone()),
                after,
            ));
        }
    }
    let common: BTreeMap<&String, &String> = tb.iter().filter(|(k, _)| ta.contains_key(*k)).collect();
    if !p.columns.is_empty() && !c.columns.is_empty() {
        columns(p, c, &common, (after, at), out);
    }
    if !p.indexes.is_empty() || !c.indexes.is_empty() {
        indexes(p, c, &common, (after, at), out, grammar, compare_sharding);
    }
    if !p.foreign_keys.is_empty() || !c.foreign_keys.is_empty() {
        foreign_keys(p, c, &common, (after, at), foreign_key_sources, out);
    }
    if !p.constraints.is_empty() || !c.constraints.is_empty() {
        constraints(p, c, &common, (after, at), constraint_sources, out);
    }
    triggers(p, c, &common, (after, at), out);
}

fn columns(
    p: &HistorySnapshot<'_>,
    c: &HistorySnapshot<'_>,
    common: &BTreeMap<&String, &String>,
    (after, at): (&str, &str),
    out: &mut Vec<HistoryEvent>,
) {
    let by_table = |s: &HistorySnapshot<'_>| {
        let mut map: BTreeMap<String, BTreeMap<String, (String, String, bool)>> = BTreeMap::new();
        for col in s.columns {
            map.entry(key(&col.schema, &col.table))
                .or_default()
                .insert(col.name.to_ascii_lowercase(), (col.name.clone(), col.data_type.clone(), col.nullable));
        }
        map
    };
    let (ca, cb) = (by_table(p), by_table(c));
    for (k, table) in common {
        let (Some(a), Some(b)) = (ca.get(*k), cb.get(*k)) else { continue };
        let shape = |t: &str, nullable: bool| format!("{t}{}", if nullable { "" } else { " NOT NULL" });
        let mut changes = Vec::new();
        for (name, (display, ty, nullable)) in b {
            match a.get(name) {
                None => changes.push(message!(
                    "engine.history.column.added",
                    column = display,
                    shape = shape(ty, *nullable)
                )),
                Some((_, old, old_null)) if !old.eq_ignore_ascii_case(ty) || old_null != nullable => {
                    changes.push(format!("{display} {} → {}", shape(old, *old_null), shape(ty, *nullable)).into())
                }
                Some(_) => {}
            }
        }
        for (name, (display, _, _)) in a {
            if !b.contains_key(name) {
                changes.push(message!("engine.history.column.dropped", column = display));
            }
        }
        if changes.is_empty() {
            continue;
        }
        let title = if changes.len() == 1 {
            message!("engine.history.columns.one", table = *table, change = &changes[0])
        } else {
            message!(
                "engine.history.columns.many",
                n = changes.len(),
                count = changes.len().to_string(),
                table = *table
            )
        };
        out.push(scans(
            HistoryEvent::new(EventKind::Table, EventSource::Scans, &format!("{table}.columns"), at, title)
                .action(EventAction::Changed)
                .table(table.to_string())
                .detail(Message::sequence(changes, "; ")),
            after,
        ));
    }
}

fn describe(i: &HistoryIndex<'_>) -> String {
    if let Some(definition) = i.definition.filter(|d| !d.is_empty()) {
        return definition.to_string();
    }
    let mut text = format!("({})", i.columns.join(", "));
    if !i.include.is_empty() {
        text.push_str(&format!(" INCLUDE ({})", i.include.join(", ")));
    }
    if let Some(filter) = i.filter {
        text.push_str(&format!(" WHERE {filter}"));
    }
    if i.is_unique {
        text = format!("UNIQUE {text}");
    }
    text
}

fn index_map<'a>(
    s: &'a HistorySnapshot<'a>,
    common: &BTreeMap<&String, &String>,
) -> BTreeMap<(String, String), (usize, &'a HistoryIndex<'a>)> {
    s.indexes
        .iter()
        .enumerate()
        .filter(|(_, i)| common.contains_key(&key(i.schema, i.table)))
        .map(|(pos, i)| ((key(i.schema, i.table), i.name.to_ascii_lowercase()), (pos, i)))
        .collect()
}

fn indexes(
    p: &HistorySnapshot<'_>,
    c: &HistorySnapshot<'_>,
    common: &BTreeMap<&String, &String>,
    (after, at): (&str, &str),
    out: &mut Vec<HistoryEvent>,
    grammar: &GrammarProfile,
    compare_sharding: &dyn Fn(usize, usize) -> IndexDefinitionMatch,
) {
    let (ia, ib) = (index_map(p, common), index_map(c, common));
    let compare = |(ai, a): (usize, &HistoryIndex<'_>), (bi, b): (usize, &HistoryIndex<'_>)| {
        compare_index_definition(
            grammar,
            &a.as_definition(),
            &b.as_definition(),
            compare_sharding(ai, bi),
            RedactedFilterComparison::History,
        )
    };
    let created: Vec<(usize, &HistoryIndex<'_>)> =
        ib.iter().filter(|(k, _)| !ia.contains_key(*k)).map(|(_, i)| *i).collect();
    let mut dropped: Vec<(usize, &HistoryIndex<'_>)> =
        ia.iter().filter(|(k, _)| !ib.contains_key(*k)).map(|(_, i)| *i).collect();
    let event = |i: &HistoryIndex<'_>, title: Message, action: EventAction| {
        let table = i.qualified_table();
        scans(
            HistoryEvent::new(EventKind::Index, EventSource::Scans, &format!("{table}.{}", i.name), at, title)
                .action(action)
                .table(table)
                .object(i.name.to_string()),
            after,
        )
    };
    for (bi, i) in created {
        let table = i.qualified_table();
        // The same definition under a new name: a rename, which doesn't change plans.
        if let Some(pos) = dropped.iter().position(|&(ai, d)| compare((ai, d), (bi, i)) == IndexDefinitionMatch::Same) {
            let (_, old) = dropped.remove(pos);
            out.push(
                event(
                    i,
                    message!("engine.history.index.renamed", old = old.name, table = &table, new = i.name),
                    EventAction::Changed,
                )
                .minor(),
            );
            continue;
        }
        out.push(
            event(i, message!("engine.history.index.created", index = i.name, table = &table), EventAction::Created)
                .detail(describe(i).into()),
        );
    }
    for (_, i) in dropped {
        let table = i.qualified_table();
        out.push(
            event(i, message!("engine.history.index.dropped", index = i.name, table = &table), EventAction::Dropped)
                .detail(describe(i).into()),
        );
    }
    for (k, &(bi, b)) in &ib {
        let Some(&(ai, a)) = ia.get(k) else { continue };
        let table = b.qualified_table();
        if a.is_disabled != b.is_disabled {
            let (title, action) = if b.is_disabled {
                (message!("engine.history.index.disabled", index = b.name, table = &table), EventAction::Dropped)
            } else {
                (message!("engine.history.index.enabled", index = b.name, table = &table), EventAction::Created)
            };
            out.push(event(b, title, action));
        } else if compare((ai, a), (bi, b)) == IndexDefinitionMatch::Different {
            let title = message!("engine.history.index.redefined", index = b.name, table = &table);
            out.push(event(b, title, EventAction::Changed).detail(format!("{} → {}", describe(a), describe(b)).into()));
        }
    }
}

fn source_recorded(s: &HistorySnapshot<'_>, names: &[&str]) -> bool {
    names.iter().any(|name| {
        s.source_outcome(name).is_some_and(|o| matches!(o.state, SourceState::Collected | SourceState::Empty))
    })
}

fn describe_fk(fk: &ForeignKey) -> String {
    let mut text = format!(
        "({}) REFERENCES {}.{}({})",
        fk.columns.join(", "),
        fk.ref_schema,
        fk.ref_table,
        fk.ref_columns.join(", ")
    );
    if let Some(rule) = fk.delete_rule.as_deref().filter(|r| !r.is_empty()) {
        text.push_str(&format!(" ON DELETE {}", rule.to_ascii_uppercase()));
    }
    text
}

fn fk_map<'a>(
    s: &'a HistorySnapshot<'a>,
    common: &BTreeMap<&String, &String>,
) -> BTreeMap<(String, String, String, String), &'a ForeignKey> {
    s.foreign_keys
        .iter()
        .filter(|fk| common.contains_key(&key(&fk.schema, &fk.table)))
        .map(|fk| {
            (
                (
                    key(&fk.schema, &fk.table),
                    fk.columns.join(",").to_ascii_lowercase(),
                    key(&fk.ref_schema, &fk.ref_table),
                    fk.ref_columns.join(",").to_ascii_lowercase(),
                ),
                fk,
            )
        })
        .collect()
}

fn foreign_keys(
    p: &HistorySnapshot<'_>,
    c: &HistorySnapshot<'_>,
    common: &BTreeMap<&String, &String>,
    (after, at): (&str, &str),
    sources: &[&str],
    out: &mut Vec<HistoryEvent>,
) {
    if (p.foreign_keys.is_empty() && !source_recorded(p, sources))
        || (c.foreign_keys.is_empty() && !source_recorded(c, sources))
    {
        return;
    }
    let (fa, fb) = (fk_map(p, common), fk_map(c, common));
    let event = |fk: &ForeignKey, title: Message, action: EventAction| {
        let table = format!("{}.{}", fk.schema, fk.table);
        scans(
            HistoryEvent::new(EventKind::Table, EventSource::Scans, &format!("{table}.{}", fk.name), at, title)
                .action(action)
                .table(table)
                .object(fk.name.clone()),
            after,
        )
    };
    for (k, b) in &fb {
        let table = format!("{}.{}", b.schema, b.table);
        match fa.get(k) {
            None => {
                out.push(
                    event(b, message!("engine.history.fk.added", name = &b.name, table = &table), EventAction::Created)
                        .detail(describe_fk(b).into()),
                );
            }
            Some(a) => {
                if let (Some(ra), Some(rb)) = (a.delete_rule.as_deref(), b.delete_rule.as_deref())
                    && !ra.eq_ignore_ascii_case(rb)
                {
                    out.push(
                        event(
                            b,
                            message!("engine.history.fk.delete_rule", name = &b.name, table = &table),
                            EventAction::Changed,
                        )
                        .detail(
                            format!("ON DELETE {} → ON DELETE {}", ra.to_ascii_uppercase(), rb.to_ascii_uppercase())
                                .into(),
                        ),
                    );
                }
            }
        }
    }
    for (k, a) in &fa {
        if !fb.contains_key(k) {
            let table = format!("{}.{}", a.schema, a.table);
            out.push(
                event(a, message!("engine.history.fk.dropped", name = &a.name, table = &table), EventAction::Dropped)
                    .detail(describe_fk(a).into()),
            );
        }
    }
}

fn con_map<'a>(
    s: &'a HistorySnapshot<'a>,
    common: &BTreeMap<&String, &String>,
) -> BTreeMap<(String, String), &'a ConstraintIssue> {
    s.constraints
        .iter()
        .filter(|con| common.contains_key(&key(&con.schema, &con.table)))
        .map(|con| ((key(&con.schema, &con.table), con.name.to_ascii_lowercase()), con))
        .collect()
}

fn constraints(
    p: &HistorySnapshot<'_>,
    c: &HistorySnapshot<'_>,
    common: &BTreeMap<&String, &String>,
    (after, at): (&str, &str),
    sources: &[&str],
    out: &mut Vec<HistoryEvent>,
) {
    if (p.constraints.is_empty() && !source_recorded(p, sources))
        || (c.constraints.is_empty() && !source_recorded(c, sources))
    {
        return;
    }
    let (ca, cb) = (con_map(p, common), con_map(c, common));
    let state = |con: &ConstraintIssue| {
        if con.disabled {
            message!("engine.history.constraint.state.disabled")
        } else {
            message!("engine.history.constraint.state.untrusted")
        }
    };
    let event = |con: &ConstraintIssue, title: Message, action: EventAction| {
        let table = format!("{}.{}", con.schema, con.table);
        scans(
            HistoryEvent::new(EventKind::Table, EventSource::Scans, &format!("{table}.{}", con.name), at, title)
                .action(action)
                .table(table)
                .object(con.name.clone()),
            after,
        )
    };
    for (k, b) in &cb {
        let table = format!("{}.{}", b.schema, b.table);
        match ca.get(k) {
            None => {
                let title = if b.disabled {
                    message!("engine.history.constraint.is_disabled", name = &b.name, table = &table)
                } else {
                    message!("engine.history.constraint.is_untrusted", name = &b.name, table = &table)
                };
                out.push(
                    event(b, title, EventAction::Changed).detail(format!("{:?}", b.kind).to_ascii_uppercase().into()),
                );
            }
            Some(a) if a.disabled != b.disabled => {
                out.push(
                    event(
                        b,
                        message!("engine.history.constraint.changed", name = &b.name, table = &table),
                        EventAction::Changed,
                    )
                    .detail(message!(
                        "engine.history.before_after",
                        before = state(a),
                        after = state(b)
                    )),
                );
            }
            Some(_) => {}
        }
    }
    for (k, a) in &ca {
        if !cb.contains_key(k) {
            let table = format!("{}.{}", a.schema, a.table);
            let was = if a.disabled {
                message!("engine.history.constraint.was_disabled")
            } else {
                message!("engine.history.constraint.was_untrusted")
            };
            out.push(
                event(
                    a,
                    message!("engine.history.constraint.gone", name = &a.name, table = &table),
                    EventAction::Changed,
                )
                .detail(was),
            );
        }
    }
}

fn describe_trigger_events(events: &str) -> String {
    if events.is_empty() || !events.bytes().all(|b| matches!(b.to_ascii_uppercase(), b'I' | b'U' | b'D')) {
        return events.to_string();
    }
    let parts: Vec<&'static str> = events
        .bytes()
        .map(|b| match b.to_ascii_uppercase() {
            b'I' => "INSERT",
            b'U' => "UPDATE",
            b'D' => "DELETE",
            _ => unreachable!("guarded to ASCII I, U, D"),
        })
        .collect();
    parts.join(" OR ")
}

fn triggers(
    p: &HistorySnapshot<'_>,
    c: &HistorySnapshot<'_>,
    common: &BTreeMap<&String, &String>,
    (after, at): (&str, &str),
    out: &mut Vec<HistoryEvent>,
) {
    let tr_map = |s: &HistorySnapshot<'_>| -> BTreeMap<(String, String), (String, String, String)> {
        let mut m = BTreeMap::new();
        for t in s.tables {
            let tk = key(t.schema, t.name);
            if !common.contains_key(&tk) {
                continue;
            }
            for &(name, events) in &t.triggers {
                m.insert(
                    (tk.clone(), name.to_ascii_lowercase()),
                    (t.qualified(), name.to_string(), events.to_string()),
                );
            }
        }
        m
    };
    let (ta, tb) = (tr_map(p), tr_map(c));
    if ta.is_empty() && tb.is_empty() {
        return;
    }
    let event = |table: &str, name: &str, title: Message, action: EventAction| {
        scans(
            HistoryEvent::new(EventKind::Code, EventSource::Scans, &format!("{table}.{name}"), at, title)
                .action(action)
                .table(table.to_string())
                .object(name.to_string()),
            after,
        )
    };
    for (k, (table, name, ev_b)) in &tb {
        match ta.get(k) {
            None => {
                out.push(
                    event(
                        table,
                        name,
                        message!("engine.history.trigger.created", name = name, table = table),
                        EventAction::Created,
                    )
                    .detail(describe_trigger_events(ev_b).into()),
                );
            }
            Some((_, _, ev_a)) if !ev_a.eq_ignore_ascii_case(ev_b) => {
                out.push(
                    event(
                        table,
                        name,
                        message!("engine.history.trigger.redefined", name = name, table = table),
                        EventAction::Changed,
                    )
                    .detail(format!("{} → {}", describe_trigger_events(ev_a), describe_trigger_events(ev_b)).into()),
                );
            }
            Some(_) => {}
        }
    }
    for (k, (table, name, ev_a)) in &ta {
        if !tb.contains_key(k) {
            out.push(
                event(
                    table,
                    name,
                    message!("engine.history.trigger.dropped", name = name, table = table),
                    EventAction::Dropped,
                )
                .detail(describe_trigger_events(ev_a).into()),
            );
        }
    }
}

/// Normalize trailing fractional zeroes on decimal setting values (e.g. `10.000000` → `10`).
pub fn setting_text(value: &str) -> String {
    let value = value.trim();
    match value.split_once('.') {
        Some((whole, fraction))
            if !whole.is_empty()
                && whole.trim_start_matches('-').chars().all(|c| c.is_ascii_digit())
                && fraction.chars().all(|c| c.is_ascii_digit()) =>
        {
            let fraction = fraction.trim_end_matches('0');
            if fraction.is_empty() { whole.to_string() } else { format!("{whole}.{fraction}") }
        }
        _ => value.to_string(),
    }
}

fn settings(
    p: &HistorySnapshot<'_>,
    c: &HistorySnapshot<'_>,
    (after, at): (&str, &str),
    non_config_settings: &[&str],
    out: &mut Vec<HistoryEvent>,
) {
    let skip = |name: &str| non_config_settings.iter().any(|n| n.eq_ignore_ascii_case(name));
    let changed: Vec<(String, String, String)> = c
        .settings
        .iter()
        .filter(|s| !skip(&s.name))
        .filter_map(|s| {
            let old = p.setting(&s.name)?;
            (!old.value.trim().eq_ignore_ascii_case(s.value.trim()))
                .then(|| (s.name.clone(), setting_text(&old.value), setting_text(&s.value)))
        })
        .collect();
    if changed.len() > MAX_SETTINGS {
        let detail: Vec<String> = changed.iter().take(8).map(|(n, a, b)| format!("{n}: {a} → {b}")).collect();
        out.push(scans(
            HistoryEvent::new(
                EventKind::Setting,
                EventSource::Scans,
                "many",
                at,
                message!("engine.history.settings_changed", n = changed.len(), count = changed.len().to_string()),
            )
            .action(EventAction::Changed)
            .detail(format!("{}; …", detail.join("; ")).into()),
            after,
        ));
        return;
    }
    for (name, a, b) in changed {
        out.push(scans(
            HistoryEvent::new(
                EventKind::Setting,
                EventSource::Scans,
                &name,
                at,
                message!("engine.history.setting_changed", name = &name, from = &a, to = &b),
            )
            .action(EventAction::Changed)
            .object(name.clone()),
            after,
        ));
    }
}

fn version(p: &HistorySnapshot<'_>, c: &HistorySnapshot<'_>, (after, at): (&str, &str), out: &mut Vec<HistoryEvent>) {
    if p.version == c.version {
        return;
    }
    let (a, b) = (server_label(p.product, p.version), server_label(c.product, c.version));
    let mut event = HistoryEvent::new(
        EventKind::Version,
        EventSource::Scans,
        c.version,
        at,
        message!("engine.history.version", from = a, to = b),
    )
    .action(EventAction::Changed);
    // Upgrades restart the server, which dates them.
    match c.started_at.filter(|s| epoch(s).is_some_and(|t| t > epoch(after).unwrap_or(0.0))) {
        Some(started) => {
            event.at = started.to_string();
            event.source = EventSource::Database;
        }
        None => event = event.between(after),
    }
    out.push(event);
}

fn restart(p: Option<&HistorySnapshot<'_>>, c: &HistorySnapshot<'_>, since: f64, out: &mut Vec<HistoryEvent>) {
    let Some(started) = c.started_at else { return };
    let Some(t) = epoch(started) else { return };
    let moved = match p.and_then(|p| p.started_at).and_then(epoch) {
        Some(before) => (t - before).abs() > SAME_TIME,
        None => true,
    };
    if !moved || t <= since {
        return;
    }
    let title = if p.is_some() { message!("engine.history.restarted") } else { message!("engine.history.started") };
    out.push(
        HistoryEvent::new(EventKind::Restart, EventSource::Database, "server", started, title)
            .detail(message!("engine.history.restart_detail")),
    );
}

/// Usage counters that dropped since the previous scan without a server restart indicate a database-level or
/// table-level counter reset; emit one database event when most counted indexes reset, else one per table.
fn usage_reset(
    p: &HistorySnapshot<'_>,
    c: &HistorySnapshot<'_>,
    (after, at): (&str, &str),
    out: &mut Vec<HistoryEvent>,
) {
    if !p.has_index_usage || !c.has_index_usage {
        return;
    }
    let started = |s: &HistorySnapshot<'_>| s.started_at.and_then(epoch);
    if let (Some(a), Some(b)) = (started(p), started(c))
        && (a - b).abs() > SAME_TIME
    {
        return;
    }
    // Counters the server says started after the scan before (a database-wide statistics reset): already the window.
    if let (Some(hours), Some(now), Some(then)) = (c.uptime_hours, epoch(c.taken_at), epoch(p.taken_at))
        && now - hours * 3600.0 > then + SAME_TIME
    {
        return;
    }
    let fell = |pairs: &[(Option<f64>, Option<f64>)]| {
        pairs.iter().any(|(before, now)| match (before, now) {
            (Some(b), Some(n)) => *n < *b - 0.5,
            // Counted before, nothing now: the row went with the counters.
            (Some(b), None) => *b > 0.0,
            _ => false,
        })
    };
    let before: BTreeMap<(String, String), &HistoryIndex<'_>> =
        p.indexes.iter().map(|i| ((key(i.schema, i.table), i.name.to_ascii_lowercase()), i)).collect();
    let (mut counted, mut started_over) = (0usize, 0usize);
    let mut tables: BTreeMap<String, String> = BTreeMap::new();
    for i in c.indexes {
        let Some(b) = before.get(&(key(i.schema, i.table), i.name.to_ascii_lowercase())) else { continue };
        let pairs =
            [(b.reads, i.reads), (b.writes, i.writes), (b.seeks, i.seeks), (b.scans, i.scans), (b.lookups, i.lookups)];
        if pairs.iter().all(|(before, _)| before.unwrap_or(0.0) <= 0.0) {
            continue;
        }
        counted += 1;
        if fell(&pairs) {
            started_over += 1;
            tables.insert(key(i.schema, i.table), i.qualified_table());
        }
    }
    for t in c.tables {
        let Some(b) = p.table(t.schema, t.name) else { continue };
        let pairs = [
            (b.seq_scans, t.seq_scans),
            (b.index_scans, t.index_scans),
            (b.inserts, t.inserts),
            (b.updates, t.updates),
            (b.deletes, t.deletes),
        ];
        if pairs.iter().any(|(before, now)| matches!((before, now), (Some(b), Some(n)) if *n < *b - 0.5)) {
            tables.insert(key(t.schema, t.name), t.qualified());
        }
    }
    if tables.is_empty() {
        return;
    }
    let gone = message!("engine.history.usage.gone");
    if counted >= 4 && started_over * 2 > counted {
        out.push(
            HistoryEvent::new(
                EventKind::StatsReset,
                EventSource::Scans,
                USAGE,
                at,
                message!("engine.history.usage.database"),
            )
            .object(USAGE.into())
            .detail(Message::paragraph(vec![message!("engine.history.usage.database_why"), gone.clone()]))
            .between(after),
        );
        return;
    }
    for name in tables.values() {
        out.push(
            HistoryEvent::new(
                EventKind::StatsReset,
                EventSource::Scans,
                &format!("{USAGE}:{name}"),
                at,
                message!("engine.history.usage.table", table = name),
            )
            .object(USAGE.into())
            .table(name.clone())
            .detail(Message::paragraph(vec![message!("engine.history.usage.table_why"), gone.clone()]))
            .minor()
            .between(after),
        );
    }
}

/// Only sources whose profile marks the workload window start as an exact reset timestamp emit a stats-reset event.
fn stats_reset(
    p: Option<&HistorySnapshot<'_>>,
    c: &HistorySnapshot<'_>,
    since: f64,
    out: &mut Vec<HistoryEvent>,
    profile: &Profile,
) {
    let Some(w) = c.workload.as_ref().filter(|w| !w.windowed && profile.workload_window_start_is_exact_reset()) else {
        return;
    };
    let Some(reset) = w.window_start else { return };
    let Some(t) = epoch(reset) else { return };
    let before = p.and_then(|p| p.workload.as_ref()).and_then(|w| w.window_start).and_then(epoch);
    let started = c.started_at.and_then(epoch);
    if t <= since
        || before.is_some_and(|b| (t - b).abs() <= SAME_TIME)
        || started.is_some_and(|s| (t - s).abs() <= SAME_TIME)
    {
        return;
    }
    out.push(
        HistoryEvent::new(
            EventKind::StatsReset,
            EventSource::Database,
            w.source,
            reset,
            message!("engine.history.stats_reset", source = w.source_message.clone()),
        )
        .detail(message!("engine.history.stats_reset_detail")),
    );
}

/// Fresh optimizer statistics on the tables the heaviest queries use: routine, but the usual reason a plan changes.
fn statistics(
    p: Option<&HistorySnapshot<'_>>,
    c: &HistorySnapshot<'_>,
    since: f64,
    out: &mut Vec<HistoryEvent>,
    grammar: &dyn Fn() -> &'static GrammarProfile,
) {
    let queries_slice = c.workload.as_ref().map_or(&[][..], |w| w.queries.as_slice());
    if queries_slice.is_empty() {
        return;
    }
    let grammar = grammar();
    let mut used: BTreeSet<String> = BTreeSet::new();
    let mut queries: Vec<_> = queries_slice.iter().collect();
    queries.sort_by(|a, b| b.total_time_ms.total_cmp(&a.total_time_ms));
    for q in queries.iter().take(100) {
        for t in sql::tables_in_for_grammar(q.text, grammar) {
            used.insert(t.rsplit('.').next().unwrap_or(&t).to_ascii_lowercase());
        }
    }
    if used.is_empty() {
        return;
    }
    let latest = |s: &HistorySnapshot<'_>| -> BTreeMap<String, (String, String)> {
        let mut map: BTreeMap<String, (String, String)> = BTreeMap::new();
        let mut keep = |schema: &str, table: &str, at: &str| {
            let entry = map.entry(key(schema, table)).or_insert_with(|| (format!("{schema}.{table}"), at.to_string()));
            if epoch(at) > epoch(&entry.1) {
                entry.1 = at.to_string();
            }
        };
        for t in s.tables {
            if let Some(at) = t.last_analyze {
                keep(t.schema, t.name, at);
            }
        }
        for st in s.statistics {
            if let Some(at) = &st.last_updated {
                keep(&st.schema, &st.table, at);
            }
        }
        map
    };
    let before = p.map(latest).unwrap_or_default();
    let mut found: Vec<HistoryEvent> = latest(c)
        .into_iter()
        .filter(|(k, _)| used.contains(k.rsplit('.').next().unwrap_or(k)))
        .filter(|(k, (_, at))| epoch(at).is_some_and(|t| t > since) && before.get(k).is_none_or(|(_, b)| b != at))
        .map(|(_, (table, at))| {
            HistoryEvent::new(
                EventKind::Statistics,
                EventSource::Database,
                &table,
                &at,
                message!("engine.history.statistics", table = &table),
            )
            .table(table)
            .minor()
        })
        .collect();
    found.sort_by(|a, b| b.at.cmp(&a.at));
    found.truncate(MAX_STATISTICS);
    out.extend(found);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn setting_text_trims_redundant_trailing_zeros() {
        assert_eq!(setting_text("10.000000"), "10");
        assert_eq!(setting_text("0.5000"), "0.5");
        assert_eq!(setting_text("-2.00"), "-2");
        assert_eq!(setting_text("1.2.3"), "1.2.3");
        assert_eq!(setting_text(" on "), "on");
    }

    #[test]
    fn describe_trigger_events_expands_dml_codes() {
        assert_eq!(describe_trigger_events("IUD"), "INSERT OR UPDATE OR DELETE");
        assert_eq!(describe_trigger_events("iu"), "INSERT OR UPDATE");
        assert_eq!(describe_trigger_events("custom"), "custom");
        assert_eq!(describe_trigger_events("TRUNCATE"), "TRUNCATE");
        assert_eq!(describe_trigger_events("ALTER"), "ALTER");
    }
}
