//! Portable scan-to-scan change timeline diffing and reconciliation with database-recorded events.

use std::collections::{BTreeMap, BTreeSet};

use super::comparison::{Catalog, ForeignKeyDefinition, changed_settings};
use crate::indexes::catalog::SearchIndex;
use crate::table_catalog::{TableKey, folded_key as key};
use culprit_check_kit::index_definition::{IndexDefinitionMatch, RedactedFilterComparison};
use culprit_model::{
    Profile, SourceOutcome, SourceState,
    catalog::{ColumnInfo, ConstraintIssue, ForeignKey, IndexStat, Setting, StatisticsInfo},
    dialect::GrammarProfile,
    events::{ChangeEvent, EventAction, EventKind, EventSource, EventTable, reconcile_records},
    i18n::Message,
    message,
    period::epoch,
    reports::jobs::NativeJobIdentity,
    workload::Workload,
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

pub struct HistorySnapshot<'a> {
    pub taken_at: &'a str,
    pub product: &'a str,
    pub version: &'a str,
    pub started_at: Option<&'a str>,
    pub has_index_usage: bool,
    pub uptime_hours: Option<f64>,
    pub sources: &'a [SourceOutcome],
    pub catalog: Catalog<'a>,
    pub columns: &'a [ColumnInfo],
    pub foreign_keys: &'a [ForeignKey],
    pub constraints: &'a [ConstraintIssue],
    pub settings: &'a [Setting],
    pub statistics: &'a [StatisticsInfo],
    pub workload_start: Option<&'a str>,
}

impl HistorySnapshot<'_> {
    fn event_tables(&self) -> BTreeMap<TableKey, EventTable> {
        self.catalog.keyed_tables().map(|(key, table)| (key, EventTable::new(table.schema, table.name))).collect()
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
    pub grammar: &'static GrammarProfile,
    /// Measurement settings excluded from configuration diffs, supplied by the engine policy.
    pub non_config_settings: &'a [&'a str],
    pub foreign_key_sources: &'a [&'a str],
    pub constraint_sources: &'a [&'a str],
}

/// A scan can date a change only inside the admitted comparison window. Native job
/// identity stays attached to recorded events throughout reconciliation.
pub fn diff<Identity: NativeJobIdentity, P, C, V, W>(
    input: HistoryDiffInput<'_>,
    recorded: Vec<ChangeEvent<Identity>>,
    current_workload: Option<&Workload<P, C, V, W>>,
) -> Vec<ChangeEvent<Identity>> {
    let current = input.current;
    let now = epoch(current.taken_at).unwrap_or(0.0);
    let previous = input.previous.filter(|p| {
        input.same_database
            && culprit_model::parse_utc_instant(p.taken_at)
                .ok()
                .zip(culprit_model::parse_utc_instant(current.taken_at).ok())
                .is_some_and(|(before, after)| before < after)
    });
    let since = previous.and_then(|p| epoch(p.taken_at)).unwrap_or(now - HISTORY_DAYS * 86_400.0);
    let mut out = Vec::new();
    if let Some(p) = previous {
        let at = (p.taken_at, current.taken_at);
        schema(p, current, at, &mut out, input.profile.grammar(), input.foreign_key_sources, input.constraint_sources);
        out.extend(setting_changes(p.settings, current.settings, at, input.non_config_settings));
        version(p, current, at, &mut out);
        usage_reset(p, current, at, &mut out);
    }
    restart(previous, current, since, &mut out);
    if let Some(workload) = current_workload {
        stats_reset(previous, current.started_at, workload, since, &mut out, input.profile);
        statistics(previous, current, workload, since, &mut out, input.grammar);
    }
    let mut retained = Vec::new();
    for event in recorded {
        let start = event.start();
        // A history row can arrive after a later scan. Its original UTC window
        // belongs in retained history even if collection happened much later.
        let in_window = start <= now + 60.0
            && if event.kind == EventKind::JobExecution {
                event.end() >= now - HISTORY_DAYS * 86_400.0
            } else {
                start > since
            };
        if !in_window || date_scan_events(&event, start, &mut out) {
            continue;
        }
        // A runtime SET of one setting is news only when its global value changed.
        if event.kind != EventKind::Setting || event.object.is_none() {
            retained.push(event);
        }
    }
    out.extend(retained);
    let mut events = reconcile_records(out);
    events.sort_by(|a, b| a.start().total_cmp(&b.start()));
    events
}

fn date_scan_events<Identity>(
    recorded: &ChangeEvent<Identity>,
    start: f64,
    inferred: &mut [ChangeEvent<Identity>],
) -> bool {
    let mut matches =
        inferred.iter_mut().filter(|event| event.source == EventSource::Scans && explains(recorded, start, event));
    let Some(first) = matches.next() else { return false };
    // One reload can date every setting it changed. An ambiguous table timestamp
    // cannot identify which of several changes happened at that instant.
    if recorded.kind != EventKind::Setting && matches.next().is_some() {
        return true;
    }
    for event in std::iter::once(first).chain(matches) {
        event.id = format!("{}{}", event.id.strip_suffix(event.at.as_str()).unwrap_or(&event.id), recorded.at);
        event.at.clone_from(&recorded.at);
        event.after = None;
        event.source = EventSource::Database;
    }
    true
}

fn explains<Identity>(recorded: &ChangeEvent<Identity>, start: f64, e: &ChangeEvent<Identity>) -> bool {
    let inside = start >= e.start() - 1.0 && start <= e.end() + 1.0;
    let same_table = recorded.table.as_ref().zip(e.table.as_ref()).is_some_and(|(a, b)| a.same_table(b));
    let same_object =
        recorded.object.as_deref().zip(e.object.as_deref()).is_some_and(|(a, b)| a.eq_ignore_ascii_case(b));
    inside
        && match (recorded.kind, e.kind) {
            // A table create/alter timestamp moves on create and alter alike, so "changed" dates either.
            (EventKind::Table, EventKind::Table) => {
                same_table && (recorded.action == e.action || recorded.action == Some(EventAction::Changed))
            }
            // A table's alter date moves when its columns or indexes change.
            (EventKind::Table, EventKind::Index) => same_table && recorded.action == Some(EventAction::Changed),
            (EventKind::Index, EventKind::Index) => same_table && same_object && recorded.action == e.action,
            (EventKind::Code, EventKind::Code) => {
                same_table
                    && same_object
                    && (recorded.action == e.action || recorded.action == Some(EventAction::Changed))
            }
            (EventKind::Setting, EventKind::Setting) => match (recorded.object.as_deref(), e.object.as_deref()) {
                (None, _) => true,
                (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
                _ => false,
            },
            _ => false,
        }
}

fn object_change<Identity>(
    kind: EventKind,
    (after, at): (&str, &str),
    table: EventTable,
    name: &str,
    title: Message,
    action: EventAction,
) -> ChangeEvent<Identity> {
    ChangeEvent::new(kind, EventSource::Scans, &table.object_subject(name), at, title)
        .action(action)
        .table(table)
        .object(name)
        .between(after)
}

fn schema<Identity>(
    p: &HistorySnapshot<'_>,
    c: &HistorySnapshot<'_>,
    (after, at): (&str, &str),
    out: &mut Vec<ChangeEvent<Identity>>,
    grammar: &GrammarProfile,
    foreign_key_sources: &[&str],
    constraint_sources: &[&str],
) {
    if p.catalog.tables.is_empty() || c.catalog.tables.is_empty() {
        return;
    }
    let (ta, tb) = (p.event_tables(), c.event_tables());
    let gone = ta.keys().filter(|k| !tb.contains_key(*k)).count();
    if ta.len() > 20 && gone * 2 > ta.len() {
        return;
    }
    for (key, table) in &tb {
        if !ta.contains_key(key) {
            let name = table.qualified();
            out.push(
                ChangeEvent::new(
                    EventKind::Table,
                    EventSource::Scans,
                    &name,
                    at,
                    message!("engine.history.table_created", table = &name),
                )
                .action(EventAction::Created)
                .table(table.clone())
                .between(after),
            );
        }
    }
    for (key, table) in &ta {
        if !tb.contains_key(key) {
            let name = table.qualified();
            out.push(
                ChangeEvent::new(
                    EventKind::Table,
                    EventSource::Scans,
                    &name,
                    at,
                    message!("engine.history.table_dropped", table = &name),
                )
                .action(EventAction::Dropped)
                .table(table.clone())
                .between(after),
            );
        }
    }
    let common: BTreeMap<&TableKey, &EventTable> = tb.iter().filter(|(k, _)| ta.contains_key(*k)).collect();
    if !p.columns.is_empty() && !c.columns.is_empty() {
        columns(p, c, &common, (after, at), out);
    }
    if !p.catalog.indexes.is_empty() || !c.catalog.indexes.is_empty() {
        indexes(p, c, &common, (after, at), out, grammar);
    }
    if !p.foreign_keys.is_empty() || !c.foreign_keys.is_empty() {
        foreign_keys(p, c, &common, (after, at), foreign_key_sources, out);
    }
    if !p.constraints.is_empty() || !c.constraints.is_empty() {
        constraints(p, c, &common, (after, at), constraint_sources, out);
    }
    triggers(p, c, &common, (after, at), out);
}

fn columns<Identity>(
    p: &HistorySnapshot<'_>,
    c: &HistorySnapshot<'_>,
    common: &BTreeMap<&TableKey, &EventTable>,
    (after, at): (&str, &str),
    out: &mut Vec<ChangeEvent<Identity>>,
) {
    let by_table = |s: &HistorySnapshot<'_>| {
        let mut map: BTreeMap<TableKey, BTreeMap<String, (String, String, bool)>> = BTreeMap::new();
        for col in s.columns {
            map.entry(key(&col.schema, &col.table))
                .or_default()
                .insert(col.name.to_ascii_lowercase(), (col.name.clone(), col.data_type.clone(), col.nullable));
        }
        map
    };
    let (ca, cb) = (by_table(p), by_table(c));
    for (k, &table) in common {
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
            message!("engine.history.columns.one", table = table.qualified(), change = &changes[0])
        } else {
            message!(
                "engine.history.columns.many",
                n = changes.len(),
                count = changes.len().to_string(),
                table = table.qualified()
            )
        };
        out.push(
            ChangeEvent::new(EventKind::Table, EventSource::Scans, &table.object_subject("columns"), at, title)
                .action(EventAction::Changed)
                .table(table.clone())
                .detail(Message::sequence(changes, "; "))
                .between(after),
        );
    }
}

fn describe(i: &IndexStat) -> String {
    if let Some(definition) = i.definition.as_deref().filter(|d| !d.is_empty()) {
        return definition.to_string();
    }
    let mut text = format!("({})", i.columns.join(", "));
    if !i.include.is_empty() {
        text.push_str(&format!(" INCLUDE ({})", i.include.join(", ")));
    }
    if let Some(filter) = &i.filter {
        text.push_str(&format!(" WHERE {filter}"));
    }
    if i.is_unique {
        text = format!("UNIQUE {text}");
    }
    text
}

fn index_map<'a>(
    s: &'a HistorySnapshot<'a>,
    common: &BTreeMap<&TableKey, &EventTable>,
) -> BTreeMap<(TableKey, String), &'a SearchIndex<'a>> {
    s.catalog
        .indexes
        .iter()
        .filter_map(|row| {
            let index = row.index;
            let table = key(&index.schema, &index.table);
            common.contains_key(&table).then(|| ((table, index.name.to_ascii_lowercase()), row))
        })
        .collect()
}

fn indexes<Identity>(
    p: &HistorySnapshot<'_>,
    c: &HistorySnapshot<'_>,
    common: &BTreeMap<&TableKey, &EventTable>,
    (after, at): (&str, &str),
    out: &mut Vec<ChangeEvent<Identity>>,
    grammar: &GrammarProfile,
) {
    let (ia, ib) = (index_map(p, common), index_map(c, common));
    let mut dropped: BTreeMap<&TableKey, Vec<&SearchIndex<'_>>> = BTreeMap::new();
    for (identity, &index) in &ia {
        if !ib.contains_key(identity) {
            dropped.entry(&identity.0).or_default().push(index);
        }
    }

    for (identity, &current) in &ib {
        if ia.contains_key(identity) {
            continue;
        }
        let i = current.index;
        let owner = EventTable::new(&i.schema, &i.table);
        let table = owner.qualified();
        // Renames consume one unmatched definition on the same table.
        if let Some(candidates) = dropped.get_mut(&identity.0)
            && let Some(pos) = candidates.iter().position(|old| {
                old.compare_definition(current, grammar, RedactedFilterComparison::History)
                    == IndexDefinitionMatch::Same
            })
        {
            let old = candidates.remove(pos).index;
            out.push(
                object_change(
                    EventKind::Index,
                    (after, at),
                    owner,
                    &i.name,
                    message!("engine.history.index.renamed", old = &old.name, table = &table, new = &i.name),
                    EventAction::Changed,
                )
                .minor(),
            );
            continue;
        }
        out.push(
            object_change(
                EventKind::Index,
                (after, at),
                owner,
                &i.name,
                message!("engine.history.index.created", index = &i.name, table = &table),
                EventAction::Created,
            )
            .detail(describe(i)),
        );
    }
    for i in dropped.into_values().flatten().map(|old| old.index) {
        let owner = EventTable::new(&i.schema, &i.table);
        let table = owner.qualified();
        out.push(
            object_change(
                EventKind::Index,
                (after, at),
                owner,
                &i.name,
                message!("engine.history.index.dropped", index = &i.name, table = &table),
                EventAction::Dropped,
            )
            .detail(describe(i)),
        );
    }
    for (identity, &current) in &ib {
        let Some(&previous) = ia.get(identity) else { continue };
        let (a, b) = (previous.index, current.index);
        if a.is_disabled != b.is_disabled {
            let owner = EventTable::new(&b.schema, &b.table);
            let table = owner.qualified();
            let (title, action) = if b.is_disabled {
                (message!("engine.history.index.disabled", index = &b.name, table = &table), EventAction::Dropped)
            } else {
                (message!("engine.history.index.enabled", index = &b.name, table = &table), EventAction::Created)
            };
            out.push(object_change(EventKind::Index, (after, at), owner, &b.name, title, action));
        } else if previous.compare_definition(current, grammar, RedactedFilterComparison::History)
            == IndexDefinitionMatch::Different
        {
            let owner = EventTable::new(&b.schema, &b.table);
            let table = owner.qualified();
            let title = message!("engine.history.index.redefined", index = &b.name, table = &table);
            out.push(
                object_change(EventKind::Index, (after, at), owner, &b.name, title, EventAction::Changed)
                    .detail(format!("{} → {}", describe(a), describe(b))),
            );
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
        "({}) REFERENCES {}({})",
        fk.columns.join(", "),
        EventTable::new(&fk.ref_schema, &fk.ref_table).qualified(),
        fk.ref_columns.join(", ")
    );
    if let Some(rule) = fk.delete_rule.as_deref().filter(|r| !r.is_empty()) {
        text.push_str(&format!(" ON DELETE {}", rule.to_ascii_uppercase()));
    }
    text
}

fn fk_map<'a>(
    s: &'a HistorySnapshot<'a>,
    common: &BTreeMap<&TableKey, &EventTable>,
) -> BTreeMap<ForeignKeyDefinition, &'a ForeignKey> {
    s.foreign_keys
        .iter()
        .filter(|fk| common.contains_key(&key(&fk.schema, &fk.table)))
        .map(|fk| (ForeignKeyDefinition::from(fk), fk))
        .collect()
}

fn foreign_keys<Identity>(
    p: &HistorySnapshot<'_>,
    c: &HistorySnapshot<'_>,
    common: &BTreeMap<&TableKey, &EventTable>,
    (after, at): (&str, &str),
    sources: &[&str],
    out: &mut Vec<ChangeEvent<Identity>>,
) {
    if (p.foreign_keys.is_empty() && !source_recorded(p, sources))
        || (c.foreign_keys.is_empty() && !source_recorded(c, sources))
    {
        return;
    }
    let (fa, fb) = (fk_map(p, common), fk_map(c, common));

    for (k, b) in &fb {
        let owner = EventTable::new(&b.schema, &b.table);
        let table = owner.qualified();
        match fa.get(k) {
            None => {
                out.push(
                    object_change(
                        EventKind::Table,
                        (after, at),
                        owner,
                        &b.name,
                        message!("engine.history.fk.added", name = &b.name, table = &table),
                        EventAction::Created,
                    )
                    .detail(describe_fk(b)),
                );
            }
            Some(a) => {
                if let (Some(ra), Some(rb)) = (a.delete_rule.as_deref(), b.delete_rule.as_deref())
                    && !ra.eq_ignore_ascii_case(rb)
                {
                    out.push(
                        object_change(
                            EventKind::Table,
                            (after, at),
                            owner,
                            &b.name,
                            message!("engine.history.fk.delete_rule", name = &b.name, table = &table),
                            EventAction::Changed,
                        )
                        .detail(format!(
                            "ON DELETE {} → ON DELETE {}",
                            ra.to_ascii_uppercase(),
                            rb.to_ascii_uppercase()
                        )),
                    );
                }
            }
        }
    }
    for (k, a) in &fa {
        if !fb.contains_key(k) {
            let owner = EventTable::new(&a.schema, &a.table);
            let table = owner.qualified();
            out.push(
                object_change(
                    EventKind::Table,
                    (after, at),
                    owner,
                    &a.name,
                    message!("engine.history.fk.dropped", name = &a.name, table = &table),
                    EventAction::Dropped,
                )
                .detail(describe_fk(a)),
            );
        }
    }
}

fn con_map<'a>(
    s: &'a HistorySnapshot<'a>,
    common: &BTreeMap<&TableKey, &EventTable>,
) -> BTreeMap<(TableKey, String), &'a ConstraintIssue> {
    s.constraints
        .iter()
        .filter(|con| common.contains_key(&key(&con.schema, &con.table)))
        .map(|con| ((key(&con.schema, &con.table), con.name.to_ascii_lowercase()), con))
        .collect()
}

fn constraints<Identity>(
    p: &HistorySnapshot<'_>,
    c: &HistorySnapshot<'_>,
    common: &BTreeMap<&TableKey, &EventTable>,
    (after, at): (&str, &str),
    sources: &[&str],
    out: &mut Vec<ChangeEvent<Identity>>,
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

    for (k, b) in &cb {
        let owner = EventTable::new(&b.schema, &b.table);
        let table = owner.qualified();
        match ca.get(k) {
            None => {
                let title = if b.disabled {
                    message!("engine.history.constraint.is_disabled", name = &b.name, table = &table)
                } else {
                    message!("engine.history.constraint.is_untrusted", name = &b.name, table = &table)
                };
                out.push(
                    object_change(EventKind::Table, (after, at), owner, &b.name, title, EventAction::Changed)
                        .detail(format!("{:?}", b.kind).to_ascii_uppercase()),
                );
            }
            Some(a) if a.disabled != b.disabled => {
                out.push(
                    object_change(
                        EventKind::Table,
                        (after, at),
                        owner,
                        &b.name,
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
            let owner = EventTable::new(&a.schema, &a.table);
            let table = owner.qualified();
            let was = if a.disabled {
                message!("engine.history.constraint.was_disabled")
            } else {
                message!("engine.history.constraint.was_untrusted")
            };
            out.push(
                object_change(
                    EventKind::Table,
                    (after, at),
                    owner,
                    &a.name,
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

fn triggers<Identity>(
    p: &HistorySnapshot<'_>,
    c: &HistorySnapshot<'_>,
    common: &BTreeMap<&TableKey, &EventTable>,
    (after, at): (&str, &str),
    out: &mut Vec<ChangeEvent<Identity>>,
) {
    let tr_map = |s: &HistorySnapshot<'_>| -> BTreeMap<(TableKey, String), (EventTable, String, String)> {
        let mut m = BTreeMap::new();
        for t in &s.catalog.tables {
            let tk = key(t.schema, t.name);
            if !common.contains_key(&tk) {
                continue;
            }
            for (name, events) in t.options.triggers() {
                m.insert(
                    (tk.clone(), name.to_ascii_lowercase()),
                    (EventTable::new(t.schema, t.name), name.to_string(), events.to_string()),
                );
            }
        }
        m
    };
    let (ta, tb) = (tr_map(p), tr_map(c));
    if ta.is_empty() && tb.is_empty() {
        return;
    }

    for (k, (table, name, ev_b)) in &tb {
        match ta.get(k) {
            None => {
                out.push(
                    object_change(
                        EventKind::Code,
                        (after, at),
                        table.clone(),
                        name,
                        message!("engine.history.trigger.created", name = name, table = table.qualified()),
                        EventAction::Created,
                    )
                    .detail(describe_trigger_events(ev_b)),
                );
            }
            Some((_, _, ev_a)) if !ev_a.eq_ignore_ascii_case(ev_b) => {
                out.push(
                    object_change(
                        EventKind::Code,
                        (after, at),
                        table.clone(),
                        name,
                        message!("engine.history.trigger.redefined", name = name, table = table.qualified()),
                        EventAction::Changed,
                    )
                    .detail(format!(
                        "{} → {}",
                        describe_trigger_events(ev_a),
                        describe_trigger_events(ev_b)
                    )),
                );
            }
            Some(_) => {}
        }
    }
    for (k, (table, name, ev_a)) in &ta {
        if !tb.contains_key(k) {
            out.push(
                object_change(
                    EventKind::Code,
                    (after, at),
                    table.clone(),
                    name,
                    message!("engine.history.trigger.dropped", name = name, table = table.qualified()),
                    EventAction::Dropped,
                )
                .detail(describe_trigger_events(ev_a)),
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

/// These are already qualified readings from one database. Scan history and
/// archived settings use the same event identities, bounds and aggregation limit.
pub fn setting_changes<'a, Identity>(
    previous: impl IntoIterator<Item = &'a Setting>,
    current: impl IntoIterator<Item = &'a Setting>,
    (after, at): (&str, &str),
    non_config_settings: &[&str],
) -> Vec<ChangeEvent<Identity>> {
    let changed = changed_settings(current, previous, non_config_settings).collect::<Vec<_>>();
    if changed.len() > MAX_SETTINGS {
        let detail: Vec<String> = changed
            .iter()
            .take(8)
            .map(|(setting, old)| {
                format!("{}: {} → {}", setting.name, setting_text(&old.value), setting_text(&setting.value))
            })
            .collect();
        return vec![
            ChangeEvent::settings_change(
                None,
                (after, at),
                message!("engine.history.settings_changed", n = changed.len(), count = changed.len().to_string()),
            )
            .detail(format!("{}; …", detail.join("; "))),
        ];
    }
    changed
        .into_iter()
        .map(|(setting, old)| {
            let name = &setting.name;
            let from = setting_text(&old.value);
            let to = setting_text(&setting.value);
            ChangeEvent::settings_change(
                Some(name),
                (after, at),
                message!("engine.history.setting_changed", name = name, from = &from, to = &to),
            )
        })
        .collect()
}

fn version<Identity>(
    p: &HistorySnapshot<'_>,
    c: &HistorySnapshot<'_>,
    (after, at): (&str, &str),
    out: &mut Vec<ChangeEvent<Identity>>,
) {
    if p.version == c.version {
        return;
    }
    let (a, b) = (server_label(p.product, p.version), server_label(c.product, c.version));
    let mut event = ChangeEvent::new(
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

fn restart<Identity>(
    p: Option<&HistorySnapshot<'_>>,
    c: &HistorySnapshot<'_>,
    since: f64,
    out: &mut Vec<ChangeEvent<Identity>>,
) {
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
        ChangeEvent::new(EventKind::Restart, EventSource::Database, "server", started, title)
            .detail(message!("engine.history.restart_detail")),
    );
}

/// Usage counters that dropped since the previous scan without a server restart indicate a database-level or
/// table-level counter reset; emit one database event when most counted indexes reset, else one per table.
fn usage_reset<Identity>(
    p: &HistorySnapshot<'_>,
    c: &HistorySnapshot<'_>,
    (after, at): (&str, &str),
    out: &mut Vec<ChangeEvent<Identity>>,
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
    let before: BTreeMap<_, _> = p
        .catalog
        .indexes
        .iter()
        .map(|row| {
            let i = row.index;
            ((key(&i.schema, &i.table), i.name.to_ascii_lowercase()), i)
        })
        .collect();
    let (mut counted, mut started_over) = (0usize, 0usize);
    let mut tables = BTreeMap::new();
    for i in c.catalog.indexes.iter().map(|row| row.index) {
        let Some(b) = before.get(&(key(&i.schema, &i.table), i.name.to_ascii_lowercase())) else { continue };
        let pairs =
            [(b.reads, i.reads), (b.writes, i.writes), (b.seeks, i.seeks), (b.scans, i.scans), (b.lookups, i.lookups)];
        if pairs.iter().all(|(before, _)| before.unwrap_or(0.0) <= 0.0) {
            continue;
        }
        counted += 1;
        if fell(&pairs) {
            started_over += 1;
            tables.insert(key(&i.schema, &i.table), EventTable::new(&i.schema, &i.table));
        }
    }
    let mut earlier = BTreeMap::new();
    for table in &p.catalog.tables {
        earlier.entry(key(table.schema, table.name)).or_insert(table);
    }
    for t in &c.catalog.tables {
        let Some(b) = earlier.get(&key(t.schema, t.name)) else { continue };
        let pairs = [
            (b.seq_scans, t.seq_scans),
            (b.index_scans, t.index_scans),
            (b.inserts, t.inserts),
            (b.updates, t.updates),
            (b.deletes, t.deletes),
        ];
        if pairs.iter().any(|(before, now)| matches!((before, now), (Some(b), Some(n)) if *n < *b - 0.5)) {
            tables.insert(key(t.schema, t.name), EventTable::new(t.schema, t.name));
        }
    }
    if tables.is_empty() {
        return;
    }
    let gone = message!("engine.history.usage.gone");
    if counted >= 4 && started_over * 2 > counted {
        out.push(
            ChangeEvent::new(
                EventKind::StatsReset,
                EventSource::Scans,
                USAGE,
                at,
                message!("engine.history.usage.database"),
            )
            .object(USAGE)
            .detail(Message::paragraph(vec![message!("engine.history.usage.database_why"), gone.clone()]))
            .between(after),
        );
        return;
    }
    for table in tables.into_values() {
        let name = table.qualified();
        out.push(
            ChangeEvent::new(
                EventKind::StatsReset,
                EventSource::Scans,
                &format!("{USAGE}:{name}"),
                at,
                message!("engine.history.usage.table", table = name),
            )
            .object(USAGE)
            .table(table)
            .detail(Message::paragraph(vec![message!("engine.history.usage.table_why"), gone.clone()]))
            .minor()
            .between(after),
        );
    }
}

/// Only sources whose profile marks the workload window start as an exact reset timestamp emit a stats-reset event.
fn stats_reset<Identity, P, C, V, W>(
    previous: Option<&HistorySnapshot<'_>>,
    started_at: Option<&str>,
    workload: &Workload<P, C, V, W>,
    since: f64,
    out: &mut Vec<ChangeEvent<Identity>>,
    profile: &Profile,
) {
    if workload.is_windowed() || !profile.workload_window_start_is_exact_reset() {
        return;
    }
    let Some(reset) = workload.window_start.as_deref() else { return };
    let Some(t) = epoch(reset) else { return };
    let before = previous.and_then(|p| p.workload_start).and_then(epoch);
    let started = started_at.and_then(epoch);
    if t <= since
        || before.is_some_and(|b| (t - b).abs() <= SAME_TIME)
        || started.is_some_and(|s| (t - s).abs() <= SAME_TIME)
    {
        return;
    }
    out.push(
        ChangeEvent::new(
            EventKind::StatsReset,
            EventSource::Database,
            &workload.source,
            reset,
            message!("engine.history.stats_reset", source = workload.source_message()),
        )
        .detail(message!("engine.history.stats_reset_detail")),
    );
}

/// Fresh optimizer statistics on the tables the heaviest queries use: routine, but the usual reason a plan changes.
fn statistics<Identity, P, C, V, W>(
    p: Option<&HistorySnapshot<'_>>,
    c: &HistorySnapshot<'_>,
    workload: &Workload<P, C, V, W>,
    since: f64,
    out: &mut Vec<ChangeEvent<Identity>>,
    grammar: &'static GrammarProfile,
) {
    let mut used = BTreeMap::<String, BTreeSet<EventTable>>::new();
    let mut queries: Vec<_> = workload.queries.iter().collect();
    queries.sort_by(|a, b| b.total_time_ms.total_cmp(&a.total_time_ms));
    for q in queries.iter().take(100) {
        for table in EventTable::mentioned_in(&q.text, grammar) {
            used.entry(table.name.to_ascii_lowercase()).or_default().insert(table);
        }
    }
    if used.is_empty() {
        return;
    }
    let latest = |s: &HistorySnapshot<'_>| -> BTreeMap<TableKey, (EventTable, String)> {
        let mut map: BTreeMap<TableKey, (EventTable, String)> = BTreeMap::new();
        let mut keep = |schema: &str, table: &str, at: &str| {
            let entry =
                map.entry(key(schema, table)).or_insert_with(|| (EventTable::new(schema, table), at.to_string()));
            if epoch(at) > epoch(&entry.1) {
                entry.1 = at.to_string();
            }
        };
        for t in &s.catalog.tables {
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
    let mut found: Vec<ChangeEvent<Identity>> = latest(c)
        .into_iter()
        .filter(|(key, (table, _))| {
            used.get(&key.1).is_some_and(|references| references.iter().any(|reference| table.referenced_by(reference)))
        })
        .filter(|(k, (_, at))| epoch(at).is_some_and(|t| t > since) && before.get(k).is_none_or(|(_, b)| b != at))
        .map(|(_, (table, at))| {
            let name = table.qualified();
            ChangeEvent::new(
                EventKind::Statistics,
                EventSource::Database,
                &name,
                &at,
                message!("engine.history.statistics", table = &name),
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

    const START: &str = "2026-03-04T10:00:00Z";
    const CHANGED: &str = "2026-03-04T10:05:00Z";
    const END: &str = "2026-03-04T10:10:00Z";

    #[test]
    fn one_table_clock_cannot_assign_the_same_instant_to_two_possible_changes() {
        let recorded = ChangeEvent::<()>::new(EventKind::Table, EventSource::Database, "orders", CHANGED, "altered")
            .table(EventTable::new("shop", "orders"))
            .action(EventAction::Changed);
        let inferred = |name| {
            ChangeEvent::<()>::new(EventKind::Index, EventSource::Scans, name, END, "created")
                .between(START)
                .table(EventTable::new("shop", "orders"))
                .object(name)
                .action(EventAction::Created)
        };
        let mut both = [inferred("orders_pk"), inferred("orders_search")];
        let before = both.clone();
        assert!(date_scan_events(&recorded, recorded.start(), &mut both));
        assert_eq!(both, before);
        assert!(date_scan_events(&recorded, recorded.start(), &mut both[..1]));
        let dated = &both[0];
        assert_eq!(dated.source, EventSource::Database);
        assert_eq!(dated.at, CHANGED);
        assert!(dated.after.is_none());
        assert_eq!(dated.id, before[0].id.replace(END, CHANGED));
        assert_eq!(both[1], before[1]);
    }

    #[test]
    fn a_trigger_clock_does_not_match_another_raw_name_with_the_same_suffix() {
        let table = EventTable::new("shop", "orders");
        let recorded = ChangeEvent::<()>::new(EventKind::Code, EventSource::Database, "shop.audit", CHANGED, "created")
            .table(table.clone())
            .object("audit")
            .action(EventAction::Created);
        let mut inferred = [object_change(
            EventKind::Code,
            (START, END),
            table,
            "other.audit",
            "created".into(),
            EventAction::Created,
        )];
        let before = inferred.clone();
        assert!(!date_scan_events(&recorded, recorded.start(), &mut inferred));
        assert_eq!(inferred, before);
    }

    #[test]
    fn one_settings_reload_dates_all_matching_settings_and_keeps_each_identity() {
        let reload = ChangeEvent::<()>::new(EventKind::Setting, EventSource::Database, "reload", CHANGED, "reload");
        let inferred = |name| {
            ChangeEvent::<()>::new(EventKind::Setting, EventSource::Scans, name, END, "setting")
                .between(START)
                .object(name)
        };
        let mut settings = [inferred("pool_size"), inferred("cache_size")];
        assert!(date_scan_events(&reload, reload.start(), &mut settings));
        for change in &settings {
            assert_eq!(change.source, EventSource::Database);
            assert_eq!(change.at, CHANGED);
            assert!(change.after.is_none());
            assert!(change.id.ends_with(CHANGED));
        }
        assert_ne!(settings[0].id, settings[1].id);
    }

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
