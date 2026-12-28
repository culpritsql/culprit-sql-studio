//! Portable scan-to-scan change timeline diffing and reconciliation with database-recorded events.

mod retained;
pub use retained::catalog_change;

use std::collections::{BTreeMap, BTreeSet};

use super::comparison::{
    Catalog, CatalogTables, Compared, ForeignKeyDefinition, Gaps, List, Side, Trigger, changed_settings, keyed,
    trigger_event_label, trigger_events_changed,
};
use crate::indexes::catalog::SearchIndex;
use crate::table_catalog::{TableKey, folded_key as key};
use culprit_check_kit::index_definition::{IndexDefinitionMatch, RedactedFilterComparison};
use culprit_model::{
    CountedFrom, CounterStart, Profile, UtcInstant,
    catalog::{ColumnInfo, ConstraintIssue, ForeignKey, IndexStat, Setting, StatisticsInfo},
    dialect::GrammarProfile,
    events::{ChangeEvent, EventAction, EventKind, EventSource, EventTable, qualified_subject, reconcile_records},
    i18n::{LocalizedText, Message, MessageValue},
    message,
    period::epoch,
    reports::jobs::NativeJobIdentity,
    workload::Workload,
};

use culprit_model::reports::drift::server_label;

use crate::history::scan_precedes;
pub use crate::history::{HISTORY_DAYS, SAME_TIME, USAGE};

/// Optimizer statistics updates kept per scan (tables the heaviest queries use, most recent first).
const MAX_STATISTICS: usize = 200;
const MAX_QUERIES_FOR_STATISTICS: usize = 100;
/// Setting changes in one scan beyond this are folded into one event.
const MAX_SETTINGS: usize = 12;

pub struct HistorySnapshot<'a> {
    pub taken_at: &'a str,
    pub product: &'a str,
    pub version: &'a str,
    pub started_at: Option<&'a str>,
    pub has_index_usage: bool,
    /// The start that the usage counters of all tables share.
    pub counted_from: Option<&'a CountedFrom>,
    pub catalog: Catalog<'a>,
    pub statistics: &'a [StatisticsInfo],
    pub workload_start: Option<&'a str>,
}

pub struct HistoryDiffInput<'a> {
    pub previous: Option<&'a HistorySnapshot<'a>>,
    pub current: &'a HistorySnapshot<'a>,
    pub same_database: bool,
    pub profile: &'a Profile,
    pub grammar: &'static GrammarProfile,
    /// Measurement settings excluded from configuration diffs, supplied by the engine policy.
    pub non_config_settings: &'a [&'a str],
}

/// A real baseline keeps its full precision. Only the first scan falls back to a day-based lookback.
#[derive(Clone, Copy)]
enum HistoryStart<'a> {
    PreviousScan(&'a str),
    Lookback(f64),
}

impl HistoryStart<'_> {
    fn precedes(self, observed: &str) -> bool {
        match self {
            Self::PreviousScan(previous) => scan_precedes(previous, observed),
            Self::Lookback(start) => epoch(observed).is_some_and(|at| at > start),
        }
    }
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
    let previous = input.previous.filter(|p| input.same_database && scan_precedes(p.taken_at, current.taken_at));
    let lookback = now - crate::history::HISTORY_SECONDS;
    let since = previous.map_or(HistoryStart::Lookback(lookback), |p| HistoryStart::PreviousScan(p.taken_at));
    let mut out = Vec::new();
    if let Some(p) = previous {
        let at = (p.taken_at, current.taken_at);
        let mut gaps = Gaps::default();
        schema(&p.catalog, &current.catalog, at, &mut out, input.profile.grammar(), &mut gaps);
        if let Some(settings) = gaps.compare(&p.catalog.settings, &current.catalog.settings) {
            out.extend(setting_changes(settings.before, settings.after, at, input.non_config_settings));
        }
        out.extend(gaps.news().map(|(list, side)| not_compared(list, side, at)));
        version(p, current, at, &mut out);
        usage_reset(p, current, at, &mut out);
    }
    restart(previous, current, since, &mut out);
    if let Some(workload) = current_workload {
        stats_reset(previous, current.started_at, workload, since, &mut out, input.profile);
        statistics(previous, current, workload, since, &mut out, input.grammar);
    }
    let mut retained = Vec::new();
    for mut event in recorded {
        // A read that failed has no date of its own: what it would have told lies between the two scans.
        if event.kind == EventKind::NotCompared {
            event.redate(previous.map(|p| p.taken_at), current.taken_at);
            retained.push(event);
            continue;
        }
        let start = event.start();
        // A history row can arrive after a later scan. Its original UTC window
        // belongs in retained history even if collection happened much later.
        let in_window = start <= now + 60.0
            && if event.kind == EventKind::JobExecution {
                event.end() >= lookback
            } else {
                since.precedes(event.after.as_deref().unwrap_or(&event.at))
            };
        if !in_window || date_scan_events(&event, start, &mut out) {
            continue;
        }
        // A runtime SET of one setting is news only when its global value changed.
        if event.kind != EventKind::Setting || event.object.is_none() {
            retained.push(event);
        }
    }
    retained.retain(|event| !explains_undated_settings(event, &mut out));
    out.extend(retained);
    let mut events = reconcile_records(out);
    events.sort_by_cached_key(ChangeEvent::start_instant);
    events
}

/// The scans see for themselves which settings changed. Why the server doesn't date them is told with each change that has
/// no date, and it isn't news without one. Changes told in one sentence have no room for it.
fn explains_undated_settings<Identity>(gap: &ChangeEvent<Identity>, inferred: &mut [ChangeEvent<Identity>]) -> bool {
    if gap.kind != EventKind::NotCompared || gap.object.as_deref() != Some(List::Settings.id()) {
        return false;
    }
    let reason = gap.detail.as_ref().unwrap_or(&gap.title).message();
    let mut told_as_one = false;
    for event in inferred.iter_mut().filter(|e| e.kind == EventKind::Setting && e.source == EventSource::Scans) {
        if event.object.is_none() {
            told_as_one = true;
        } else {
            event.detail = Some(LocalizedText::new(message!("engine.history.setting_undated", reason = &reason)));
        }
    }
    !told_as_one
}

fn not_compared<Identity>(list: List, side: Side, (after, at): (&str, &str)) -> ChangeEvent<Identity> {
    let title = message!("engine.history.not_compared", list = list.name());
    ChangeEvent::new(EventKind::NotCompared, EventSource::Scans, list.id(), at, title)
        .object(list.id())
        .detail(match side {
            Side::Before => message!("engine.history.not_compared.scan_before"),
            Side::After => message!("engine.history.not_compared.this_scan"),
        })
        .between(after)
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
        event.redate(None, &recorded.at);
        event.source = EventSource::Database;
        if recorded.kind == EventKind::Setting && recorded.object.is_some() {
            event.detail = Some(LocalizedText::new(message!("engine.history.setting_dated")));
        }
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
    p: &Catalog<'_>,
    c: &Catalog<'_>,
    interval: (&str, &str),
    out: &mut Vec<ChangeEvent<Identity>>,
    grammar: &GrammarProfile,
    gaps: &mut Gaps,
) {
    let Some(tables) = gaps.compare(&p.tables, &c.tables) else { return };
    if tables.before.is_empty() {
        return;
    }
    let (ta, mut tb) = (keyed(tables.before), keyed(tables.after));
    let gone = ta.keys().filter(|k| !tb.contains_key(*k)).count();
    // A login that lost its rights reads fewer tables without an error.
    if culprit_model::events::lost_catalog_visibility(ta.len(), tb.len(), gone) {
        gaps.tell(List::Tables, Side::After);
        return;
    }
    if tables.came {
        for (_, table) in tb.iter().filter(|(key, _)| !ta.contains_key(*key)) {
            let table = EventTable::new(table.schema, table.name);
            let title = message!("engine.history.table_created", table = table.qualified());
            out.push(table_change(interval, table, title, EventAction::Created));
        }
    }
    if tables.went {
        for (_, table) in ta.iter().filter(|(key, _)| !tb.contains_key(*key)) {
            let table = EventTable::new(table.schema, table.name);
            let title = message!("engine.history.table_dropped", table = table.qualified());
            out.push(table_change(interval, table, title, EventAction::Dropped));
        }
    }
    tb.retain(|key, _| ta.contains_key(key));
    let common = tb;
    if let Some(lists) = gaps.compare(&p.columns, &c.columns) {
        columns(&lists, &common, interval, out);
    }
    if let Some(lists) = gaps.compare(&p.indexes, &c.indexes) {
        indexes(&lists, &common, interval, out, grammar);
    }
    if let Some(lists) = gaps.compare(&p.foreign_keys, &c.foreign_keys) {
        foreign_keys(&lists, &common, interval, out);
    }
    if let Some(lists) = gaps.compare(&p.constraints, &c.constraints) {
        constraints(&lists, &common, interval, out);
    }
    if let Some(lists) = gaps.compare(&p.triggers, &c.triggers) {
        triggers(&lists, &common, interval, out);
    }
}

fn table_change<Identity>(
    (after, at): (&str, &str),
    table: EventTable,
    title: Message,
    action: EventAction,
) -> ChangeEvent<Identity> {
    ChangeEvent::new(EventKind::Table, EventSource::Scans, &table.qualified(), at, title)
        .action(action)
        .table(table)
        .between(after)
}

/// A type, a rule or anything else of the schema. It holds no value of a row, so a shared copy shows it whole.
fn schema_word(text: &str) -> Message {
    message!("engine.history.schema_word", word = MessageValue::name(text))
}

fn before_after(before: impl Into<MessageValue>, after: impl Into<MessageValue>) -> Message {
    message!("engine.history.before_after", before = before.into(), after = after.into())
}

fn columns<Identity>(
    lists: &Compared<'_, ColumnInfo>,
    common: &CatalogTables<'_>,
    (after, at): (&str, &str),
    out: &mut Vec<ChangeEvent<Identity>>,
) {
    let by_table = |rows: &[ColumnInfo]| {
        let mut map: BTreeMap<TableKey, BTreeMap<String, (String, String, bool)>> = BTreeMap::new();
        for col in rows {
            map.entry(key(&col.schema, &col.table))
                .or_default()
                .insert(col.name.to_ascii_lowercase(), (col.name.clone(), col.data_type.clone(), col.nullable));
        }
        map
    };
    let (ca, cb) = (by_table(lists.before), by_table(lists.after));
    for (k, table) in common {
        let (Some(a), Some(b)) = (ca.get(k), cb.get(k)) else { continue };
        let shape = |t: &str, nullable: bool| format!("{t}{}", if nullable { "" } else { " NOT NULL" });
        let mut changes = Vec::new();
        for (name, (display, ty, nullable)) in b {
            match a.get(name) {
                None if !lists.came => {}
                None => changes.push(message!(
                    "engine.history.column.added",
                    column = display,
                    shape = MessageValue::name(&shape(ty, *nullable))
                )),
                Some((_, old, old_null)) if !old.eq_ignore_ascii_case(ty) || old_null != nullable => {
                    let before = format!("{display} {}", shape(old, *old_null));
                    changes.push(before_after(MessageValue::name(&before), MessageValue::name(&shape(ty, *nullable))));
                }
                Some(_) => {}
            }
        }
        for (name, (display, _, _)) in a {
            if lists.went && !b.contains_key(name) {
                changes.push(message!("engine.history.column.dropped", column = display));
            }
        }
        if changes.is_empty() {
            continue;
        }
        let table = EventTable::new(table.schema, table.name);
        let title = if changes.len() == 1 {
            message!("engine.history.columns.one", table = table.qualified(), change = &changes[0])
        } else {
            message!(
                "engine.history.columns.many",
                n = changes.len(),
                count = culprit_model::i18n::MessageValue::Digits(changes.len().to_string()),
                table = table.qualified()
            )
        };
        out.push(
            ChangeEvent::new(EventKind::Table, EventSource::Scans, &table.object_subject("columns"), at, title)
                .action(EventAction::Changed)
                .table(table)
                .detail(Message::sequence(changes, "; "))
                .between(after),
        );
    }
}

/// The definition of an index. A shared copy shows it without the values in its filter, as a comparison of two databases
/// does. Some engines give the whole statement that creates it, which only the masking of a statement can read.
fn definition(i: &IndexStat) -> Message {
    let text = describe(i);
    match text.get(..7).is_some_and(|start| start.eq_ignore_ascii_case("CREATE ")) {
        true => message!("engine.history.index.statement", statement = text),
        false => message!("engine.history.index.definition", expression = text),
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
    rows: &'a [SearchIndex<'a>],
    common: &CatalogTables<'_>,
) -> BTreeMap<(TableKey, String), &'a SearchIndex<'a>> {
    rows.iter()
        .filter_map(|row| {
            let index = row.index;
            let table = key(&index.schema, &index.table);
            common.contains_key(&table).then(|| ((table, index.name.to_ascii_lowercase()), row))
        })
        .collect()
}

fn indexes<Identity>(
    lists: &Compared<'_, SearchIndex<'_>>,
    common: &CatalogTables<'_>,
    (after, at): (&str, &str),
    out: &mut Vec<ChangeEvent<Identity>>,
    grammar: &GrammarProfile,
) {
    let (ia, ib) = (index_map(lists.before, common), index_map(lists.after, common));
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
        if !lists.came {
            continue;
        }
        // Renames consume one unmatched definition on the same table.
        if lists.went
            && let Some(candidates) = dropped.get_mut(&identity.0)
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
            .detail(definition(i)),
        );
    }
    for i in dropped.into_values().flatten().filter(|_| lists.went).map(|old| old.index) {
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
            .detail(definition(i)),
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
                    .detail(before_after(definition(a), definition(b))),
            );
        }
    }
}

fn describe_fk(fk: &ForeignKey) -> String {
    let mut text = format!(
        "({}) REFERENCES {}({})",
        fk.columns.join(", "),
        qualified_subject(&fk.ref_schema, &fk.ref_table),
        fk.ref_columns.join(", ")
    );
    if let Some(rule) = fk.delete_rule.as_deref().filter(|r| !r.is_empty()) {
        text.push_str(&format!(" ON DELETE {}", rule.to_ascii_uppercase()));
    }
    text
}

fn delete_rule(rule: &str) -> MessageValue {
    MessageValue::name(&format!("ON DELETE {}", rule.to_ascii_uppercase()))
}

fn fk_map<'a>(rows: &'a [ForeignKey], common: &CatalogTables<'_>) -> BTreeMap<ForeignKeyDefinition, &'a ForeignKey> {
    rows.iter()
        .filter(|fk| common.contains_key(&key(&fk.schema, &fk.table)))
        .map(|fk| (ForeignKeyDefinition::from(fk), fk))
        .collect()
}

fn foreign_keys<Identity>(
    lists: &Compared<'_, ForeignKey>,
    common: &CatalogTables<'_>,
    (after, at): (&str, &str),
    out: &mut Vec<ChangeEvent<Identity>>,
) {
    let (fa, fb) = (fk_map(lists.before, common), fk_map(lists.after, common));

    for (key, current) in &fb {
        let previous = fa.get(key);
        let rule_change = previous
            .and_then(|fk| fk.delete_rule.as_deref())
            .zip(current.delete_rule.as_deref())
            .filter(|(a, b)| !a.eq_ignore_ascii_case(b));
        if rule_change.is_none() && (previous.is_some() || !lists.came) {
            continue;
        }
        let owner = EventTable::new(&current.schema, &current.table);
        let table = owner.qualified();
        let (title, action, detail) = match rule_change {
            Some((old, new)) => (
                message!("engine.history.fk.delete_rule", name = &current.name, table = &table),
                EventAction::Changed,
                before_after(delete_rule(old), delete_rule(new)),
            ),
            None => (
                message!("engine.history.fk.added", name = &current.name, table = &table),
                EventAction::Created,
                schema_word(&describe_fk(current)),
            ),
        };
        out.push(object_change(EventKind::Table, (after, at), owner, &current.name, title, action).detail(detail));
    }
    for (k, a) in &fa {
        if lists.went && !fb.contains_key(k) {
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
                .detail(schema_word(&describe_fk(a))),
            );
        }
    }
}

fn con_map<'a>(
    rows: &'a [ConstraintIssue],
    common: &CatalogTables<'_>,
) -> BTreeMap<(TableKey, String), &'a ConstraintIssue> {
    rows.iter()
        .filter(|con| common.contains_key(&key(&con.schema, &con.table)))
        .map(|con| ((key(&con.schema, &con.table), con.name.to_ascii_lowercase()), con))
        .collect()
}

fn constraints<Identity>(
    lists: &Compared<'_, ConstraintIssue>,
    common: &CatalogTables<'_>,
    (after, at): (&str, &str),
    out: &mut Vec<ChangeEvent<Identity>>,
) {
    let (ca, cb) = (con_map(lists.before, common), con_map(lists.after, common));
    let state = |con: &ConstraintIssue| {
        if con.disabled {
            message!("engine.history.constraint.state.disabled")
        } else {
            message!("engine.history.constraint.state.untrusted")
        }
    };

    for (key, current) in &cb {
        let previous = ca.get(key);
        if previous.map_or(!lists.came, |issue| issue.disabled == current.disabled) {
            continue;
        }
        let owner = EventTable::new(&current.schema, &current.table);
        let table = owner.qualified();
        let (title, detail) = if let Some(previous) = previous {
            (
                message!("engine.history.constraint.changed", name = &current.name, table = &table),
                message!("engine.history.before_after", before = state(previous), after = state(current)),
            )
        } else {
            let title = if current.disabled {
                message!("engine.history.constraint.is_disabled", name = &current.name, table = &table)
            } else {
                message!("engine.history.constraint.is_untrusted", name = &current.name, table = &table)
            };
            (title, schema_word(&format!("{:?}", current.kind).to_ascii_uppercase()))
        };
        out.push(
            object_change(EventKind::Table, (after, at), owner, &current.name, title, EventAction::Changed)
                .detail(detail),
        );
    }
    for (k, a) in &ca {
        if lists.went && !cb.contains_key(k) {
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
        return trigger_event_label(events).to_string();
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

fn trigger_map<'a>(
    rows: &'a [Trigger<'a>],
    common: &CatalogTables<'_>,
) -> BTreeMap<(TableKey, String), &'a Trigger<'a>> {
    rows.iter()
        .map(|trigger| ((key(trigger.schema, trigger.table), trigger.name.to_ascii_lowercase()), trigger))
        .filter(|((table, _), _)| common.contains_key(table))
        .collect()
}

fn triggers<Identity>(
    lists: &Compared<'_, Trigger<'_>>,
    common: &CatalogTables<'_>,
    interval: (&str, &str),
    out: &mut Vec<ChangeEvent<Identity>>,
) {
    let (before, after) = (trigger_map(lists.before, common), trigger_map(lists.after, common));
    for (key, current) in &after {
        let previous = before.get(key);
        if previous.map_or(!lists.came, |trigger| !trigger_events_changed(trigger.events, current.events)) {
            continue;
        }
        let table = EventTable::new(current.schema, current.table);
        let events = describe_trigger_events(current.events);
        let (title, action, detail) = if let Some(previous) = previous {
            (
                message!("engine.history.trigger.redefined", name = current.name, table = table.qualified()),
                EventAction::Changed,
                before_after(
                    MessageValue::name(&describe_trigger_events(previous.events)),
                    MessageValue::name(&events),
                ),
            )
        } else {
            (
                message!("engine.history.trigger.created", name = current.name, table = table.qualified()),
                EventAction::Created,
                schema_word(&events),
            )
        };
        out.push(object_change(EventKind::Code, interval, table, current.name, title, action).detail(detail));
    }
    for (key, previous) in &before {
        if lists.went && !after.contains_key(key) {
            let table = EventTable::new(previous.schema, previous.table);
            let title = message!("engine.history.trigger.dropped", name = previous.name, table = table.qualified());
            out.push(
                object_change(EventKind::Code, interval, table, previous.name, title, EventAction::Dropped)
                    .detail(schema_word(&describe_trigger_events(previous.events))),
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
        let first = changed.iter().take(8).map(|(setting, old)| {
            let before = format!("{}: {}", setting.name, setting_text(&old.value));
            before_after(MessageValue::name(&before), MessageValue::name(&setting_text(&setting.value)))
        });
        let first = Message::sequence(first.collect(), "; ");
        return vec![
            ChangeEvent::settings_change(
                None,
                (after, at),
                message!(
                    "engine.history.settings_changed",
                    n = changed.len(),
                    count = culprit_model::i18n::MessageValue::Digits(changed.len().to_string())
                ),
            )
            .detail(message!("engine.history.settings_more", settings = first)),
        ];
    }
    changed
        .into_iter()
        .map(|(setting, old)| {
            let name = &setting.name;
            let from = MessageValue::name(&setting_text(&old.value));
            let to = MessageValue::name(&setting_text(&setting.value));
            ChangeEvent::settings_change(
                Some(name),
                (after, at),
                message!("engine.history.setting_changed", name = name, from = from, to = to),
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
        message!("engine.history.version", from = MessageValue::name(&a), to = MessageValue::name(&b)),
    )
    .action(EventAction::Changed);
    // Upgrades restart the server, which dates them.
    match c.started_at.filter(|started| scan_precedes(after, started)) {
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
    since: HistoryStart<'_>,
    out: &mut Vec<ChangeEvent<Identity>>,
) {
    let Some(started) = c.started_at else { return };
    let Some(t) = epoch(started) else { return };
    let moved = match p.and_then(|p| p.started_at).and_then(epoch) {
        Some(before) => (t - before).abs() > SAME_TIME,
        None => true,
    };
    if !moved || !since.precedes(started) {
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
    let gone = message!("engine.history.usage.gone");
    // The server says itself that all counters started after the scan before.
    if let (Some(from), Some(then)) = (c.counted_from, epoch(p.taken_at))
        && from.at.epoch_seconds() > then + SAME_TIME
    {
        if from.proof == CounterStart::StatisticsReset {
            let title = message!("engine.history.usage.database");
            let event = ChangeEvent::new(EventKind::StatsReset, EventSource::Database, USAGE, from.at.as_str(), title);
            out.push(event.object(USAGE).detail(gone));
        }
        return;
    }
    let every_counter_read = c.catalog.indexes.is_full();
    let fell = |pairs: &[(Option<f64>, Option<f64>)]| {
        pairs.iter().any(|(before, now)| match (before, now) {
            (Some(b), Some(n)) => *n < *b - 0.5,
            // Counted before, nothing now: the row went with the counters.
            (Some(b), None) => every_counter_read && *b > 0.0,
            _ => false,
        })
    };
    let before: BTreeMap<_, _> = p
        .catalog
        .indexes
        .read()
        .iter()
        .map(|row| {
            let i = row.index;
            ((key(&i.schema, &i.table), i.name.to_ascii_lowercase()), i)
        })
        .collect();
    let (mut counted, mut started_over) = (0usize, 0usize);
    let mut tables = BTreeMap::new();
    for i in c.catalog.indexes.read().iter().map(|row| row.index) {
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
    for table in p.catalog.tables.read() {
        earlier.entry(key(table.schema, table.name)).or_insert(table);
    }
    for t in c.catalog.tables.read() {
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
    since: HistoryStart<'_>,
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
    if !since.precedes(reset)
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
    since: HistoryStart<'_>,
    out: &mut Vec<ChangeEvent<Identity>>,
    grammar: &'static GrammarProfile,
) {
    let mut used = BTreeMap::<String, BTreeSet<EventTable>>::new();
    let mut queries: Vec<_> = workload.queries.iter().collect();
    queries.sort_by(|a, b| b.total_time_ms.total_cmp(&a.total_time_ms));
    for q in queries.iter().take(MAX_QUERIES_FOR_STATISTICS) {
        for table in EventTable::mentioned_in(&q.text, grammar) {
            used.entry(table.name.to_ascii_lowercase()).or_default().insert(table);
        }
    }
    if used.is_empty() {
        return;
    }
    let before = p.map(|snapshot| latest_statistics(snapshot, &used)).unwrap_or_default();
    let current = latest_statistics(c, &used);
    out.extend(statistics_changes(current, &before, since));
}

type StatisticsTimes = BTreeMap<TableKey, (EventTable, UtcInstant)>;

/// ANALYZE and individual statistics can name the same table. Keep its newest measured clock.
fn latest_statistics(snapshot: &HistorySnapshot<'_>, used: &BTreeMap<String, BTreeSet<EventTable>>) -> StatisticsTimes {
    let mut latest = StatisticsTimes::new();
    let mut keep = |schema: &str, name: &str, at: &str| {
        let key = key(schema, name);
        let Some(references) = used.get(&key.1) else { return };
        let table = EventTable::new(schema, name);
        if !references.iter().any(|reference| table.referenced_by(reference)) {
            return;
        }
        let Ok(at) = UtcInstant::parse(at) else { return };
        if latest.get(&key).is_none_or(|(_, previous)| *previous < at) {
            latest.insert(key, (table, at));
        }
    };
    for table in snapshot.catalog.tables.read() {
        if let Some(at) = table.last_analyze {
            keep(table.schema, table.name, at);
        }
    }
    for statistic in snapshot.statistics {
        if let Some(at) = &statistic.last_updated {
            keep(&statistic.schema, &statistic.table, at);
        }
    }
    latest
}

fn statistics_changes<Identity>(
    current: StatisticsTimes,
    previous: &StatisticsTimes,
    since: HistoryStart<'_>,
) -> Vec<ChangeEvent<Identity>> {
    let mut changed: Vec<_> = current
        .into_iter()
        .filter_map(|(key, (table, at))| {
            let instant = at.datetime();
            let in_window = since.precedes(at.as_str());
            let advanced = previous.get(&key).is_none_or(|(_, prior)| instant > prior.datetime());
            (in_window && advanced).then_some((instant, table, at))
        })
        .collect();
    changed.sort_by_key(|(instant, ..)| std::cmp::Reverse(*instant));
    changed
        .into_iter()
        .take(MAX_STATISTICS)
        .map(|(_, table, at)| {
            let name = table.qualified();
            ChangeEvent::new(
                EventKind::Statistics,
                EventSource::Database,
                &name,
                at.as_str(),
                message!("engine.history.statistics", table = &name),
            )
            .table(table)
            .minor()
        })
        .collect()
}

#[cfg(test)]
mod tests;
