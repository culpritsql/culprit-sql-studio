//! Portable environment drift between two snapshots of the same engine: tables, columns, indexes,
//! foreign keys, constraints, triggers, settings, and server version.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

use super::comparison::{
    Catalog, Compared, ForeignKeyDefinition, Gaps, List, Side, Table, Trigger, changed_settings, keyed,
    trigger_event_label, trigger_events_changed,
};
use crate::indexes::catalog::{KeyLayout, SearchIndex};
use crate::table_catalog::{TableKey, folded_key as key};
use culprit_check_kit::index_definition::{IndexDefinitionMatch, RedactedFilterComparison};
use culprit_model::{
    EngineId, Environment, Profile, SourceId,
    catalog::{ColumnInfo, ConstraintIssue, ForeignKey, Setting},
    format,
    i18n::{self, Arg, MessageValue, ReportText},
    key, message,
    reports::drift::{Drift, DriftItem, DriftKind, DriftPresence, DriftSide, server_label},
    t,
};

/// Which side lacks an index when synthesizing `CREATE INDEX` SQL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DriftSideId {
    A,
    B,
}

pub struct DriftSnapshot<'a> {
    pub connection: &'a str,
    pub environment: Environment,
    pub engine: &'a EngineId,
    pub product: &'a str,
    pub version: &'a str,
    pub database: &'a str,
    pub taken_at: &'a str,
    pub catalog: Catalog<'a>,
}

impl DriftSnapshot<'_> {
    fn side(&self, unread: impl IntoIterator<Item = List>) -> DriftSide {
        DriftSide {
            connection: self.connection.to_string(),
            environment: self.environment,
            engine: self.engine.clone(),
            product: self.product.to_string(),
            version: self.version.to_string(),
            database: self.database.to_string(),
            taken_at: self.taken_at.to_string(),
            unread: unread.into_iter().map(|list| SourceId::from_static(list.id())).collect(),
        }
    }
}

pub struct DriftInput<'a> {
    pub a: &'a DriftSnapshot<'a>,
    pub b: &'a DriftSnapshot<'a>,
    pub profiles: (&'a Profile, &'a Profile),
    /// Measurement settings excluded from configuration drift comparisons, supplied by the engine policy.
    pub non_config_settings: &'a [&'a str],
    /// Synthesize `CREATE INDEX` SQL on the target side lacking the index from `(source_side, source_index_pos)`.
    pub create_index_sql: &'a dyn Fn(DriftSideId, usize) -> Option<culprit_model::SuggestedSql>,
}

pub fn drift(input: DriftInput<'_>) -> Drift {
    let (sa, sb) = (input.a, input.b);
    let names = Names { a: sa.connection, b: sb.connection };
    if sa.engine != sb.engine {
        let title: ReportText = message!(
            "view.drift.engines_differ",
            a = shown(names.a),
            engine_a = shown(input.profiles.0.label()),
            b = shown(names.b),
            engine_b = shown(input.profiles.1.label())
        )
        .into();
        return Drift {
            a: sa.side([]),
            b: sb.side([]),
            summary: title.clone(),
            items: vec![DriftItem {
                kind: DriftKind::Version,
                presence: DriftPresence::Different,
                subject: "engine".into(),
                title,
                a: Some(input.profiles.0.label().into()),
                b: Some(input.profiles.1.label().into()),
                sql: None,
                sql_for: None,
            }],
        };
    }

    let mut items = Vec::new();
    let mut gaps = Gaps::default();
    let (a, b) = (&sa.catalog, &sb.catalog);
    let names_of = |tables: &[_]| keyed(tables).into_iter().map(|(key, row)| (key, row.qualified())).collect();
    let (tables_a, tables_b): (BTreeMap<_, _>, BTreeMap<_, _>) = match gaps.compare(&a.tables, &b.tables) {
        Some(lists) => {
            let (ta, tb) = (names_of(lists.before), names_of(lists.after));
            tables(&names, (a, b), (&ta, &tb), &lists, &mut items);
            (ta, tb)
        }
        None => Default::default(),
    };
    let shared = |schema: &str, table: &str| {
        let key = key(schema, table);
        tables_a.contains_key(&key) && tables_b.contains_key(&key)
    };
    if let Some(lists) = gaps.compare(&a.columns, &b.columns) {
        columns(&names, &lists, &tables_a, &tables_b, &mut items);
    }
    if let Some(lists) = gaps.compare(&a.indexes, &b.indexes) {
        indexes(&names, &input, &lists, &tables_a, &tables_b, &mut items);
    }
    if let Some(lists) = gaps.compare(&a.foreign_keys, &b.foreign_keys) {
        foreign_keys(&names, &lists, shared, &mut items);
    }
    if let Some(lists) = gaps.compare(&a.constraints, &b.constraints) {
        constraints(&names, &lists, shared, &mut items);
    }
    if let Some(lists) = gaps.compare(&a.triggers, &b.triggers) {
        triggers(&names, &lists, shared, &mut items);
    }
    if let Some(lists) = gaps.compare(&a.settings, &b.settings) {
        settings(&names, &lists, input.non_config_settings, &mut items);
    }
    if sa.version != sb.version {
        let (va, vb) = (server_label(sa.product, sa.version), server_label(sb.product, sb.version));
        items.push(DriftItem {
            kind: DriftKind::Version,
            presence: DriftPresence::Different,
            subject: "version".into(),
            title: message!(
                "view.drift.version",
                a = shown(names.a),
                version_a = shown(&va),
                b = shown(names.b),
                version_b = shown(&vb)
            )
            .into(),
            a: Some(va),
            b: Some(vb),
            sql: None,
            sql_for: None,
        });
    }
    items.sort_by(|x, y| {
        x.kind
            .cmp(&y.kind)
            .then((x.presence == DriftPresence::Renamed).cmp(&(y.presence == DriftPresence::Renamed)))
            .then(x.subject.to_ascii_lowercase().cmp(&y.subject.to_ascii_lowercase()))
    });
    let summary = ReportText::worded(|| summarize(&items, &gaps, &names));
    Drift { a: sa.side(gaps.on(Side::Before)), b: sb.side(gaps.on(Side::After)), summary, items }
}

struct Names<'a> {
    a: &'a str,
    b: &'a str,
}

/// A name, a type or a setting's value, which every copy of the comparison shows.
fn shown(text: impl AsRef<str>) -> MessageValue {
    MessageValue::name(text.as_ref())
}

fn tables(
    n: &Names<'_>,
    (a, b): (&Catalog<'_>, &Catalog<'_>),
    (ta, tb): (&BTreeMap<TableKey, String>, &BTreeMap<TableKey, String>),
    lists: &Compared<'_, Table<'_>>,
    items: &mut Vec<DriftItem>,
) {
    let describe = |catalog: &Catalog<'_>, k: &TableKey| {
        let t = catalog.tables.read().iter().find(|t| &key(t.schema, t.name) == k)?;
        if catalog.indexes.is_unread() {
            return t.rows.map(|rows| t!("view.drift.table_rows", rows = format::count(rows)));
        }
        let indexes =
            catalog.indexes.read().iter().filter(|row| &key(&row.index.schema, &row.index.table) == k).count();
        Some(match t.rows {
            Some(rows) => {
                t!(
                    "view.drift.table_shape",
                    n = indexes,
                    count = format::digits(indexes.to_string()),
                    rows = format::count(rows)
                )
            }
            None => t!("view.drift.table_shape_unknown_rows", n = indexes, count = format::digits(indexes.to_string())),
        })
    };
    for (k, name) in ta.iter().filter(|(k, _)| lists.went && !tb.contains_key(*k)) {
        items.push(DriftItem {
            kind: DriftKind::Table,
            presence: DriftPresence::OnlyA,
            subject: name.clone(),
            title: message!("view.drift.only_in", subject = name, has = shown(n.a), lacks = shown(n.b)).into(),
            a: describe(a, k),
            b: None,
            sql: None,
            sql_for: None,
        });
    }
    for (k, name) in tb.iter().filter(|(k, _)| lists.came && !ta.contains_key(*k)) {
        items.push(DriftItem {
            kind: DriftKind::Table,
            presence: DriftPresence::OnlyB,
            subject: name.clone(),
            title: message!("view.drift.only_in", subject = name, has = shown(n.b), lacks = shown(n.a)).into(),
            a: None,
            b: describe(b, k),
            sql: None,
            sql_for: None,
        });
    }
}

fn columns(
    n: &Names<'_>,
    lists: &Compared<'_, ColumnInfo>,
    ta: &BTreeMap<TableKey, String>,
    tb: &BTreeMap<TableKey, String>,
    items: &mut Vec<DriftItem>,
) {
    let (ca, cb) = (columns_by_table(lists.before), columns_by_table(lists.after));
    let shape = |c: &ColumnInfo| format!("{}{}", c.data_type, if c.nullable { " NULL" } else { " NOT NULL" });
    for (table, display) in ta.iter().filter(|(k, _)| tb.contains_key(*k)) {
        let (Some(cols_a), Some(cols_b)) = (ca.get(table), cb.get(table)) else { continue };
        for (name, col) in cols_a {
            let subject = format!("{display}.{}", col.name);
            match cols_b.get(name) {
                None if !lists.went => {}
                None => items.push(DriftItem {
                    kind: DriftKind::Column,
                    presence: DriftPresence::OnlyA,
                    title: message!("view.drift.only_in", subject = &subject, has = shown(n.a), lacks = shown(n.b))
                        .into(),
                    subject,
                    a: Some(shape(col)),
                    b: None,
                    sql: None,
                    sql_for: None,
                }),
                Some(other) if !same_type(&col.data_type, &other.data_type) => items.push(DriftItem {
                    kind: DriftKind::Column,
                    presence: DriftPresence::Different,
                    title: message!(
                        "view.drift.column_type",
                        column = &subject,
                        type_a = shown(&col.data_type),
                        a = shown(n.a),
                        type_b = shown(&other.data_type),
                        b = shown(n.b)
                    )
                    .into(),
                    subject,
                    a: Some(shape(col)),
                    b: Some(shape(other)),
                    sql: None,
                    sql_for: None,
                }),
                Some(other) if col.nullable != other.nullable => items.push(DriftItem {
                    kind: DriftKind::Column,
                    presence: DriftPresence::Different,
                    title: message!(
                        "view.drift.column_nullable",
                        column = &subject,
                        has = shown(if col.nullable { n.a } else { n.b }),
                        lacks = shown(if col.nullable { n.b } else { n.a })
                    )
                    .into(),
                    subject,
                    a: Some(shape(col)),
                    b: Some(shape(other)),
                    sql: None,
                    sql_for: None,
                }),
                Some(_) => {}
            }
        }
        for col in cols_b.iter().filter(|(name, _)| lists.came && !cols_a.contains_key(*name)).map(|(_, c)| c) {
            let subject = format!("{display}.{}", col.name);
            items.push(DriftItem {
                kind: DriftKind::Column,
                presence: DriftPresence::OnlyB,
                title: message!("view.drift.only_in", subject = &subject, has = shown(n.b), lacks = shown(n.a)).into(),
                subject,
                a: None,
                b: Some(shape(col)),
                sql: None,
                sql_for: None,
            });
        }
    }
}

fn columns_by_table(rows: &[ColumnInfo]) -> BTreeMap<TableKey, BTreeMap<String, &ColumnInfo>> {
    let mut m: BTreeMap<TableKey, BTreeMap<String, &ColumnInfo>> = BTreeMap::new();
    for c in rows {
        m.entry(key(&c.schema, &c.table)).or_default().insert(c.name.to_ascii_lowercase(), c);
    }
    m
}

fn definition(row: &SearchIndex<'_>) -> String {
    let i = row.index;
    let cols: Vec<String> = i
        .columns
        .iter()
        .enumerate()
        .map(|(idx, c)| match i.opclasses.as_deref().and_then(|ops| ops.get(idx)).filter(|o| !o.is_empty()) {
            Some(op) => format!("{c} {op}"),
            None => c.clone(),
        })
        .collect();
    let mut out = format!("({})", cols.join(", "));
    match row.layout {
        KeyLayout::HashGroup([]) => out.push_str(" RANGE SHARDED"),
        KeyLayout::HashGroup(keys) => out.push_str(&format!(" HASH ({})", keys.join(", "))),
        KeyLayout::Ordered | KeyLayout::Unknown => {}
    }
    if !i.include.is_empty() {
        out.push_str(&format!(" INCLUDE ({})", i.include.join(", ")));
    }
    if i.is_primary_key {
        out.push_str(" PRIMARY KEY");
    } else if i.is_unique {
        out.push_str(" UNIQUE");
    }
    if i.is_clustered && !i.is_primary_key {
        out.push_str(" CLUSTERED");
    }
    if let Some(filter) = &i.filter {
        out.push_str(&format!(" WHERE {filter}"));
    }
    if i.is_disabled {
        out.push_str(" DISABLED");
    }
    out
}

type PositionedIndex<'a> = (usize, &'a SearchIndex<'a>);

fn indexes_by_table<'a>(rows: &'a [SearchIndex<'a>]) -> BTreeMap<TableKey, Vec<PositionedIndex<'a>>> {
    let mut by_table = BTreeMap::<_, Vec<_>>::new();
    for (position, row) in rows.iter().enumerate() {
        by_table.entry(key(&row.index.schema, &row.index.table)).or_default().push((position, row));
    }
    by_table
}

fn indexes(
    n: &Names<'_>,
    input: &DriftInput<'_>,
    lists: &Compared<'_, SearchIndex<'_>>,
    ta: &BTreeMap<TableKey, String>,
    tb: &BTreeMap<TableKey, String>,
    items: &mut Vec<DriftItem>,
) {
    // Index changes only compare definitions on the same table. Keep the
    // original ordinal for the engine binding that grants creation advice.
    let a = indexes_by_table(lists.before);
    let b = indexes_by_table(lists.after);
    for table in ta.keys().filter(|table| tb.contains_key(*table)) {
        let left = a.get(table).map_or(&[][..], Vec::as_slice);
        let right = b.get(table).map_or(&[][..], Vec::as_slice);
        compare_table_indexes(n, input, (left, right), (lists.came, lists.went), items);
    }
}

fn compare_table_indexes(
    n: &Names<'_>,
    input: &DriftInput<'_>,
    (ia, ib): (&[PositionedIndex<'_>], &[PositionedIndex<'_>]),
    (came, went): (bool, bool),
    items: &mut Vec<DriftItem>,
) {
    let mut matched_a: BTreeSet<usize> = BTreeSet::new();
    let mut matched_b: BTreeSet<usize> = BTreeSet::new();

    let grammar = input.profiles.0.grammar();
    let compare =
        |a: &SearchIndex<'_>, b: &SearchIndex<'_>| a.compare_definition(b, grammar, RedactedFilterComparison::Drift);
    for (x, &(_, i)) in ia.iter().enumerate() {
        if let Some(y) = ib
            .iter()
            .enumerate()
            .position(|(y, &(_, j))| !matched_b.contains(&y) && compare(i, j) == IndexDefinitionMatch::Same)
        {
            matched_a.insert(x);
            matched_b.insert(y);
            let (_, j) = ib[y];
            if !i.index.name.eq_ignore_ascii_case(&j.index.name) {
                items.push(DriftItem {
                    kind: DriftKind::Index,
                    presence: DriftPresence::Renamed,
                    subject: format!("{}.{}", i.index.qualified_table(), i.index.name),
                    title: message!(
                        "view.drift.index_renamed",
                        table = i.index.qualified_table(),
                        index_a = shown(&i.index.name),
                        a = shown(n.a),
                        index_b = shown(&j.index.name),
                        b = shown(n.b)
                    )
                    .into(),
                    a: Some(format!("{} {}", i.index.name, definition(i))),
                    b: Some(format!("{} {}", j.index.name, definition(j))),
                    sql: None,
                    sql_for: None,
                });
            }
        }
    }
    // Same-name indexes are paired even when some definition evidence is missing.
    let unmatched: Vec<usize> = (0..ia.len()).filter(|x| !matched_a.contains(x)).collect();
    for x in unmatched {
        let (_, i) = ia[x];
        let same_name = ib
            .iter()
            .enumerate()
            .position(|(y, &(_, j))| !matched_b.contains(&y) && i.index.name.eq_ignore_ascii_case(&j.index.name));
        if let Some(y) = same_name {
            matched_a.insert(x);
            matched_b.insert(y);
            let (_, j) = ib[y];
            if compare(i, j) != IndexDefinitionMatch::Different {
                continue;
            }
            items.push(DriftItem {
                kind: DriftKind::Index,
                presence: DriftPresence::Different,
                subject: format!("{}.{}", i.index.qualified_table(), i.index.name),
                title: message!(
                    "view.drift.index_different",
                    index = &i.index.name,
                    table = i.index.qualified_table(),
                    definition_a = definition(i),
                    a = shown(n.a),
                    definition_b = definition(j),
                    b = shown(n.b)
                )
                .into(),
                a: Some(definition(i)),
                b: Some(definition(j)),
                sql: None,
                sql_for: None,
            });
        }
    }
    for (_, &(ai, i)) in ia.iter().enumerate().filter(|(x, _)| went && !matched_a.contains(x)) {
        items.push(missing_index(i, n.a, n.b, (input.create_index_sql)(DriftSideId::A, ai), DriftPresence::OnlyA));
    }
    for (_, &(bi, j)) in ib.iter().enumerate().filter(|(y, _)| came && !matched_b.contains(y)) {
        items.push(missing_index(j, n.b, n.a, (input.create_index_sql)(DriftSideId::B, bi), DriftPresence::OnlyB));
    }
}

/// `index` exists in `has` and not in `lacks`.
fn missing_index(
    row: &SearchIndex<'_>,
    has: &str,
    lacks: &str,
    sql: Option<culprit_model::SuggestedSql>,
    presence: DriftPresence,
) -> DriftItem {
    let index = row.index;
    let (table, keys) = (index.qualified_table(), index.key_names().join(", "));
    let title = if index.is_primary_key {
        message!("view.drift.missing_primary_key", table = table, keys = keys, has = shown(has), lacks = shown(lacks))
    } else if index.is_unique {
        message!("view.drift.missing_unique_index", table = table, keys = keys, has = shown(has), lacks = shown(lacks))
    } else {
        message!("view.drift.missing_index", table = table, keys = keys, has = shown(has), lacks = shown(lacks))
    };
    let definition = format!("{} {}", index.name, definition(row));
    let (a, b) = if presence == DriftPresence::OnlyA { (Some(definition), None) } else { (None, Some(definition)) };
    DriftItem {
        kind: DriftKind::Index,
        presence,
        subject: format!("{}.{}", index.qualified_table(), index.name),
        title: title.into(),
        a,
        b,
        sql_for: sql.as_ref().map(|_| lacks.to_string()),
        sql,
    }
}

/// Column types compare without optional integer display widths (such as `int(11)` vs `int`), while preserving
/// single-byte display widths such as `tinyint(1)`.
pub fn same_type(a: &str, b: &str) -> bool {
    fn plain(t: &str) -> String {
        let lower = t.trim().to_ascii_lowercase();
        for int in ["bigint", "mediumint", "smallint", "integer", "int"] {
            if let Some(rest) = lower.strip_prefix(int)
                && let Some(after) = rest.strip_prefix('(')
                && let Some(close) = after.find(')')
                && after[..close].chars().all(|c| c.is_ascii_digit())
            {
                return format!("{int}{}", &after[close + 1..]);
            }
        }
        lower
    }
    plain(a) == plain(b)
}

fn settings(n: &Names<'_>, lists: &Compared<'_, Setting>, non_config_settings: &[&str], items: &mut Vec<DriftItem>) {
    for (s, other) in changed_settings(lists.before, lists.after, non_config_settings) {
        items.push(DriftItem {
            kind: DriftKind::Setting,
            presence: DriftPresence::Different,
            subject: s.name.clone(),
            title: message!(
                "view.drift.setting",
                setting = &s.name,
                value_a = shown(&s.value),
                a = shown(n.a),
                value_b = shown(&other.value),
                b = shown(n.b)
            )
            .into(),
            a: Some(s.value.clone()),
            b: Some(other.value.clone()),
            sql: None,
            sql_for: None,
        });
    }
}

fn foreign_keys(
    n: &Names<'_>,
    lists: &Compared<'_, ForeignKey>,
    shared: impl Fn(&str, &str) -> bool,
    items: &mut Vec<DriftItem>,
) {
    let shared = |fk: &&ForeignKey| shared(&fk.schema, &fk.table);
    let fk_desc = |fk: &ForeignKey| {
        let base =
            format!("({}) -> {}.{}({})", fk.columns.join(", "), fk.ref_schema, fk.ref_table, fk.ref_columns.join(", "));
        match fk.delete_rule.as_deref() {
            Some(rule) => format!("{base} ON DELETE {rule}"),
            None => base,
        }
    };
    let fks_b: Vec<_> = lists.after.iter().filter(shared).collect();
    let mut candidates: HashMap<_, VecDeque<usize>> = HashMap::new();
    for (pos, &fk) in fks_b.iter().enumerate() {
        candidates.entry(ForeignKeyDefinition::from(fk)).or_default().push_back(pos);
    }
    let mut matched_b = BTreeSet::new();
    for fk_a in lists.before.iter().filter(shared) {
        let table_display = format!("{}.{}", fk_a.schema, fk_a.table);
        if let Some(pos) = candidates.get_mut(&ForeignKeyDefinition::from(fk_a)).and_then(VecDeque::pop_front) {
            matched_b.insert(pos);
            let fk_b = fks_b[pos];
            if fk_a.delete_rule.is_some() || fk_b.delete_rule.is_some() {
                let ra = fk_a.delete_rule.as_deref().unwrap_or("NO ACTION");
                let rb = fk_b.delete_rule.as_deref().unwrap_or("NO ACTION");
                if !ra.eq_ignore_ascii_case(rb) {
                    items.push(DriftItem {
                        kind: DriftKind::Table,
                        presence: DriftPresence::Different,
                        subject: format!("{table_display}.{}", fk_a.name),
                        title: message!(
                            "view.drift.foreign_key_delete_rule",
                            key = &fk_a.name,
                            table = &table_display,
                            rule_a = shown(ra),
                            a = shown(n.a),
                            rule_b = shown(rb),
                            b = shown(n.b)
                        )
                        .into(),
                        a: Some(fk_desc(fk_a)),
                        b: Some(fk_desc(fk_b)),
                        sql: None,
                        sql_for: None,
                    });
                }
            }
        } else if lists.went {
            items.push(DriftItem {
                kind: DriftKind::Table,
                presence: DriftPresence::OnlyA,
                subject: format!("{table_display}.{}", fk_a.name),
                title: message!(
                    "view.drift.foreign_key_only_in",
                    table = &table_display,
                    key = &fk_a.name,
                    definition = shown(fk_desc(fk_a)),
                    has = shown(n.a),
                    lacks = shown(n.b)
                )
                .into(),
                a: Some(fk_desc(fk_a)),
                b: None,
                sql: None,
                sql_for: None,
            });
        }
    }
    for (idx, fk_b) in fks_b.iter().enumerate() {
        if !lists.came || matched_b.contains(&idx) {
            continue;
        }
        let table_display = format!("{}.{}", fk_b.schema, fk_b.table);
        items.push(DriftItem {
            kind: DriftKind::Table,
            presence: DriftPresence::OnlyB,
            subject: format!("{table_display}.{}", fk_b.name),
            title: message!(
                "view.drift.foreign_key_only_in",
                table = &table_display,
                key = &fk_b.name,
                definition = shown(fk_desc(fk_b)),
                has = shown(n.b),
                lacks = shown(n.a)
            )
            .into(),
            a: None,
            b: Some(fk_desc(fk_b)),
            sql: None,
            sql_for: None,
        });
    }
}

fn constraints(
    n: &Names<'_>,
    lists: &Compared<'_, ConstraintIssue>,
    shared: impl Fn(&str, &str) -> bool,
    items: &mut Vec<DriftItem>,
) {
    let state_label = |c: &ConstraintIssue| {
        if c.disabled {
            t!("view.drift.constraint_state.disabled")
        } else {
            t!("view.drift.constraint_state.untrusted")
        }
    };
    let named = |rows: &'_ [ConstraintIssue]| -> BTreeMap<(TableKey, String), ConstraintIssue> {
        rows.iter()
            .filter(|c| shared(&c.schema, &c.table))
            .map(|c| ((key(&c.schema, &c.table), c.name.to_ascii_lowercase()), c.clone()))
            .collect()
    };
    let (ca, cb) = (named(lists.before), named(lists.after));
    for (k, c) in &ca {
        if lists.went && !cb.contains_key(k) {
            let subject = format!("{}.{}.{}", c.schema, c.table, c.name);
            let table = format!("{}.{}", c.schema, c.table);
            items.push(DriftItem {
                kind: DriftKind::Table,
                presence: DriftPresence::Different,
                title: if c.disabled {
                    message!(
                        "view.drift.constraint_disabled_in_a",
                        constraint = shown(&c.name),
                        table = table,
                        a = shown(n.a),
                        b = shown(n.b)
                    )
                    .into()
                } else {
                    message!(
                        "view.drift.constraint_untrusted_in_a",
                        constraint = shown(&c.name),
                        table = table,
                        a = shown(n.a),
                        b = shown(n.b)
                    )
                    .into()
                },
                subject,
                a: Some(state_label(c)),
                b: Some(t!("view.drift.constraint_state.validated")),
                sql: None,
                sql_for: None,
            });
        }
    }
    for (k, c) in &cb {
        if lists.came && !ca.contains_key(k) {
            let subject = format!("{}.{}.{}", c.schema, c.table, c.name);
            let table = format!("{}.{}", c.schema, c.table);
            items.push(DriftItem {
                kind: DriftKind::Table,
                presence: DriftPresence::Different,
                title: if c.disabled {
                    message!(
                        "view.drift.constraint_disabled_in_b",
                        constraint = shown(&c.name),
                        table = table,
                        a = shown(n.a),
                        b = shown(n.b)
                    )
                    .into()
                } else {
                    message!(
                        "view.drift.constraint_untrusted_in_b",
                        constraint = shown(&c.name),
                        table = table,
                        a = shown(n.a),
                        b = shown(n.b)
                    )
                    .into()
                },
                subject,
                a: Some(t!("view.drift.constraint_state.validated")),
                b: Some(state_label(c)),
                sql: None,
                sql_for: None,
            });
        }
    }
}

fn triggers(
    n: &Names<'_>,
    lists: &Compared<'_, Trigger<'_>>,
    shared: impl Fn(&str, &str) -> bool,
    items: &mut Vec<DriftItem>,
) {
    let named = |rows: &[Trigger<'_>]| -> BTreeMap<(TableKey, String), (String, String)> {
        rows.iter()
            .filter(|t| shared(t.schema, t.table))
            .map(|t| {
                let subject = format!("{}.{}.{}", t.schema, t.table, t.name);
                ((key(t.schema, t.table), t.name.to_ascii_lowercase()), (subject, t.events.to_owned()))
            })
            .collect()
    };
    let (tr_a, tr_b) = (named(lists.before), named(lists.after));
    for (k, (subject, ev_a)) in &tr_a {
        match tr_b.get(k) {
            None if !lists.went => {}
            None => {
                let ev_a = trigger_event_label(ev_a);
                items.push(DriftItem {
                    kind: DriftKind::Table,
                    presence: DriftPresence::OnlyA,
                    subject: subject.clone(),
                    title: message!(
                        "view.drift.trigger_only_in",
                        trigger = shown(subject),
                        events = shown(ev_a),
                        has = shown(n.a),
                        lacks = shown(n.b)
                    )
                    .into(),
                    a: Some(t!("view.drift.trigger_value", events = ev_a)),
                    b: None,
                    sql: None,
                    sql_for: None,
                })
            }
            Some((_, ev_b)) if trigger_events_changed(ev_a, ev_b) => items.push(DriftItem {
                kind: DriftKind::Table,
                presence: DriftPresence::Different,
                subject: subject.clone(),
                title: message!(
                    "view.drift.trigger_events",
                    trigger = shown(subject),
                    events_a = shown(ev_a),
                    a = shown(n.a),
                    events_b = shown(ev_b),
                    b = shown(n.b)
                )
                .into(),
                a: Some(t!("view.drift.trigger_value", events = ev_a)),
                b: Some(t!("view.drift.trigger_value", events = ev_b)),
                sql: None,
                sql_for: None,
            }),
            Some(_) => {}
        }
    }
    for (k, (subject, ev_b)) in &tr_b {
        if lists.came && !tr_a.contains_key(k) {
            let ev_b = trigger_event_label(ev_b);
            items.push(DriftItem {
                kind: DriftKind::Table,
                presence: DriftPresence::OnlyB,
                subject: subject.clone(),
                title: message!(
                    "view.drift.trigger_only_in",
                    trigger = shown(subject),
                    events = shown(ev_b),
                    has = shown(n.b),
                    lacks = shown(n.a)
                )
                .into(),
                a: None,
                b: Some(t!("view.drift.trigger_value", events = ev_b)),
                sql: None,
                sql_for: None,
            });
        }
    }
}

/// What differs, and which lists a difference could be missing from.
fn summarize(items: &[DriftItem], gaps: &Gaps, names: &Names<'_>) -> String {
    let real: Vec<&DriftItem> = items.iter().filter(|i| i.presence != DriftPresence::Renamed).collect();
    let renamed = items.len() - real.len();
    let counted = |noun: &str, n: usize| {
        i18n::t(noun, &[("n", Arg::Number(n as f64)), ("count", Arg::Text(format::digits(n.to_string())))])
    };
    let mut parts = Vec::new();
    for (kind, noun) in [
        (DriftKind::Index, key!("view.drift.count.index")),
        (DriftKind::Table, key!("view.drift.count.table")),
        (DriftKind::Column, key!("view.drift.count.column")),
        (DriftKind::Setting, key!("view.drift.count.setting")),
        (DriftKind::Version, key!("view.drift.count.version")),
    ] {
        let count = real.iter().filter(|i| i.kind == kind).count();
        if count > 0 {
            parts.push(counted(noun, count));
        }
    }
    let mut summary = vec![if real.is_empty() {
        t!("view.drift.none")
    } else {
        t!(
            "view.drift.differences",
            n = real.len(),
            count = format::digits(real.len().to_string()),
            parts = format::list(&parts)
        )
    }];
    if renamed > 0 {
        summary.push(t!("view.drift.renamed", n = renamed, count = format::digits(renamed.to_string())));
    }
    for (side, connection) in [(Side::Before, names.a), (Side::After, names.b)] {
        let lists: Vec<String> = gaps.on(side).map(|list| list.name().render()).collect();
        if !lists.is_empty() {
            summary.push(t!("view.drift.not_compared", connection = connection, lists = format::list(&lists)));
        }
    }
    summary.join(" ")
}

#[cfg(test)]
mod tests;
