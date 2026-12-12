//! Portable environment drift between two snapshots of the same engine: tables, columns, indexes,
//! foreign keys, constraints, triggers, settings, and server version.

use std::collections::{BTreeMap, BTreeSet};

use culprit_check_kit::index_definition::{
    IndexDefinition, IndexDefinitionMatch, RedactedFilterComparison, compare_index_definition,
};
use culprit_model::{
    EngineId, Environment, Profile,
    catalog::{ColumnInfo, ConstraintIssue, ForeignKey, Setting},
    format,
    i18n::{self, Arg},
    key, t,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum DriftKindOutput {
    Index,
    Table,
    Column,
    Setting,
    Version,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DriftPresenceOutput {
    OnlyA,
    OnlyB,
    Different,
    Renamed,
}

#[derive(Clone, Debug)]
pub struct DriftSideOutput {
    pub connection: String,
    pub environment: Environment,
    pub engine: EngineId,
    pub product: String,
    pub version: String,
    pub database: String,
    pub taken_at: String,
}

#[derive(Clone, Debug)]
pub struct DriftItemOutput {
    pub kind: DriftKindOutput,
    pub presence: DriftPresenceOutput,
    pub subject: String,
    pub title: String,
    pub a: Option<String>,
    pub b: Option<String>,
    pub sql: Option<culprit_model::SuggestedSql>,
    pub sql_for: Option<String>,
}

#[derive(Clone, Debug)]
pub struct DriftOutput {
    pub a: DriftSideOutput,
    pub b: DriftSideOutput,
    pub summary: String,
    pub items: Vec<DriftItemOutput>,
}

/// Which side lacks an index when synthesizing `CREATE INDEX` SQL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DriftSideId {
    A,
    B,
}

pub struct DriftTable<'a> {
    pub schema: &'a str,
    pub name: &'a str,
    pub rows: Option<f64>,
    pub triggers: Vec<(&'a str, &'a str)>,
}

impl DriftTable<'_> {
    fn qualified(&self) -> String {
        format!("{}.{}", self.schema, self.name)
    }
}

pub struct DriftIndex<'a> {
    pub schema: &'a str,
    pub table: &'a str,
    pub name: &'a str,
    pub kind: &'a str,
    pub columns: &'a [String],
    pub key_names: Vec<&'a str>,
    pub opclasses: Option<&'a [String]>,
    pub include: &'a [String],
    pub filter: Option<&'a str>,
    pub has_filter_facts: bool,
    pub is_unique: bool,
    pub is_primary_key: bool,
    pub is_clustered: bool,
    pub is_disabled: bool,
    /// Optional engine-formatted sharding clause appended to the rendered definition (e.g. range/hash sharding).
    pub sharding_clause: Option<String>,
}

impl<'a> DriftIndex<'a> {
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

pub struct DriftSnapshot<'a> {
    pub connection: &'a str,
    pub environment: Environment,
    pub engine: &'a EngineId,
    pub product: &'a str,
    pub version: &'a str,
    pub database: &'a str,
    pub taken_at: &'a str,
    pub tables: &'a [DriftTable<'a>],
    pub columns: &'a [ColumnInfo],
    pub indexes: &'a [DriftIndex<'a>],
    pub foreign_keys: &'a [ForeignKey],
    pub constraints: &'a [ConstraintIssue],
    pub settings: &'a [Setting],
}

impl DriftSnapshot<'_> {
    fn side(&self) -> DriftSideOutput {
        DriftSideOutput {
            connection: self.connection.to_string(),
            environment: self.environment,
            engine: self.engine.clone(),
            product: self.product.to_string(),
            version: self.version.to_string(),
            database: self.database.to_string(),
            taken_at: self.taken_at.to_string(),
        }
    }

    fn setting(&self, name: &str) -> Option<&Setting> {
        self.settings.iter().find(|s| s.name.eq_ignore_ascii_case(name))
    }
}

pub struct DriftInput<'a> {
    pub a: &'a DriftSnapshot<'a>,
    pub b: &'a DriftSnapshot<'a>,
    pub profiles: (&'a Profile, &'a Profile),
    /// Measurement settings excluded from configuration drift comparisons, supplied by the engine policy.
    pub non_config_settings: &'a [&'a str],
    /// Engine-native sharding comparison for two indexes (`(a_index_pos, b_index_pos)`).
    pub compare_sharding: &'a dyn Fn(usize, usize) -> IndexDefinitionMatch,
    /// Synthesize `CREATE INDEX` SQL on the target side lacking the index from `(source_side, source_index_pos)`.
    pub create_index_sql: &'a dyn Fn(DriftSideId, usize) -> Option<culprit_model::SuggestedSql>,
}

/// Product and version without repeating a version string already contained in `product`.
pub fn server_label(product: &str, version: &str) -> String {
    let (first, rest) = version.split_once(' ').unwrap_or((version, ""));
    let product_version = product.rsplit(' ').next().unwrap_or_default();
    let said = product.ends_with(first)
        || (product_version.chars().any(|c| c.is_ascii_digit()) && first.starts_with(product_version));
    match (said, rest.is_empty()) {
        (true, true) => product.to_string(),
        (true, false) => format!("{product} {rest}"),
        (false, _) => format!("{product} {version}"),
    }
}

pub fn drift(input: DriftInput<'_>) -> DriftOutput {
    let (sa, sb) = (input.a, input.b);
    let names = Names { a: sa.connection, b: sb.connection };
    if sa.engine != sb.engine {
        let title = t!(
            "view.drift.engines_differ",
            a = names.a,
            engine_a = input.profiles.0.label(),
            b = names.b,
            engine_b = input.profiles.1.label()
        );
        return DriftOutput {
            a: sa.side(),
            b: sb.side(),
            summary: title.clone(),
            items: vec![DriftItemOutput {
                kind: DriftKindOutput::Version,
                presence: DriftPresenceOutput::Different,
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
    let tables_a = table_set(sa);
    let tables_b = table_set(sb);
    tables(&names, sa, sb, &tables_a, &tables_b, &mut items);
    // The side that read no columns, or no indexes, where the other did: not compared.
    let without =
        |a_empty: bool, b_empty: bool| (a_empty != b_empty).then_some(if a_empty { names.a } else { names.b });
    let no_columns = without(sa.columns.is_empty(), sb.columns.is_empty());
    let no_indexes = without(sa.indexes.is_empty(), sb.indexes.is_empty());
    if no_columns.is_none() {
        columns(&names, sa, sb, &tables_a, &tables_b, &mut items);
    }
    if no_indexes.is_none() {
        indexes(&names, &input, &tables_a, &tables_b, &mut items);
    }
    foreign_keys(&names, sa, sb, &tables_a, &tables_b, &mut items);
    constraints(&names, sa, sb, &tables_a, &tables_b, &mut items);
    triggers(&names, sa, sb, &tables_a, &tables_b, &mut items);
    settings(&names, sa, sb, input.non_config_settings, &mut items);
    if sa.version != sb.version {
        let (va, vb) = (server_label(sa.product, sa.version), server_label(sb.product, sb.version));
        items.push(DriftItemOutput {
            kind: DriftKindOutput::Version,
            presence: DriftPresenceOutput::Different,
            subject: "version".into(),
            title: t!("view.drift.version", a = names.a, version_a = &va, b = names.b, version_b = &vb),
            a: Some(va),
            b: Some(vb),
            sql: None,
            sql_for: None,
        });
    }
    items.sort_by(|x, y| {
        x.kind
            .cmp(&y.kind)
            .then((x.presence == DriftPresenceOutput::Renamed).cmp(&(y.presence == DriftPresenceOutput::Renamed)))
            .then(x.subject.to_ascii_lowercase().cmp(&y.subject.to_ascii_lowercase()))
    });
    let mut summary = vec![summarize(&items)];
    summary.extend(match (no_columns, no_indexes) {
        (Some(columns), Some(indexes)) => {
            Some(t!("view.drift.not_compared_both", columns = columns, indexes = indexes))
        }
        (Some(connection), None) => Some(t!("view.drift.not_compared_columns", connection = connection)),
        (None, Some(connection)) => Some(t!("view.drift.not_compared_indexes", connection = connection)),
        (None, None) => None,
    });
    DriftOutput { a: sa.side(), b: sb.side(), summary: summary.join(" "), items }
}

struct Names<'a> {
    a: &'a str,
    b: &'a str,
}

fn key(schema: &str, name: &str) -> String {
    format!("{}.{}", schema.to_ascii_lowercase(), name.to_ascii_lowercase())
}

fn table_set(s: &DriftSnapshot<'_>) -> BTreeMap<String, String> {
    s.tables.iter().map(|t| (key(t.schema, t.name), t.qualified())).collect()
}

fn tables(
    n: &Names<'_>,
    sa: &DriftSnapshot<'_>,
    sb: &DriftSnapshot<'_>,
    ta: &BTreeMap<String, String>,
    tb: &BTreeMap<String, String>,
    items: &mut Vec<DriftItemOutput>,
) {
    let describe = |s: &DriftSnapshot<'_>, k: &str| {
        let t = s.tables.iter().find(|t| key(t.schema, t.name) == k)?;
        let indexes = s.indexes.iter().filter(|i| key(i.schema, i.table) == k).count();
        Some(match t.rows {
            Some(rows) => {
                t!("view.drift.table_shape", n = indexes, count = indexes.to_string(), rows = format::count(rows))
            }
            None => t!("view.drift.table_shape_unknown_rows", n = indexes, count = indexes.to_string()),
        })
    };
    for (k, name) in ta.iter().filter(|(k, _)| !tb.contains_key(*k)) {
        items.push(DriftItemOutput {
            kind: DriftKindOutput::Table,
            presence: DriftPresenceOutput::OnlyA,
            subject: name.clone(),
            title: t!("view.drift.only_in", subject = name, has = n.a, lacks = n.b),
            a: describe(sa, k),
            b: None,
            sql: None,
            sql_for: None,
        });
    }
    for (k, name) in tb.iter().filter(|(k, _)| !ta.contains_key(*k)) {
        items.push(DriftItemOutput {
            kind: DriftKindOutput::Table,
            presence: DriftPresenceOutput::OnlyB,
            subject: name.clone(),
            title: t!("view.drift.only_in", subject = name, has = n.b, lacks = n.a),
            a: None,
            b: describe(sb, k),
            sql: None,
            sql_for: None,
        });
    }
}

fn columns(
    n: &Names<'_>,
    sa: &DriftSnapshot<'_>,
    sb: &DriftSnapshot<'_>,
    ta: &BTreeMap<String, String>,
    tb: &BTreeMap<String, String>,
    items: &mut Vec<DriftItemOutput>,
) {
    let (ca, cb) = (columns_by_table(sa), columns_by_table(sb));
    let shape = |c: &ColumnInfo| format!("{}{}", c.data_type, if c.nullable { " NULL" } else { " NOT NULL" });
    for (table, display) in ta.iter().filter(|(k, _)| tb.contains_key(*k)) {
        let (Some(cols_a), Some(cols_b)) = (ca.get(table), cb.get(table)) else { continue };
        for (name, col) in cols_a {
            let subject = format!("{display}.{}", col.name);
            match cols_b.get(name) {
                None => items.push(DriftItemOutput {
                    kind: DriftKindOutput::Column,
                    presence: DriftPresenceOutput::OnlyA,
                    title: t!("view.drift.only_in", subject = &subject, has = n.a, lacks = n.b),
                    subject,
                    a: Some(shape(col)),
                    b: None,
                    sql: None,
                    sql_for: None,
                }),
                Some(other) if !same_type(&col.data_type, &other.data_type) => items.push(DriftItemOutput {
                    kind: DriftKindOutput::Column,
                    presence: DriftPresenceOutput::Different,
                    title: t!(
                        "view.drift.column_type",
                        column = &subject,
                        type_a = &col.data_type,
                        a = n.a,
                        type_b = &other.data_type,
                        b = n.b
                    ),
                    subject,
                    a: Some(shape(col)),
                    b: Some(shape(other)),
                    sql: None,
                    sql_for: None,
                }),
                Some(other) if col.nullable != other.nullable => items.push(DriftItemOutput {
                    kind: DriftKindOutput::Column,
                    presence: DriftPresenceOutput::Different,
                    title: t!(
                        "view.drift.column_nullable",
                        column = &subject,
                        has = if col.nullable { n.a } else { n.b },
                        lacks = if col.nullable { n.b } else { n.a }
                    ),
                    subject,
                    a: Some(shape(col)),
                    b: Some(shape(other)),
                    sql: None,
                    sql_for: None,
                }),
                Some(_) => {}
            }
        }
        for col in cols_b.iter().filter(|(name, _)| !cols_a.contains_key(*name)).map(|(_, c)| c) {
            let subject = format!("{display}.{}", col.name);
            items.push(DriftItemOutput {
                kind: DriftKindOutput::Column,
                presence: DriftPresenceOutput::OnlyB,
                title: t!("view.drift.only_in", subject = &subject, has = n.b, lacks = n.a),
                subject,
                a: None,
                b: Some(shape(col)),
                sql: None,
                sql_for: None,
            });
        }
    }
}

fn columns_by_table<'a>(s: &'a DriftSnapshot<'a>) -> BTreeMap<String, BTreeMap<String, &'a ColumnInfo>> {
    let mut m: BTreeMap<String, BTreeMap<String, &ColumnInfo>> = BTreeMap::new();
    for c in s.columns {
        m.entry(key(&c.schema, &c.table)).or_default().insert(c.name.to_ascii_lowercase(), c);
    }
    m
}

fn definition(i: &DriftIndex<'_>) -> String {
    let cols: Vec<String> = i
        .columns
        .iter()
        .enumerate()
        .map(|(idx, c)| match i.opclasses.and_then(|ops| ops.get(idx)).filter(|o| !o.is_empty()) {
            Some(op) => format!("{c} {op}"),
            None => c.clone(),
        })
        .collect();
    let mut out = format!("({})", cols.join(", "));
    if let Some(clause) = i.sharding_clause.as_deref() {
        out.push_str(clause);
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
    if let Some(filter) = i.filter {
        out.push_str(&format!(" WHERE {filter}"));
    }
    if i.is_disabled {
        out.push_str(" DISABLED");
    }
    out
}

fn indexes(
    n: &Names<'_>,
    input: &DriftInput<'_>,
    ta: &BTreeMap<String, String>,
    tb: &BTreeMap<String, String>,
    items: &mut Vec<DriftItemOutput>,
) {
    let (sa, sb) = (input.a, input.b);
    // Indexes of a table that exists on one side only are part of that table's difference.
    let shared = |(_, i): &(usize, &DriftIndex<'_>)| {
        let k = key(i.schema, i.table);
        ta.contains_key(&k) && tb.contains_key(&k)
    };
    let ia: Vec<(usize, &DriftIndex<'_>)> = sa.indexes.iter().enumerate().filter(shared).collect();
    let ib: Vec<(usize, &DriftIndex<'_>)> = sb.indexes.iter().enumerate().filter(shared).collect();
    let mut matched_a: BTreeSet<usize> = BTreeSet::new();
    let mut matched_b: BTreeSet<usize> = BTreeSet::new();

    let grammar = input.profiles.0.grammar();
    let compare = |(ai, i): (usize, &DriftIndex<'_>), (bi, j): (usize, &DriftIndex<'_>)| {
        compare_index_definition(
            grammar,
            &i.as_definition(),
            &j.as_definition(),
            (input.compare_sharding)(ai, bi),
            RedactedFilterComparison::Drift,
        )
    };
    for (x, &(ai, i)) in ia.iter().enumerate() {
        if let Some(y) = ib.iter().enumerate().position(|(y, &(bi, j))| {
            !matched_b.contains(&y) && compare((ai, i), (bi, j)) == IndexDefinitionMatch::Same
        }) {
            matched_a.insert(x);
            matched_b.insert(y);
            let (_, j) = ib[y];
            if !i.name.eq_ignore_ascii_case(j.name) {
                items.push(DriftItemOutput {
                    kind: DriftKindOutput::Index,
                    presence: DriftPresenceOutput::Renamed,
                    subject: format!("{}.{}", i.qualified_table(), i.name),
                    title: t!(
                        "view.drift.index_renamed",
                        table = i.qualified_table(),
                        index_a = i.name,
                        a = n.a,
                        index_b = j.name,
                        b = n.b
                    ),
                    a: Some(format!("{} {}", i.name, definition(i))),
                    b: Some(format!("{} {}", j.name, definition(j))),
                    sql: None,
                    sql_for: None,
                });
            }
        }
    }
    // Same-name indexes are paired even when some definition evidence is missing.
    let unmatched: Vec<usize> = (0..ia.len()).filter(|x| !matched_a.contains(x)).collect();
    for x in unmatched {
        let (ai, i) = ia[x];
        let same_name = ib.iter().enumerate().position(|(y, &(_, j))| {
            !matched_b.contains(&y)
                && key(i.schema, i.table) == key(j.schema, j.table)
                && i.name.eq_ignore_ascii_case(j.name)
        });
        if let Some(y) = same_name {
            matched_a.insert(x);
            matched_b.insert(y);
            let (bi, j) = ib[y];
            if compare((ai, i), (bi, j)) != IndexDefinitionMatch::Different {
                continue;
            }
            items.push(DriftItemOutput {
                kind: DriftKindOutput::Index,
                presence: DriftPresenceOutput::Different,
                subject: format!("{}.{}", i.qualified_table(), i.name),
                title: t!(
                    "view.drift.index_different",
                    index = i.name,
                    table = i.qualified_table(),
                    definition_a = definition(i),
                    a = n.a,
                    definition_b = definition(j),
                    b = n.b
                ),
                a: Some(definition(i)),
                b: Some(definition(j)),
                sql: None,
                sql_for: None,
            });
        }
    }
    for (_, &(ai, i)) in ia.iter().enumerate().filter(|(x, _)| !matched_a.contains(x)) {
        items.push(missing_index(
            i,
            n.a,
            n.b,
            (input.create_index_sql)(DriftSideId::A, ai),
            DriftPresenceOutput::OnlyA,
        ));
    }
    for (_, &(bi, j)) in ib.iter().enumerate().filter(|(y, _)| !matched_b.contains(y)) {
        items.push(missing_index(
            j,
            n.b,
            n.a,
            (input.create_index_sql)(DriftSideId::B, bi),
            DriftPresenceOutput::OnlyB,
        ));
    }
}

/// `index` exists in `has` and not in `lacks`.
fn missing_index(
    index: &DriftIndex<'_>,
    has: &str,
    lacks: &str,
    sql: Option<culprit_model::SuggestedSql>,
    presence: DriftPresenceOutput,
) -> DriftItemOutput {
    let (table, keys) = (index.qualified_table(), index.key_names.join(", "));
    let title = if index.is_primary_key {
        t!("view.drift.missing_primary_key", table = table, keys = keys, has = has, lacks = lacks)
    } else if index.is_unique {
        t!("view.drift.missing_unique_index", table = table, keys = keys, has = has, lacks = lacks)
    } else {
        t!("view.drift.missing_index", table = table, keys = keys, has = has, lacks = lacks)
    };
    let definition = format!("{} {}", index.name, definition(index));
    let (a, b) =
        if presence == DriftPresenceOutput::OnlyA { (Some(definition), None) } else { (None, Some(definition)) };
    DriftItemOutput {
        kind: DriftKindOutput::Index,
        presence,
        subject: format!("{}.{}", index.qualified_table(), index.name),
        title,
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

fn settings(
    n: &Names<'_>,
    sa: &DriftSnapshot<'_>,
    sb: &DriftSnapshot<'_>,
    non_config_settings: &[&str],
    items: &mut Vec<DriftItemOutput>,
) {
    for s in sa.settings.iter().filter(|s| !non_config_settings.contains(&s.name.as_str())) {
        let Some(other) = sb.setting(&s.name) else { continue };
        if s.value.trim().eq_ignore_ascii_case(other.value.trim()) {
            continue;
        }
        items.push(DriftItemOutput {
            kind: DriftKindOutput::Setting,
            presence: DriftPresenceOutput::Different,
            subject: s.name.clone(),
            title: t!(
                "view.drift.setting",
                setting = &s.name,
                value_a = &s.value,
                a = n.a,
                value_b = &other.value,
                b = n.b
            ),
            a: Some(s.value.clone()),
            b: Some(other.value.clone()),
            sql: None,
            sql_for: None,
        });
    }
}

fn foreign_keys(
    n: &Names<'_>,
    sa: &DriftSnapshot<'_>,
    sb: &DriftSnapshot<'_>,
    ta: &BTreeMap<String, String>,
    tb: &BTreeMap<String, String>,
    items: &mut Vec<DriftItemOutput>,
) {
    let shared = |fk: &&ForeignKey| {
        let k = key(&fk.schema, &fk.table);
        ta.contains_key(&k) && tb.contains_key(&k)
    };
    let fk_sig = |fk: &ForeignKey| {
        format!(
            "{}|{}|{}|{}",
            key(&fk.schema, &fk.table),
            fk.columns.iter().map(|c| c.to_ascii_lowercase()).collect::<Vec<_>>().join(","),
            key(&fk.ref_schema, &fk.ref_table),
            fk.ref_columns.iter().map(|c| c.to_ascii_lowercase()).collect::<Vec<_>>().join(",")
        )
    };
    let fk_desc = |fk: &ForeignKey| {
        let base =
            format!("({}) -> {}.{}({})", fk.columns.join(", "), fk.ref_schema, fk.ref_table, fk.ref_columns.join(", "));
        match fk.delete_rule.as_deref() {
            Some(rule) => format!("{base} ON DELETE {rule}"),
            None => base,
        }
    };
    let fks_a: Vec<&ForeignKey> = sa.foreign_keys.iter().filter(shared).collect();
    let fks_b: Vec<&ForeignKey> = sb.foreign_keys.iter().filter(shared).collect();
    let mut matched_b = BTreeSet::new();

    for fk_a in &fks_a {
        let sig = fk_sig(fk_a);
        let table_display = format!("{}.{}", fk_a.schema, fk_a.table);
        if let Some(pos) =
            fks_b.iter().enumerate().position(|(idx, fk_b)| !matched_b.contains(&idx) && fk_sig(fk_b) == sig)
        {
            matched_b.insert(pos);
            let fk_b = fks_b[pos];
            if fk_a.delete_rule.is_some() || fk_b.delete_rule.is_some() {
                let ra = fk_a.delete_rule.as_deref().unwrap_or("NO ACTION");
                let rb = fk_b.delete_rule.as_deref().unwrap_or("NO ACTION");
                if !ra.eq_ignore_ascii_case(rb) {
                    items.push(DriftItemOutput {
                        kind: DriftKindOutput::Table,
                        presence: DriftPresenceOutput::Different,
                        subject: format!("{table_display}.{}", fk_a.name),
                        title: t!(
                            "view.drift.foreign_key_delete_rule",
                            key = &fk_a.name,
                            table = &table_display,
                            rule_a = ra,
                            a = n.a,
                            rule_b = rb,
                            b = n.b
                        ),
                        a: Some(fk_desc(fk_a)),
                        b: Some(fk_desc(fk_b)),
                        sql: None,
                        sql_for: None,
                    });
                }
            }
        } else {
            items.push(DriftItemOutput {
                kind: DriftKindOutput::Table,
                presence: DriftPresenceOutput::OnlyA,
                subject: format!("{table_display}.{}", fk_a.name),
                title: t!(
                    "view.drift.foreign_key_only_in",
                    table = &table_display,
                    key = &fk_a.name,
                    definition = fk_desc(fk_a),
                    has = n.a,
                    lacks = n.b
                ),
                a: Some(fk_desc(fk_a)),
                b: None,
                sql: None,
                sql_for: None,
            });
        }
    }
    for (idx, fk_b) in fks_b.iter().enumerate() {
        if matched_b.contains(&idx) {
            continue;
        }
        let table_display = format!("{}.{}", fk_b.schema, fk_b.table);
        items.push(DriftItemOutput {
            kind: DriftKindOutput::Table,
            presence: DriftPresenceOutput::OnlyB,
            subject: format!("{table_display}.{}", fk_b.name),
            title: t!(
                "view.drift.foreign_key_only_in",
                table = &table_display,
                key = &fk_b.name,
                definition = fk_desc(fk_b),
                has = n.b,
                lacks = n.a
            ),
            a: None,
            b: Some(fk_desc(fk_b)),
            sql: None,
            sql_for: None,
        });
    }
}

fn constraints(
    n: &Names<'_>,
    sa: &DriftSnapshot<'_>,
    sb: &DriftSnapshot<'_>,
    ta: &BTreeMap<String, String>,
    tb: &BTreeMap<String, String>,
    items: &mut Vec<DriftItemOutput>,
) {
    let shared = |c: &&ConstraintIssue| {
        let k = key(&c.schema, &c.table);
        ta.contains_key(&k) && tb.contains_key(&k)
    };
    let state_label = |c: &ConstraintIssue| {
        if c.disabled {
            t!("view.drift.constraint_state.disabled")
        } else {
            t!("view.drift.constraint_state.untrusted")
        }
    };
    let ca: BTreeMap<String, &ConstraintIssue> = sa
        .constraints
        .iter()
        .filter(shared)
        .map(|c| (format!("{}|{}", key(&c.schema, &c.table), c.name.to_ascii_lowercase()), c))
        .collect();
    let cb: BTreeMap<String, &ConstraintIssue> = sb
        .constraints
        .iter()
        .filter(shared)
        .map(|c| (format!("{}|{}", key(&c.schema, &c.table), c.name.to_ascii_lowercase()), c))
        .collect();
    for (k, c) in &ca {
        if !cb.contains_key(k) {
            let subject = format!("{}.{}.{}", c.schema, c.table, c.name);
            let table = format!("{}.{}", c.schema, c.table);
            items.push(DriftItemOutput {
                kind: DriftKindOutput::Table,
                presence: DriftPresenceOutput::Different,
                title: if c.disabled {
                    t!("view.drift.constraint_disabled_in_a", constraint = &c.name, table = table, a = n.a, b = n.b)
                } else {
                    t!("view.drift.constraint_untrusted_in_a", constraint = &c.name, table = table, a = n.a, b = n.b)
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
        if !ca.contains_key(k) {
            let subject = format!("{}.{}.{}", c.schema, c.table, c.name);
            let table = format!("{}.{}", c.schema, c.table);
            items.push(DriftItemOutput {
                kind: DriftKindOutput::Table,
                presence: DriftPresenceOutput::Different,
                title: if c.disabled {
                    t!("view.drift.constraint_disabled_in_b", constraint = &c.name, table = table, a = n.a, b = n.b)
                } else {
                    t!("view.drift.constraint_untrusted_in_b", constraint = &c.name, table = table, a = n.a, b = n.b)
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
    sa: &DriftSnapshot<'_>,
    sb: &DriftSnapshot<'_>,
    ta: &BTreeMap<String, String>,
    tb: &BTreeMap<String, String>,
    items: &mut Vec<DriftItemOutput>,
) {
    let map_triggers = |s: &DriftSnapshot<'_>| -> BTreeMap<(String, String), (String, String)> {
        let mut m = BTreeMap::new();
        for t in s.tables {
            let tk = key(t.schema, t.name);
            if !ta.contains_key(&tk) || !tb.contains_key(&tk) {
                continue;
            }
            for &(name, events) in &t.triggers {
                m.insert(
                    (tk.clone(), name.to_ascii_lowercase()),
                    (format!("{}.{}.{name}", t.schema, t.name), events.to_string()),
                );
            }
        }
        m
    };
    let tr_a = map_triggers(sa);
    let tr_b = map_triggers(sb);
    for (k, (subject, ev_a)) in &tr_a {
        match tr_b.get(k) {
            None => items.push(DriftItemOutput {
                kind: DriftKindOutput::Table,
                presence: DriftPresenceOutput::OnlyA,
                subject: subject.clone(),
                title: t!("view.drift.trigger_only_in", trigger = subject, events = ev_a, has = n.a, lacks = n.b),
                a: Some(t!("view.drift.trigger_value", events = ev_a)),
                b: None,
                sql: None,
                sql_for: None,
            }),
            Some((_, ev_b)) if !ev_a.eq_ignore_ascii_case(ev_b) => items.push(DriftItemOutput {
                kind: DriftKindOutput::Table,
                presence: DriftPresenceOutput::Different,
                subject: subject.clone(),
                title: t!(
                    "view.drift.trigger_events",
                    trigger = subject,
                    events_a = ev_a,
                    a = n.a,
                    events_b = ev_b,
                    b = n.b
                ),
                a: Some(t!("view.drift.trigger_value", events = ev_a)),
                b: Some(t!("view.drift.trigger_value", events = ev_b)),
                sql: None,
                sql_for: None,
            }),
            Some(_) => {}
        }
    }
    for (k, (subject, ev_b)) in &tr_b {
        if !tr_a.contains_key(k) {
            items.push(DriftItemOutput {
                kind: DriftKindOutput::Table,
                presence: DriftPresenceOutput::OnlyB,
                subject: subject.clone(),
                title: t!("view.drift.trigger_only_in", trigger = subject, events = ev_b, has = n.b, lacks = n.a),
                a: None,
                b: Some(t!("view.drift.trigger_value", events = ev_b)),
                sql: None,
                sql_for: None,
            });
        }
    }
}

fn summarize(items: &[DriftItemOutput]) -> String {
    let real: Vec<&DriftItemOutput> = items.iter().filter(|i| i.presence != DriftPresenceOutput::Renamed).collect();
    let renamed = items.len() - real.len();
    let counted =
        |noun: &str, n: usize| i18n::t(noun, &[("n", Arg::Number(n as f64)), ("count", Arg::Text(n.to_string()))]);
    let mut parts = Vec::new();
    for (kind, noun) in [
        (DriftKindOutput::Index, key!("view.drift.count.index")),
        (DriftKindOutput::Table, key!("view.drift.count.table")),
        (DriftKindOutput::Column, key!("view.drift.count.column")),
        (DriftKindOutput::Setting, key!("view.drift.count.setting")),
        (DriftKindOutput::Version, key!("view.drift.count.version")),
    ] {
        let count = real.iter().filter(|i| i.kind == kind).count();
        if count > 0 {
            parts.push(counted(noun, count));
        }
    }
    let mut summary = vec![if real.is_empty() {
        t!("view.drift.none")
    } else {
        t!("view.drift.differences", n = real.len(), count = real.len().to_string(), parts = format::list(&parts))
    }];
    if renamed > 0 {
        summary.push(t!("view.drift.renamed", n = renamed, count = renamed.to_string()));
    }
    summary.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integer_display_widths_compare_equal_while_tinyint_width_is_preserved() {
        assert!(same_type("int", "int(11)"));
        assert!(same_type("bigint unsigned", "bigint(20) unsigned"));
        assert!(!same_type("tinyint(1)", "tinyint(4)"));
        assert!(!same_type("int", "bigint"));
        assert!(same_type("VARCHAR(20)", "varchar(20)"));
    }

    #[test]
    fn server_label_avoids_repeating_product_version() {
        assert_eq!(server_label("Engine 18.6", "18.6 (Linux)"), "Engine 18.6 (Linux)");
        assert_eq!(server_label("Engine 8.4.3", "8.4.3"), "Engine 8.4.3");
        assert_eq!(server_label("Engine 2022", "16.0.4295.3"), "Engine 2022 16.0.4295.3");
    }
}
