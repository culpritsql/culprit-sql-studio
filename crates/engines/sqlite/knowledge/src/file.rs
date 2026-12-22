//! Interpretation and budgets for a main database file. Opening and retaining file handles stays with the provider.

use culprit_model::{
    Counter, EngineOwners, Result, UtcInstant,
    i18n::{Message, MessageValue},
    message,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::invalid;

pub const VERSION_SQL: &str = "/* culprit */ SELECT sqlite_version()";
pub const CLOCK_SQL: &str = "/* culprit */ SELECT strftime('%Y-%m-%dT%H:%M:%fZ','now')";
pub const DBSTAT_PROBE: &str = "/* culprit */ SELECT 1 FROM dbstat LIMIT 0";
pub const DBSTAT: &str = "/* culprit */ SELECT name, sum(pgsize),
    sum(CASE WHEN pagetype = 'leaf' THEN ncell ELSE 0 END),
    sum(CASE WHEN pagetype <> 'overflow' THEN ncell ELSE 0 END) FROM dbstat GROUP BY name";
/// Explicitly requested only, with the same file deadline and interruption handling as other large reads.
pub const INTEGRITY: &str = "/* culprit */ PRAGMA main.quick_check(1)";
pub(crate) const WHOLE_FILE_TIMEOUT_MS: u32 = 3_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum FilePragma {
    JournalMode,
    AutoVacuum,
    PageSize,
    PageCount,
    FreelistCount,
    Encoding,
}

pub fn recognizes_public_setting(scope: &str, name: &str) -> bool {
    matches!(scope, "file" | "database") && FilePragma::from_name(name).is_some()
}

impl FilePragma {
    pub const ALL: [Self; 6] =
        [Self::JournalMode, Self::AutoVacuum, Self::PageSize, Self::PageCount, Self::FreelistCount, Self::Encoding];

    pub const fn name(self) -> &'static str {
        match self {
            Self::JournalMode => "journal_mode",
            Self::AutoVacuum => "auto_vacuum",
            Self::PageSize => "page_size",
            Self::PageCount => "page_count",
            Self::FreelistCount => "freelist_count",
            Self::Encoding => "encoding",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|pragma| pragma.name() == name)
    }

    pub fn setting(self, value: String) -> Result<culprit_model::catalog::Setting> {
        self.measure(value).map(|(setting, _)| setting)
    }

    pub(crate) fn measure(self, value: String) -> Result<(culprit_model::catalog::Setting, PragmaValue)> {
        let measured = self.parse(&value)?;
        let setting = culprit_model::catalog::Setting {
            name: self.name().into(),
            value,
            default_value: None,
            scope: "file".into(),
        };
        Ok((setting, measured))
    }

    pub fn sql(self) -> String {
        format!("/* culprit */ PRAGMA main.{}", self.name())
    }

    pub fn parse(self, value: &str) -> Result<PragmaValue> {
        let count = || value.parse::<u64>().map(Counter::new).map_err(|_| invalid());
        match self {
            Self::JournalMode => JournalMode::parse(value).map(PragmaValue::JournalMode),
            Self::AutoVacuum => {
                value.parse::<u8>().ok().filter(|mode| *mode <= 2).map(PragmaValue::AutoVacuum).ok_or_else(invalid)
            }
            Self::PageSize => count().and_then(|size| {
                let bytes = size.get();
                ((512..=65_536).contains(&bytes) && bytes.is_power_of_two())
                    .then_some(PragmaValue::Count(size))
                    .ok_or_else(invalid)
            }),
            Self::PageCount | Self::FreelistCount => count().map(PragmaValue::Count),
            Self::Encoding => match value {
                "UTF-8" | "UTF-16le" | "UTF-16be" => Ok(PragmaValue::Encoding(value.into())),
                _ => Err(invalid()),
            },
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum JournalMode {
    Wal,
    Delete,
    Truncate,
    Persist,
    Memory,
    Off,
}
impl JournalMode {
    pub fn parse(value: &str) -> Result<Self> {
        match value.to_ascii_lowercase().as_str() {
            "wal" => Ok(Self::Wal),
            "delete" => Ok(Self::Delete),
            "truncate" => Ok(Self::Truncate),
            "persist" => Ok(Self::Persist),
            "memory" => Ok(Self::Memory),
            "off" => Ok(Self::Off),
            _ => Err(invalid()),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(tag = "kind", content = "value", rename_all = "kebab-case", deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum PragmaValue {
    Count(Counter),
    AutoVacuum(u8),
    JournalMode(JournalMode),
    Encoding(String),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct PragmaRow {
    pub pragma: FilePragma,
    pub raw: String,
}
impl PragmaRow {
    pub fn value(&self) -> Result<PragmaValue> {
        self.pragma.parse(&self.raw)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct FileHealth {
    pub journal_mode: JournalMode,
    pub page_size: Counter,
    pub pages: Counter,
    pub free_pages: Counter,
    /// Absent outside a proven WAL measurement. An observed empty WAL is Some(0).
    pub wal_bytes: Option<Counter>,
}

impl FileHealth {
    pub fn is_valid(&self) -> bool {
        let bytes = self.page_size.get();
        (512..=65_536).contains(&bytes)
            && bytes.is_power_of_two()
            && self.free_pages <= self.pages
            && (self.journal_mode == JournalMode::Wal || self.wal_bytes.is_none())
            && self.pages.get().checked_mul(bytes).is_some()
    }

    pub fn bytes(&self) -> Option<Counter> {
        self.is_valid().then(|| Counter::new(self.pages.get() * self.page_size.get()))
    }
}

/// dbstat visits every page. Rollback mode has a smaller size cap and a shorter writer-blocking deadline.
pub fn full_file_budget_ms(
    dbstat: bool,
    bytes: Option<Counter>,
    mode: JournalMode,
) -> std::result::Result<u32, Message> {
    if !dbstat {
        return Err(message!("provider.sqlite.sizes.no_dbstat"));
    }
    let bytes = bytes.ok_or_else(|| message!("provider.sqlite.sizes.file_size_unknown"))?.get();
    let (cap, timeout) =
        if mode == JournalMode::Wal { (4_u64 << 30, WHOLE_FILE_TIMEOUT_MS) } else { (128_u64 << 20, 500) };
    if bytes > cap {
        let size = MessageValue::Bytes(bytes as f64);
        return Err(if mode == JournalMode::Wal {
            message!("provider.sqlite.sizes.too_large", size = size)
        } else {
            message!("provider.sqlite.sizes.too_large_rollback", size = size)
        });
    }
    Ok(timeout)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub enum IntegrityRow {
    Passed,
    ProblemsReported,
}
impl IntegrityRow {
    /// Record the verdict without sharing SQLite's diagnostic line, which can contain object names.
    pub fn from_native(value: &str) -> Result<Self> {
        if value.trim().is_empty() {
            return Err(invalid());
        }
        Ok(if value == "ok" { Self::Passed } else { Self::ProblemsReported })
    }
}

/// The app's query-log adapter supplies this row after its own target and parser checks.
/// A file catalog cannot infer it and the exact statement never enters this projection.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct QueryLogRow {
    pub query_id: String,
    pub observed_at: UtcInstant,
    pub calls: Counter,
    pub elapsed_ms: Option<f64>,
    pub rows: Option<Counter>,
}
impl QueryLogRow {
    pub fn is_valid(&self) -> bool {
        crate::label(&self.query_id) && self.elapsed_ms.is_none_or(|ms| ms.is_finite() && ms >= 0.0)
    }
}

pub const LIVE_PLAN_RELATIONS_SQL: &str = "/* culprit */ SELECT schema, name FROM pragma_table_list WHERE type IN ('table', 'view', 'virtual') AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\'";

pub fn live_plan_indexes_sql(schema: &str) -> Option<String> {
    let quoted_schema = culprit_sqlite_portable::PROFILE.dialect().quote(schema).ok()?;
    Some(format!("/* culprit */ SELECT tbl_name, name FROM {quoted_schema}.sqlite_schema WHERE type = 'index'"))
}

pub fn explain_statement(statement: &str) -> String {
    format!("/* culprit */ EXPLAIN QUERY PLAN {statement}")
}

pub fn record_explain_parameters(plan: &mut culprit_model::plan::PortablePlan, parameters: usize) {
    if parameters > 0 {
        let reason = culprit_model::t!("provider.sqlite.plan.without_values");
        plan.facts.generic_plan_reason = Some(reason.clone());
        plan.props.insert("Generic Plan".into(), reason);
    }
}

/// Bind unambiguous SQLite plan table and index names to canonical catalog identities.
/// Unqualified names present in multiple schemas, missing catalog entries, and materialized or
/// coroutine intermediate steps remain unqualified or unlinked regardless of input row order.
pub fn bind_catalog_names(
    plan: &mut culprit_model::plan::PortablePlan,
    grammar: &culprit_model::dialect::GrammarProfile,
    relations: &[(&str, &str)],
    indexes: &[(&str, &str, &str)],
) {
    let Some(temporary) = temporary_step_names(&plan.root, grammar) else { return };
    bind_node_catalog_names(&mut plan.root, &temporary, relations, indexes);
}

fn temporary_step_names(
    root: &culprit_model::plan::PlanNode,
    grammar: &culprit_model::dialect::GrammarProfile,
) -> Option<std::collections::HashSet<String>> {
    use culprit_model::dialect::{catalog_identifier_parts_for_grammar, statement_identifier_prefix_for_grammar};
    let mut temporary = std::collections::HashSet::new();
    let mut pending = vec![root];
    while let Some(node) = pending.pop() {
        if let Some(detail) = node.detail.as_deref().map(str::trim)
            && let Some(rest) =
                strip_ci_prefix(detail, "MATERIALIZE ").or_else(|| strip_ci_prefix(detail, "CO-ROUTINE "))
        {
            let rest = rest.trim_start();
            if !rest.starts_with('(') {
                if let Some(token) = statement_identifier_prefix_for_grammar(grammar, rest)
                    && rest[token.len()..].trim().is_empty()
                {
                    let mut parts = catalog_identifier_parts_for_grammar(grammar, token)?;
                    let name = parts.pop()?.into_parts().0;
                    if !parts.is_empty() {
                        return None;
                    }
                    temporary.insert(name.to_ascii_lowercase());
                } else if !rest.contains(char::is_whitespace) && culprit_model::plan::is_valid_decoded_plan_ident(rest)
                {
                    temporary.insert(rest.to_ascii_lowercase());
                } else {
                    return None;
                }
            }
        }
        pending.extend(&node.children);
    }
    Some(temporary)
}

fn strip_ci_prefix<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    text.get(..prefix.len())?.eq_ignore_ascii_case(prefix).then(|| &text[prefix.len()..])
}

fn bind_node_catalog_names(
    node: &mut culprit_model::plan::PlanNode,
    temporary: &std::collections::HashSet<String>,
    relations: &[(&str, &str)],
    indexes: &[(&str, &str, &str)],
) {
    use culprit_model::SqlIdent;
    use culprit_model::plan::is_valid_decoded_plan_ident;

    let non_catalog_auto = node.facts.automatic_index.as_ref().is_some_and(|ai| ai.on_catalog_table != Some(true));
    if !non_catalog_auto && let Some(rel) = node.names.relation.as_ref() {
        let is_temp = rel.schema.is_none() && temporary.contains(&rel.relation.as_str().to_ascii_lowercase());
        if rel.catalog.is_none() && !is_temp {
            let mut matched_relations: Vec<(&str, &str)> = Vec::new();
            for &(cat_schema, cat_table) in relations {
                if cat_table.eq_ignore_ascii_case(rel.relation.as_str())
                    && rel.schema.as_ref().is_none_or(|s| cat_schema.eq_ignore_ascii_case(s.as_str()))
                    && !matched_relations.contains(&(cat_schema, cat_table))
                {
                    matched_relations.push((cat_schema, cat_table));
                }
            }
            match matched_relations.as_slice() {
                [(cat_schema, cat_table)] => {
                    if is_valid_decoded_plan_ident(cat_schema)
                        && is_valid_decoded_plan_ident(cat_table)
                        && let (Ok(schema_id), Ok(table_id)) = (SqlIdent::new(*cat_schema), SqlIdent::new(*cat_table))
                    {
                        if let Some(rel_mut) = node.names.relation.as_mut() {
                            rel_mut.schema = Some(schema_id);
                            rel_mut.relation = table_id;
                        }
                        if let Some(current_idx) = node.names.index.as_ref().map(|i| i.as_str().to_owned()) {
                            let mut matched_indexes: Vec<&str> = Vec::new();
                            for &(idx_schema, idx_table, idx_name) in indexes {
                                if idx_schema == *cat_schema
                                    && idx_table == *cat_table
                                    && idx_name.eq_ignore_ascii_case(&current_idx)
                                    && !matched_indexes.contains(&idx_name)
                                {
                                    matched_indexes.push(idx_name);
                                }
                            }
                            match matched_indexes.as_slice() {
                                [canonical_idx] => {
                                    if is_valid_decoded_plan_ident(canonical_idx)
                                        && let Ok(idx_id) = SqlIdent::new(*canonical_idx)
                                    {
                                        node.names.index = Some(idx_id);
                                    }
                                }
                                [_, _, ..] => {
                                    node.names.index = None;
                                }
                                [] => {}
                            }
                        } else if node.index.is_none() {
                            bind_unquoted_detail_index(node, cat_schema, cat_table, indexes);
                        }
                    }
                }
                [_, _, ..] if rel.schema.is_some() => {
                    node.names.relation = None;
                }
                _ => {}
            }
        }
    }
    for child in &mut node.children {
        bind_node_catalog_names(child, temporary, relations, indexes);
    }
}

fn bind_unquoted_detail_index(
    node: &mut culprit_model::plan::PlanNode,
    cat_schema: &str,
    cat_table: &str,
    indexes: &[(&str, &str, &str)],
) {
    use culprit_model::plan::is_valid_decoded_plan_ident;
    use culprit_model::{PlanJoinKind, SqlIdent};

    let Some(detail) = node.detail.as_deref().map(str::trim) else { return };
    if strip_ci_prefix(detail, "SCAN ").is_none() && strip_ci_prefix(detail, "SEARCH ").is_none() {
        return;
    }

    struct Candidate<'a> {
        index_name: &'a str,
        covering: bool,
        seek_predicate: Option<String>,
        join_kind: Option<PlanJoinKind>,
    }

    let mut matches: Vec<Candidate<'_>> = Vec::new();
    for (pos, _) in detail.char_indices() {
        let slice = &detail[pos..];
        let Some((covering, after_prefix)) = strip_ci_prefix(slice, " USING COVERING INDEX ")
            .map(|rest| (true, rest.trim_start()))
            .or_else(|| strip_ci_prefix(slice, " USING INDEX ").map(|rest| (false, rest.trim_start())))
        else {
            continue;
        };
        for &(idx_schema, idx_table, idx_name) in indexes {
            if idx_schema != cat_schema || idx_table != cat_table || idx_name.is_empty() {
                continue;
            }
            let Some(prefix) = after_prefix.get(..idx_name.len()) else { continue };
            if !prefix.eq_ignore_ascii_case(idx_name) {
                continue;
            }
            let raw_tail = &after_prefix[idx_name.len()..];
            if !raw_tail.is_empty() && !raw_tail.starts_with(char::is_whitespace) && !raw_tail.starts_with('(') {
                continue;
            }
            let Some((seek_predicate, after_parens)) = parse_detail_index_tail(raw_tail.trim_start()) else {
                continue;
            };
            let join_kind = match after_parens {
                "" => None,
                s if s.eq_ignore_ascii_case("LEFT-JOIN") => Some(PlanJoinKind::Left),
                s if s.eq_ignore_ascii_case("RIGHT-JOIN") => Some(PlanJoinKind::Right),
                _ => continue,
            };
            if !matches.iter().any(|c| {
                c.index_name == idx_name
                    && c.covering == covering
                    && c.seek_predicate == seek_predicate
                    && c.join_kind == join_kind
            }) {
                matches.push(Candidate { index_name: idx_name, covering, seek_predicate, join_kind });
            }
        }
    }

    let [chosen] = matches.as_slice() else { return };
    if !is_valid_decoded_plan_ident(chosen.index_name) {
        return;
    }
    let Ok(idx_id) = SqlIdent::new(chosen.index_name) else { return };
    node.names.index = Some(idx_id);
    node.index = Some(chosen.index_name.to_owned());
    if chosen.covering {
        node.props.insert("Covering".into(), "true".into());
    }
    if let Some(pred) = &chosen.seek_predicate {
        node.seek_predicate = Some(pred.clone());
    }
    if let Some(kind) = chosen.join_kind {
        let label = match kind {
            PlanJoinKind::Left => "left",
            PlanJoinKind::Right => "right",
            _ => "",
        };
        node.facts_mut().join_kind = Some(kind);
        if !label.is_empty() {
            node.props.insert("Join".into(), label.into());
        }
    }
}

fn parse_detail_index_tail(trimmed: &str) -> Option<(Option<String>, &str)> {
    if !trimmed.starts_with('(') {
        return Some((None, trimmed));
    }
    let mut depth = 0usize;
    for (at, ch) in trimmed.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    let inside = trimmed[1..at].trim().to_owned();
                    let after = trimmed[at + 1..].trim();
                    return Some((Some(inside), after));
                }
            }
            _ => {}
        }
    }
    None
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, EngineOwners)]
#[ts(export)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct SqliteFileHealth {
    pub wal_bytes: Option<f64>,
    pub before: Option<culprit_model::measurement::CounterReading>,
}

impl SqliteFileHealth {
    pub fn record_baseline(&mut self, earlier: Option<&Self>, reference: culprit_model::ScanReference) {
        self.before =
            earlier.and_then(|sample| sample.wal_bytes).map(|count| culprit_model::measurement::CounterReading {
                at: reference.taken_at.clone(),
                count,
                reference: Some(reference),
            });
    }
}
