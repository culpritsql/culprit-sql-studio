//! Plans from outside a connection: pasted text or files saved by other tools. Reads SQL Server showplan XML
//! (.sqlplan), Postgres EXPLAIN as JSON or text, MySQL EXPLAIN FORMAT=JSON (versions 1 and 2) and MySQL's tree output
//! (EXPLAIN ANALYZE, FORMAT=TREE), SQLite's EXPLAIN QUERY PLAN as the sqlite3 shell prints it, plus Culprit's own plan
//! JSON. psql and mysql client decorations are stripped first.

use admission::{PlanReadError, PlanReadStep, PlanRoster};
use culprit_core::PlanKind;
use culprit_core::{Engine, Error, Plan, PlanNode, PlanPolicy, Result, engines::PlanView, message, t};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

pub mod admission;
#[cfg(test)]
mod availability_tests;
mod compare;
pub(crate) use compare::compare_redacted;
mod deadlocks;
#[cfg(test)]
mod plan_facts_tests;
pub use culprit_core::PlanFormat;
pub use deadlocks::parse_deadlocks;
pub use export::{format_plan_tree, format_plan_tree_in};
pub use mssql::events::{parse_xel_batch as parse_xel_events, parse_xml_batch as parse_extended_events_xml};
pub mod clickhouse;
pub mod export;
mod ingress_shape;
pub mod insights;
pub mod mssql;
pub mod mysql;
mod parse_failure;
pub use parse_failure::{ParseFailure, json_parse_message};
#[cfg(test)]
mod parse_failure_tests;
pub mod plan_compare;
pub mod plan_diff;
pub mod postgres;
#[cfg(test)]
mod saved_plan_tests;
#[cfg(all(test, feature = "telemetry"))]
mod scoped_twins_tests;
pub mod sqlite;
mod value_depth;
#[cfg(test)]
mod value_depth_tests;
pub mod view;
pub mod xml;
pub mod yugabyte;
pub use plan_compare::{CompareCatalog, CompareCatalogs, CompareContext, Scenario, ScenarioKind};
pub use plan_diff::{
    ChangeKind, HypotheticalIndexVerification, NodeMatch, PlanChange, PlanDiff, PlanRegion, plan_cost_basis, plan_diff,
    plan_diff_for_views, plan_diff_in, plan_diff_named, verify_hypothetical_index,
};

/// Compare already supplied plans. Native runtime inputs are re-read only from their existing native payloads.
pub fn compare_plans(a: &Plan, name_a: &str, b: &Plan, name_b: &str, context: &CompareContext) -> PlanDiff {
    compare::compare(a, name_a, b, name_b, context)
}

/// Compare two complete plans admitted by the same roster.
pub fn compare_plans_in(
    a: PlanView<'_>,
    name_a: &str,
    b: PlanView<'_>,
    name_b: &str,
    catalogs: CompareCatalogs<'_>,
    roster: &culprit_core::Roster,
) -> Result<PlanDiff> {
    let [a, b] = PlanRoster::new(roster, &[]).open_pair(a.wire(), b.wire())?;
    Ok(compare::compare_in(a, name_a, b, name_b, catalogs.for_pair(a, b)?))
}

/// Redact a plan for sharing, re-running plan insights over the redacted operator tree while preserving any
/// scan-context restrictions from the source plan.
pub fn redact_plan(plan: &Plan) -> Plan {
    redact_plan_for(plan, culprit_core::redact::redact_plan(plan), crate::insights::annotate, |sql| {
        culprit_core::redact::redact_sql(sql, plan.engine)
    })
}

pub fn redact_plan_in(view: PlanView<'_>) -> Plan {
    let policy = view.policy();
    redact_plan_for(
        view.wire(),
        culprit_core::redact::redact_plan_in(view),
        |redacted| {
            let view = PlanView::open(redacted, policy).expect("redaction preserves plan identity");
            redacted.insights = Some(crate::insights::annotate_resolved(view));
        },
        |sql| culprit_core::redact::redact_sql_for_grammar(sql, policy.grammar()),
    )
}

fn redact_plan_for(
    plan: &Plan,
    mut redacted: Plan,
    annotate: impl FnOnce(&mut Plan),
    redact_fix: impl Fn(&str) -> String,
) -> Plan {
    if plan.insights.is_some() {
        annotate(&mut redacted);
        if let (Some(source), Some(target)) = (&plan.insights, &mut redacted.insights) {
            target.scan_context = source.scan_context;
            let mut contextual = source.scan_context.unwrap_or(true);
            for i in &mut target.items {
                if let Some(before) =
                    source.items.iter().find(|b| b.rule == i.rule && b.nodes == i.nodes && b.index_hint == i.index_hint)
                {
                    i.scan_context = before.scan_context;
                    i.severity = i.severity.min(before.severity);
                    i.fix_sql = before.fix_sql.as_deref().map(&redact_fix);
                    if before.scan_context.unwrap_or(true) {
                        contextual = true;
                        if i.area == culprit_core::InsightArea::Index {
                            i.fix = t!("core.redact.plan.index_context");
                        }
                        i.verify = t!("core.redact.plan.verify_context");
                    }
                }
            }
            if contextual {
                target.scan_context = Some(true);
                let context = t!("core.redact.plan.scan_context");
                target.note =
                    Some(target.note.as_deref().map_or_else(|| context.clone(), |n| format!("{n} {context}")));
            }
        }
        redacted.render_recorded_messages();
    }
    redacted
}

/// The largest SQL Server plans run to a few megabytes; anything far beyond that is not a plan.
pub const MAX_PLAN_BYTES: usize = 32 * 1024 * 1024;

const XML_ENCODINGS: [(&str, &str); 2] =
    [("encoding=\"utf-16\"", "encoding=\"utf-8\""), ("encoding='utf-16'", "encoding='utf-8'")];

/// Plan text from a file, with the provenance needed to report source positions.
#[derive(Debug)]
pub struct DecodedPlan {
    text: String,
    transformed: bool,
}

impl DecodedPlan {
    pub fn as_str(&self) -> &str {
        &self.text
    }

    pub fn parse(&self) -> Result<Plan> {
        read_plan(&self.text, None, !self.transformed)
    }

    /// Read a decoded file with its admitted parser, preserving its error-position policy.
    pub fn parse_in(&self, roster: &PlanRoster<'_>) -> Result<Plan> {
        read_plan_with(&self.text, PlanSource::Detect, !self.transformed, Some(roster), |_, _| {})
            .map_err(PlanReadError::into_error)
    }
}

/// Decode a plan file: UTF-8 (with or without a byte-order mark) or UTF-16 with a byte-order mark, which is how SSMS
/// saves .sqlplan files. A UTF-16 file's XML declaration is rewritten to say UTF-8, which the text now is.
pub fn decode(bytes: &[u8]) -> Result<DecodedPlan> {
    if bytes.len() > MAX_PLAN_BYTES * 2 {
        return Err(too_large(bytes.len()));
    }
    let utf16 = |units: Vec<u16>| {
        String::from_utf16(&units)
            .map(|text| XML_ENCODINGS.iter().fold(text, |text, &(old, new)| text.replacen(old, new, 1)))
            .map_err(|_| Error::invalid(t!("engine.plans.bad_utf16")))
    };
    let (text, transformed) = match bytes {
        [0xFF, 0xFE, rest @ ..] => {
            (utf16(rest.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect())?, true)
        }
        [0xFE, 0xFF, rest @ ..] => {
            (utf16(rest.as_chunks::<2>().0.iter().map(|c| u16::from_be_bytes(*c)).collect())?, true)
        }
        [0xEF, 0xBB, 0xBF, rest @ ..] => (text(rest)?, true),
        _ => (text(bytes)?, false),
    };
    Ok(DecodedPlan { text, transformed })
}

fn text(bytes: &[u8]) -> Result<String> {
    String::from_utf8(bytes.to_vec())
        .map_err(|_| Error::invalid(t!("engine.plans.not_text")).with_hint(t!("engine.plans.not_text_hint")))
}

/// Which plan format the text is in, if Culprit reads it.
pub fn detect(text: &str) -> Option<PlanFormat> {
    let text = clean(text);
    detect_clean(text.trim(), false, false).ok().flatten()
}

/// A verified native source selects its engine's parser when multiple engines share a serialization format.
pub fn detect_native(text: &str, engine: Engine) -> Option<PlanFormat> {
    detect(text).map(|format| native_format(format, engine))
}

fn native_format(format: PlanFormat, engine: Engine) -> PlanFormat {
    match (format, engine) {
        (PlanFormat::PostgresJson, Engine::Yugabyte) => PlanFormat::YugabyteJson,
        _ => format,
    }
}

/// Read a plan from text in any supported format. The plan keeps the text it came from in `raw` so it can be saved again.
pub fn parse_plan(input: &str) -> Result<Plan> {
    read_plan(input, None, true)
}

/// Parse retained native evidence using its authenticated engine, without relabeling another engine's tree.
pub fn parse_native_plan(input: &str, engine: Engine) -> Result<Plan> {
    read_plan(input, Some(engine), true)
}

/// A format hint can route a shared serialization. Retained evidence instead has an authenticated owner.
#[derive(Clone, Copy)]
enum PlanSource {
    Detect,
    Hint(Engine),
    Retained(culprit_core::ResolvedEngine),
}

impl PlanSource {
    fn hint(engine: Option<Engine>) -> Self {
        engine.map_or(Self::Detect, Self::Hint)
    }

    fn id(self) -> Option<Engine> {
        match self {
            Self::Detect => None,
            Self::Hint(id) => Some(id),
            Self::Retained(owner) => Some(owner.id()),
        }
    }
}

fn read_plan(input: &str, source_engine: Option<Engine>, original_input: bool) -> Result<Plan> {
    read_plan_with(input, PlanSource::hint(source_engine), original_input, None, |_, _| {})
        .map_err(PlanReadError::into_error)
}

fn read_plan_with(
    input: &str,
    source: PlanSource,
    original_input: bool,
    roster: Option<&PlanRoster<'_>>,
    mut observe: impl FnMut(PlanReadStep, PlanPolicy),
) -> std::result::Result<Plan, PlanReadError> {
    if input.len() > MAX_PLAN_BYTES {
        return Err(too_large(input.len()).into());
    }
    let cleaned = clean(input);
    // Keep the first line's indentation: text plans are read by column, and psql indents every line by one space.
    let block = cleaned.trim_end().trim_start_matches(['\n', '\r']);
    let block = match block.find(|c: char| !c.is_whitespace()) {
        Some(first) => &block[block[..first].rfind('\n').map_or(0, |n| n + 1)..],
        None => "",
    };
    let text = block.trim_start();
    if text.is_empty() {
        return Err(Error::invalid(t!("engine.plans.empty")).into());
    }
    // Use the original document whenever cleaning only removed surrounding whitespace.
    let without_bom = input.trim_start_matches('\u{feff}');
    let preserves_document = without_bom.len() == input.len() && input.trim_matches([' ', '\t', '\r', '\n']) == text;
    let document = if preserves_document { input } else { text };
    let positioned = original_input && preserves_document;
    let detected = detect_clean(document, positioned, roster.is_some())?.ok_or_else(|| unrecognized(text))?;
    let owner_hint = source.id();
    let format = owner_hint.map_or(detected, |engine| native_format(detected, engine));
    let unreadable = |e: Error| {
        let error =
            Error::invalid(message!("engine.plans.unreadable", format = format.label(), why = e.message_source()));
        match e.hint_source() {
            Some(hint) => error.with_hint(hint),
            None => error,
        }
    };
    // Portable inputs enter the same checked decoder used by browser diff and export.
    let portable = match (roster, format) {
        (Some(roster), PlanFormat::Culprit) => Some(decode_admitted_portable(
            document,
            PortableInput::Text { positioned },
            owner_hint,
            roster,
            &mut observe,
            unreadable,
        )?),
        _ => None,
    };
    let admitted = if let Some((_, policy)) = &portable {
        Some(*policy)
    } else if let Some(roster) = roster {
        let owner = codec_owner(format).expect("native formats have a codec owner");
        if matches!(source, PlanSource::Retained(source) if source.id() != owner) {
            return Err(source_engine_mismatch().into());
        }
        if let PlanSource::Hint(hint) = source {
            roster.resolve(&hint)?;
        }
        let policy = roster.resolve(&owner)?;
        roster.require_parser(policy, format)?;
        observe(PlanReadStep::Codec, policy);
        Some(policy)
    } else {
        None
    };
    let mut plan = if let Some((mut plan, _)) = portable {
        renumber_saved_plan(&mut plan);
        plan
    } else {
        match format {
            PlanFormat::ClickHouseJson => clickhouse::parse_at(document, positioned),
            PlanFormat::ShowplanXml => showplan(document, positioned),
            PlanFormat::PostgresJson => postgres_json(document, positioned),
            PlanFormat::YugabyteJson => yugabyte_json(document, positioned),
            PlanFormat::PostgresText => postgres_text(block),
            PlanFormat::MysqlJson => mysql_json(document, positioned, admitted),
            PlanFormat::MysqlTree => mysql_tree(text),
            PlanFormat::SqliteText if is_sqlite_text(without_bom) => {
                sqlite::parse_text_at(without_bom, original_input, admitted)
            }
            PlanFormat::SqliteText => sqlite::parse_text_at(text, false, admitted),
            PlanFormat::Culprit => culprit_json(document, positioned),
        }
        .map_err(unreadable)?
    };
    if owner_hint.is_some_and(|engine| engine != plan.engine) {
        return Err(source_engine_mismatch().into());
    }
    if let Some(policy) = admitted {
        require_codec_owner(&plan, policy)?;
    }
    // Before anything walks the tree: a deeper one would make the scan or file it's saved in unreadable.
    if plan.depth() > culprit_core::plan::MAX_PLAN_DEPTH {
        return Err(unreadable(culprit_core::plan::too_deep()).into());
    }
    if format != PlanFormat::Culprit {
        plan.raw = Some(block.into());
    }
    if let Some(roster) = roster {
        let view = roster.open(&plan)?;
        let policy = view.policy();
        observe(PlanReadStep::Insights, view.policy());
        plan.insights = Some(crate::insights::annotate_resolved(view));
        let view = PlanView::open(&plan, policy)?;
        observe(PlanReadStep::Presentation, view.policy());
        plan.view = Some(crate::view::plan_view_resolved(view));
    } else {
        crate::insights::annotate(&mut plan);
        crate::view::present_plan_standalone(&mut plan);
    }
    // A number past what a double holds (1e309) reads as infinity, which a saved plan writes as nothing: the scan or
    // file it's saved in would never read back.
    if !can_reopen(&plan) {
        return Err(unreadable(Error::invalid(t!("engine.plans.number_too_large"))).into());
    }
    if let Some(roster) = roster {
        roster.open(&plan)?;
    }
    Ok(plan)
}

fn source_engine_mismatch() -> Error {
    Error::invalid(t!("engine.plans.source_engine_mismatch"))
}

fn codec_owner(format: PlanFormat) -> Option<Engine> {
    Some(match format {
        PlanFormat::ClickHouseJson => Engine::Clickhouse,
        PlanFormat::ShowplanXml => Engine::Mssql,
        PlanFormat::PostgresJson | PlanFormat::PostgresText => postgres::ENGINE,
        PlanFormat::YugabyteJson => Engine::Yugabyte,
        PlanFormat::MysqlJson | PlanFormat::MysqlTree => Engine::Mysql,
        PlanFormat::SqliteText => Engine::Sqlite,
        PlanFormat::Culprit => return None,
    })
}

/// Check the saved model with its own deserializers. Detach each operator's children so
/// the same PlanNode deserializer can validate them one at a time on the worker stack.
fn can_reopen(plan: &Plan) -> bool {
    fn take_children(node: &mut Value) -> Vec<Value> {
        node.get_mut("children").and_then(Value::as_array_mut).map(std::mem::take).unwrap_or_default()
    }

    let Ok(mut saved) = serde_json::to_value(plan) else { return false };
    let mut pending = take_children(&mut saved["root"]);
    if serde_json::from_value::<Plan>(saved).is_err() {
        return false;
    }
    while let Some(mut node) = pending.pop() {
        pending.extend(take_children(&mut node));
        if serde_json::from_value::<PlanNode>(node).is_err() {
            return false;
        }
    }
    true
}

fn detect_clean(text: &str, positioned: bool, scoped: bool) -> Result<Option<PlanFormat>> {
    let prefix = text.trim_start();
    if prefix.starts_with('<') {
        return Ok(text.contains("ShowPlanXML").then_some(PlanFormat::ShowplanXml));
    }
    if prefix.starts_with('{') || prefix.starts_with('[') {
        let (value, _) = read_json(text, positioned)?;
        let format = json_format(&value);
        if scoped {
            let top = value.as_array().and_then(|items| items.first()).unwrap_or(&value);
            match format {
                Some(PlanFormat::PostgresJson | PlanFormat::YugabyteJson | PlanFormat::ClickHouseJson) => {
                    if let Some(root) = top.get("Plan") {
                        ingress_shape::require_json_tree_depth(root, "Plans")?;
                    }
                }
                Some(PlanFormat::MysqlJson) if top.get("query_block").is_none() => {
                    ingress_shape::require_json_tree_depth(top, "inputs")?;
                }
                _ => {}
            }
        }
        return Ok(format);
    }
    let first = prefix.lines().next().unwrap_or("").trim();
    if is_sqlite_text(text) {
        return Ok(Some(PlanFormat::SqliteText));
    }
    if first.starts_with("-> ") {
        return Ok(Some(PlanFormat::MysqlTree));
    }
    let pg_marks =
        |line: &str| line.contains("(cost=") || line.contains("(actual ") || line.contains("(never executed)");
    if pg_marks(first) || text.lines().any(|l| l.trim_start().starts_with("->  ")) {
        return Ok(Some(PlanFormat::PostgresText));
    }
    Ok(None)
}

fn read_json(text: &str, positioned: bool) -> Result<(Value, Option<String>)> {
    read_json_with(text, positioned, |document| serde_json::from_str(document))
}

fn read_json_with(
    text: &str,
    positioned: bool,
    decode: fn(&str) -> serde_json::Result<Value>,
) -> Result<(Value, Option<String>)> {
    let invalid = |reason: culprit_core::i18n::Message| {
        Error::invalid(message!("plans.parse.invalid_json", reason = reason))
            .with_hint(t!("engine.plans.unrecognized.hint"))
    };
    let value =
        decode(text).map_err(|error| invalid(json_parse_message(&error, positioned.then_some(text.as_bytes()))))?;
    unwrap_json(value, decode).map_err(|error| invalid(json_parse_message(&error, None)))
}

/// The plan object inside tool-specific wrappers: `[{"QUERY PLAN": [...]}]` (pgAdmin, psql -A), `{"EXPLAIN": "…"}`.
/// Returns the value and the statement text when a wrapper carried it.
fn unwrap_json(
    value: Value,
    decode: fn(&str) -> serde_json::Result<Value>,
) -> serde_json::Result<(Value, Option<String>)> {
    let mut value = value;
    let mut statement = None;
    for _ in 0..3 {
        let inner = match &value {
            Value::Array(items) if items.len() == 1 => items[0].as_object().and_then(wrapper_value),
            Value::Object(o) => wrapper_value(o),
            _ => None,
        };
        let Some(inner) = inner else { break };
        value = match inner {
            Value::String(s) => decode(&s)?,
            other => other,
        };
    }
    let top = match &value {
        Value::Array(items) => items.first().and_then(Value::as_object),
        Value::Object(o) => Some(o),
        _ => None,
    };
    if let Some(top) = top {
        statement =
            ["Query Text", "query"].iter().find_map(|k| top.get(*k).and_then(Value::as_str)).map(str::to_string);
    }
    Ok((value, statement))
}

fn wrapper_value(o: &Map<String, Value>) -> Option<Value> {
    if o.len() != 1 {
        return None;
    }
    ["QUERY PLAN", "EXPLAIN", "explain"].iter().find_map(|k| o.get(*k).cloned())
}

fn json_format(value: &Value) -> Option<PlanFormat> {
    let top = match value {
        Value::Array(items) => items.first()?,
        other => other,
    };
    let o = top.as_object()?;
    if clickhouse::recognized(value) {
        return Some(PlanFormat::ClickHouseJson);
    }
    if o.contains_key("Plan") {
        Some(
            if ["Storage Read Requests", "Storage Table Read Requests", "Storage Filter", "Storage Index Filter"]
                .iter()
                .any(|key| contains_key(value, key))
            {
                PlanFormat::YugabyteJson
            } else {
                PlanFormat::PostgresJson
            },
        )
    } else if o.contains_key("query_block") || (o.contains_key("operation") && o.contains_key("access_type")) {
        Some(PlanFormat::MysqlJson)
    } else if o.contains_key("root") && o.contains_key("engine") && o.contains_key("total_cost") {
        Some(PlanFormat::Culprit)
    } else {
        None
    }
}

fn unrecognized(text: &str) -> Error {
    let first = text.lines().next().unwrap_or("").trim();
    let message = if text.contains("<explain xmlns=\"http://www.postgresql.org") || first.starts_with("- Plan:") {
        t!("engine.plans.unrecognized.postgres_xml_yaml")
    } else if text.starts_with('<') {
        t!("engine.plans.unrecognized.xml")
    } else if text.contains("|--") {
        t!("engine.plans.unrecognized.showplan_text")
    } else if text.starts_with('{') || text.starts_with('[') {
        t!("engine.plans.unrecognized.json")
    } else {
        t!("engine.plans.unrecognized.other")
    };
    Error::invalid(message).with_hint(t!("engine.plans.unrecognized.hint"))
}

fn too_large(len: usize) -> Error {
    Error::invalid(t!("engine.plans.too_large", size = (len / (1024 * 1024)).to_string()))
}

/// Strip what database clients wrap around a plan: psql's `QUERY PLAN` header, dashes, `+` continuations and
/// `(26 rows)` footer; the mysql client's table borders and `*** 1. row ***` / `EXPLAIN:` labels; quoted grid copies.
fn clean(text: &str) -> String {
    let text = text.trim_start_matches('\u{feff}');
    // The sqlite3 shell heads its tree with the `QUERY PLAN` line psql prints above a plan, dropped below: keep it.
    if is_sqlite_text(text) {
        return text.trim_end().to_string();
    }
    let is_border = |t: &str| !t.is_empty() && t.chars().all(|c| matches!(c, '-' | '+'));
    let is_header = |t: &str| matches!(t.trim_matches('|').trim(), "QUERY PLAN" | "EXPLAIN");
    let is_footer = |t: &str| {
        t.strip_prefix('(')
            .and_then(|r| r.strip_suffix(" rows)").or_else(|| r.strip_suffix(" row)")))
            .is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()))
    };
    let is_banner = |t: &str| t.starts_with("***") && t.ends_with("***") && t.contains(". row");
    let decorated = text.lines().any(|l| is_header(l.trim())) && text.lines().any(|l| is_border(l.trim()));
    let mut lines: Vec<String> = Vec::new();
    for line in text.lines() {
        let t = line.trim();
        if is_border(t) || is_header(t) || is_footer(t) || is_banner(t) {
            continue;
        }
        let mut line = line.trim_end().to_string();
        if decorated && line.ends_with('+') {
            line = line.trim_end_matches('+').trim_end().to_string();
        }
        if let Some(rest) = line.trim_start().strip_prefix("EXPLAIN: ") {
            line = rest.to_string();
        }
        if let Some(rest) = line.strip_prefix("| ") {
            line = rest.to_string();
        }
        if line.ends_with(" |") || line.ends_with("\t|") {
            line = line[..line.len() - 1].trim_end().to_string();
        }
        lines.push(line);
    }
    let non_empty: Vec<&String> = lines.iter().filter(|l| !l.trim().is_empty()).collect();
    if !non_empty.is_empty()
        && non_empty.iter().all(|l| l.trim().len() >= 2 && l.trim().starts_with('"') && l.trim().ends_with('"'))
    {
        lines = lines
            .iter()
            .map(|l| {
                let t = l.trim();
                if t.len() >= 2 { t[1..t.len() - 1].replace("\"\"", "\"") } else { t.to_string() }
            })
            .collect();
    }
    lines.join("\n")
}

fn showplan(text: &str, positioned: bool) -> Result<Plan> {
    // Declarations may have been rewritten by decode. Keep accepting a pasted declaration
    // preceded by whitespace, which the XML parser itself would reject.
    let (xml, original) = xml::document_text(text);
    let has_encoding_marker = XML_ENCODINGS.iter().any(|&(old, new)| xml.contains(old) || xml.contains(new));
    mssql::parse_statement_at(xml, None, positioned && original && !has_encoding_marker)
}

fn postgres_json(text: &str, positioned: bool) -> Result<Plan> {
    let (value, statement) = read_json(text, positioned)?;
    postgres_value(&value, statement.as_deref())
}

fn postgres_value(value: &Value, statement: Option<&str>) -> Result<Plan> {
    let kind = if contains_key(value, "Actual Loops") { PlanKind::Actual } else { PlanKind::Estimated };
    postgres::from_value(value, kind, statement)
}

fn yugabyte_json(text: &str, positioned: bool) -> Result<Plan> {
    let (value, statement) = read_json(text, positioned)?;
    let kind = if contains_key(&value, "Actual Loops") { PlanKind::Actual } else { PlanKind::Estimated };
    yugabyte::from_value(&value, kind, statement.as_deref())
}

fn postgres_text(text: &str) -> Result<Plan> {
    postgres_value(&postgres::text::to_json(text)?, None)
}

fn mysql_json(text: &str, positioned: bool, policy: Option<PlanPolicy>) -> Result<Plan> {
    let (value, statement) = read_json(text, positioned)?;
    let value = match value {
        Value::Array(mut items) if !items.is_empty() => items.swap_remove(0),
        other => other,
    };
    if value.get("query_block").is_some() {
        // A generic JSON map has already collapsed and reordered old MariaDB join members.
        // Re-read that native format from the saved document, including a tool wrapper's inner text.
        let (ordered, _) = read_json_with(text, positioned, mysql::json_members::parse)?;
        let ordered = match ordered {
            Value::Array(mut items) if !items.is_empty() => items.swap_remove(0),
            other => other,
        };
        return mysql::from_normalized_json(&ordered, text, PlanKind::Estimated, statement.as_deref(), None, policy);
    }
    // Version 2 nodes carry the same operation text as the tree format; draw them through the tree reader.
    let mut tree = String::new();
    mysql_v2::tree(&value, 0, &mut tree);
    let mut plan = mysql::tree::parse(&tree, statement.as_deref(), None)?;
    plan.kind = if contains_key(&value, "actual_rows") { PlanKind::Actual } else { PlanKind::Estimated };
    mysql_v2::fill_objects(&value, &mut plan.root);
    Ok(plan)
}

fn is_sqlite_text(text: &str) -> bool {
    sqlite::is_text_plan(text)
}

fn mysql_tree(text: &str) -> Result<Plan> {
    let mut plan = mysql::tree::parse(text, None, None)?;
    if !text.contains("(actual ") && !text.contains("(never executed)") {
        plan.kind = PlanKind::Estimated;
    }
    Ok(plan)
}

fn portable_plan_owner(value: &Value) -> Option<&str> {
    let object = value.as_object()?;
    let owner = object.get("engine")?.as_str()?;
    if !object.get("root").is_some_and(Value::is_object)
        || !object.get("total_cost").is_some_and(Value::is_number)
        || object.get("kind").is_some_and(|kind| !kind.is_string())
        || ["warnings", "index_hints"].iter().any(|field| object.get(*field).is_some_and(|v| !v.is_array()))
        || ["props", "facts"].iter().any(|field| object.get(*field).is_some_and(|v| !v.is_object()))
        || ["statement", "raw"]
            .iter()
            .any(|field| object.get(*field).is_some_and(|value| !(value.is_null() || value.is_string())))
    {
        return None;
    }
    Some(owner)
}

fn carries_showplan_native_facts(value: &Value) -> bool {
    fn present(value: &Value, path: &str) -> bool {
        value.pointer(path).is_some_and(|fact| !fact.is_null())
    }

    fn has_native_node_fact(node: &Value) -> bool {
        // The untyped decoder already bounded JSON nesting.
        present(node, "/runtime/page_server_io")
            || present(node, "/facts/scan_completion")
            || matches!(
                node.pointer("/facts/relational_input/kind").and_then(Value::as_str),
                Some("table-valued-parameter" | "local-table-variable")
            )
            || node
                .get("children")
                .and_then(Value::as_array)
                .is_some_and(|children| children.iter().any(has_native_node_fact))
    }

    // These are the Showplan fields whose deserializers validate or discard native evidence.
    // The full typed owner walk still checks the surviving facts and their containing records.
    present(value, "/facts/current_type_schema")
        || present(value, "/facts/memory_grant_feedback")
        || value.get("root").is_some_and(has_native_node_fact)
}

fn require_codec_owner(plan: &Plan, policy: PlanPolicy) -> Result<()> {
    if plan.engine != policy.id() {
        return Err(source_engine_mismatch());
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum PortableInput {
    Text { positioned: bool },
    Wire,
}

impl PortableInput {
    fn require_operator_depth<'a, T: 'a>(self, root: &'a T, children: impl Fn(&'a T) -> &'a [T]) -> Result<()> {
        match self {
            Self::Text { .. } => ingress_shape::require_tree_depth(root, children),
            Self::Wire => ingress_shape::require_portable_tree_depth(root, children).map_err(Into::into),
        }
    }

    fn error(self, reason: culprit_core::i18n::Message) -> Error {
        match self {
            Self::Text { .. } => saved_json_error(reason),
            Self::Wire => Error::invalid(reason),
        }
    }

    fn coordinates(self, text: &str) -> Option<&[u8]> {
        matches!(self, Self::Text { positioned: true }).then_some(text.as_bytes())
    }
}

fn decode_admitted_portable(
    text: &str,
    input: PortableInput,
    expected: Option<Engine>,
    roster: &PlanRoster<'_>,
    mut observe: impl FnMut(PlanReadStep, PlanPolicy),
    unreadable: impl Fn(Error) -> Error,
) -> std::result::Result<(Plan, PlanPolicy), PlanReadError> {
    if text.len() > MAX_PLAN_BYTES {
        return Err(too_large(text.len()).into());
    }
    let envelope: Value = decode_saved_json(text, input, || {}).map_err(&unreadable)?;
    let tag = portable_plan_owner(&envelope).ok_or_else(|| unreadable(input.error(message!("plans.parse.data"))))?;
    input
        .require_operator_depth(&envelope["root"], |node| {
            node.get("children").and_then(Value::as_array).map_or(&[], Vec::as_slice)
        })
        .map_err(&unreadable)?;
    if expected.is_some_and(|id| tag != culprit_core::wire_name(&id)) {
        return Err(source_engine_mismatch().into());
    }
    let policy = roster.resolve_tag(tag)?;
    roster.require_parser(policy, PlanFormat::Culprit)?;
    view::require_showplan_fact_owner(policy.id(), carries_showplan_native_facts(&envelope))?;
    drop(envelope);
    let plan = decode_saved_json(text, input, || observe(PlanReadStep::Codec, policy)).map_err(&unreadable)?;
    require_codec_owner(&plan, policy)?;
    if matches!(input, PortableInput::Text { .. }) && plan.depth() > culprit_core::plan::MAX_PLAN_DEPTH {
        return Err(unreadable(culprit_core::plan::too_deep()).into());
    }
    roster.open(&plan)?;
    Ok((plan, policy))
}

fn saved_json_error(reason: culprit_core::i18n::Message) -> Error {
    Error::invalid(message!("engine.plans.saved_json_unreadable", reason = reason))
        .with_hint(message!("engine.plans.saved_json_hint"))
}

fn decode_saved_json<T: serde::de::DeserializeOwned>(
    text: &str,
    input: PortableInput,
    enter_decoder: impl FnOnce(),
) -> Result<T> {
    enter_decoder();
    serde_json::from_str(text).map_err(|error| input.error(json_parse_message(&error, input.coordinates(text))))
}

fn culprit_json(text: &str, positioned: bool) -> Result<Plan> {
    let mut plan = decode_saved_json(text, PortableInput::Text { positioned }, || {})?;
    renumber_saved_plan(&mut plan);
    Ok(plan)
}

fn renumber_saved_plan(plan: &mut Plan) {
    let original_ids = unique_node_ids(plan);
    renumber(&mut plan.root, &mut 0, original_ids.as_ref());
}

fn unique_node_ids(plan: &Plan) -> Option<BTreeMap<u32, u32>> {
    let mut ids = BTreeMap::new();
    for (next, node) in plan.nodes().into_iter().enumerate() {
        if ids.insert(node.id, u32::try_from(next).ok()?).is_some() {
            return None;
        }
    }
    Some(ids)
}

fn renumber(node: &mut PlanNode, next: &mut u32, original_ids: Option<&BTreeMap<u32, u32>>) {
    // Resolve the supplied role against original unique direct children before any child IDs change. Missing,
    // dangling or ambiguous references remain unknown; renumbering cannot create or choose native ownership.
    let build = node.facts().hash_build_input.and_then(|original| {
        if node.children.iter().filter(|child| child.id == original).count() != 1 {
            return None;
        }
        original_ids?.get(&original).copied()
    });
    node.facts_mut().hash_build_input = build;
    node.id = *next;
    *next += 1;
    node.children.iter_mut().for_each(|child| renumber(child, next, original_ids));
}

fn contains_key(value: &Value, key: &str) -> bool {
    match value {
        Value::Object(o) => o.contains_key(key) || o.values().any(|v| contains_key(v, key)),
        Value::Array(items) => items.iter().any(|v| contains_key(v, key)),
        _ => false,
    }
}

mod mysql_v2 {
    use culprit_core::PlanNode;
    use serde_json::Value;

    /// Render a version 2 node as an EXPLAIN tree line, then its inputs four spaces deeper.
    pub fn tree(node: &Value, depth: usize, out: &mut String) {
        let op = node.get("operation").and_then(Value::as_str).unwrap_or("Operation");
        out.push_str(&"    ".repeat(depth));
        out.push_str("-> ");
        out.push_str(op.lines().next().unwrap_or(op));
        let num = |k: &str| node.get(k).and_then(Value::as_f64);
        let mut stats = Vec::new();
        if let Some(cost) = num("estimated_total_cost") {
            stats.push(format!("cost={cost}"));
        }
        if let Some(rows) = num("estimated_rows") {
            stats.push(format!("rows={rows}"));
        }
        if !stats.is_empty() {
            out.push_str(&format!("  ({})", stats.join(" ")));
        }
        if let Some(rows) = num("actual_rows") {
            let first = num("actual_first_row_ms").unwrap_or(0.0);
            let last = num("actual_last_row_ms").unwrap_or(first);
            let loops = num("actual_loops").unwrap_or(1.0);
            out.push_str(&format!(" (actual time={first}..{last} rows={rows} loops={loops})"));
        }
        out.push('\n');
        for input in node.get("inputs").and_then(Value::as_array).into_iter().flatten() {
            tree(input, depth + 1, out);
        }
    }

    /// Version 2 names each table and its schema, which the tree text only gives as an alias. Walks both trees
    /// together and stops wherever their shapes differ.
    pub fn fill_objects(json: &Value, node: &mut PlanNode) {
        if let Some(table) = json.get("table_name").and_then(Value::as_str) {
            node.object = Some(match json.get("schema_name").and_then(Value::as_str) {
                Some(schema) => format!("{schema}.{table}"),
                None => table.to_string(),
            });
        }
        if let Some(index) = json.get("index_name").and_then(Value::as_str) {
            node.index = Some(index.to_string());
        }
        let inputs: &[Value] = json.get("inputs").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]);
        if inputs.len() == node.children.len() {
            for (input, child) in inputs.iter().zip(node.children.iter_mut()) {
                fill_objects(input, child);
            }
        }
    }
}
