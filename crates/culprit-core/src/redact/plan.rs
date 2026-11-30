//! Plan tree, `PlanFacts`, `PlanNodeFacts`, and native plan format (Showplan XML, EXPLAIN JSON, text) redaction.

use crate::model::{Engine, Properties};
use crate::plan::{Plan, PlanNode};

use super::sql::{redact_prose, redact_sql, redact_strings, strip_database, strip_parts};
mod parameter_types;

/// Units a plan writes after a measured number: MySQL's `data_read_per_join` ("106M", "1G"), sizes ("8kB", "4MB"),
/// times ("0.5ms") and shares ("10%").
const MEASUREMENT_UNITS: &[&str] = &[
    "K", "M", "G", "T", "P", "E", "B", "KB", "kB", "MB", "GB", "TB", "KiB", "MiB", "GiB", "TiB", "ms", "us", "s", "%",
];

/// A value that is a measurement (cost, rows, a size, a flag), not text that could hold data. A whole value that is a
/// number with a unit is the plan's own figure: a literal from the statement is never only that.
pub(super) fn is_measurement(value: &str) -> bool {
    let v = value.trim();
    let unit_at = v.find(|c: char| !(c.is_ascii_digit() || c == '.')).unwrap_or(v.len());
    let (number, unit) = v.split_at(unit_at);
    v.parse::<f64>().is_ok()
        || (number.parse::<f64>().is_ok() && MEASUREMENT_UNITS.contains(&unit.trim_start()))
        || matches!(v.to_ascii_lowercase().as_str(), "true" | "false" | "yes" | "no")
}

fn redact_props(props: &Properties, engine: Engine) -> Properties {
    props
        .iter()
        .map(|(k, v)| {
            (
                k.clone(),
                if is_measurement(v) {
                    v.clone()
                } else {
                    let value = redact_sql(v, engine);
                    if engine == Engine::Mssql { strip_database(&value) } else { value }
                },
            )
        })
        .collect()
}

fn redact_plan_expression(text: &str) -> String {
    let mut prefix = "__culprit_plan_reference_".to_string();
    while text.contains(&prefix) {
        prefix.push('_');
    }
    let mut mapped = String::with_capacity(text.len());
    let mut rest = text;
    let mut refs = Vec::new();
    while let Some(at) = rest.find("SubPlan ") {
        let start = at + "SubPlan ".len();
        let digits = rest[start..].chars().take_while(char::is_ascii_digit).count();
        mapped.push_str(&rest[..at]);
        if digits == 0 || rest[..at].chars().last().is_some_and(|c| c.is_alphanumeric() || c == '_') {
            mapped.push_str("SubPlan ");
            rest = &rest[start..];
            continue;
        }
        let original = &rest[at..start + digits];
        let token = format!("{prefix}{}END", refs.len());
        mapped.push_str(&token);
        refs.push((token, original.to_string()));
        rest = &rest[start + digits..];
    }
    mapped.push_str(rest);
    let mut masked = redact_sql(&mapped, Engine::Postgres);
    for (token, original) in refs {
        masked = masked.replace(&token, &original);
    }
    masked
}

fn redact_plan_text(text: &str, engine: Engine) -> String {
    let redacted = if engine.sql_syntax() == crate::SqlSyntax::Postgres {
        redact_plan_expression(text)
    } else {
        redact_sql(text, engine)
    };
    if engine == Engine::Mssql { strip_database(&redacted) } else { redacted }
}

/// The plan with literal values replaced in its statement, predicates and text properties. The original plan text
/// (`raw`) is dropped; use [`redact_native`] for that.
pub fn redact_plan(plan: &Plan) -> Plan {
    fn node(n: &PlanNode, engine: Engine) -> PlanNode {
        let facts = {
            let mut f = n.facts.clone();
            f.selectivity_guess = f.selectivity_guess.as_deref().map(|v| redact_prose(v, engine));
            f.partition_pruning = f.partition_pruning.as_deref().map(|v| redact_prose(v, engine));
            f.join_filter = f.join_filter.as_deref().map(|v| redact_plan_text(v, engine));
            f.storage = f.storage.as_deref().map(|v| redact_strings(v, engine));
            f.join_buffer = f.join_buffer.as_deref().map(|v| redact_strings(v, engine));
            f.join_buffer_join_type = f.join_buffer_join_type.as_deref().map(|v| redact_strings(v, engine));
            f.index_method = f.index_method.as_deref().map(|v| redact_strings(v, engine));
            f.aggregate_strategy = f.aggregate_strategy.as_deref().map(|v| redact_strings(v, engine));
            f.conditions = f.conditions.iter().map(|v| redact_plan_text(v, engine)).collect();
            f.columns_without_statistics =
                f.columns_without_statistics.iter().map(|v| redact_plan_text(v, engine)).collect();
            f.used_key_parts = f.used_key_parts.iter().map(|v| redact_plan_text(v, engine)).collect();
            f.output_columns =
                f.output_columns.as_ref().map(|values| values.iter().map(|v| redact_plan_text(v, engine)).collect());
            f.user_functions = f
                .user_functions
                .iter()
                .map(|v| {
                    let value = redact_plan_text(v, engine);
                    if engine == Engine::Mssql { strip_parts(&value, 2) } else { value }
                })
                .collect();
            for c in &mut f.conversions {
                c.expression = redact_plan_text(&c.expression, engine);
                if let crate::PlanConversionIssue::Other(v) = &mut c.issue {
                    *v = redact_strings(v, engine);
                }
            }
            if let Some(crate::PlanParentRelationship::Other(v)) = &mut f.parent_relationship {
                *v = redact_strings(v, engine);
            }
            for mode in [&mut f.actual_execution_mode, &mut f.estimated_execution_mode].into_iter().flatten() {
                if let crate::PlanExecutionMode::Other(v) = mode {
                    *v = redact_strings(v, engine);
                }
            }
            f
        };
        PlanNode {
            facts,
            runtime: n.runtime.as_ref().map(|runtime| {
                let mut runtime = runtime.clone();
                runtime.page_server_io = runtime.page_server_io.filter(|io| io.is_valid());
                runtime
            }),
            detail: n.detail.as_deref().map(|d| redact_plan_text(d, engine)),
            seek_predicate: n.seek_predicate.as_deref().map(|p| redact_plan_text(p, engine)),
            predicate: n.predicate.as_deref().map(|p| redact_plan_text(p, engine)),
            props: n
                .props
                .iter()
                .map(|(k, v)| (k.clone(), if is_measurement(v) { v.clone() } else { redact_plan_text(v, engine) }))
                .collect(),
            children: n.children.iter().map(|c| node(c, engine)).collect(),
            ..n.clone()
        }
    }
    let mut redacted = Plan {
        view: None,
        statement: plan.statement.as_deref().map(|s| redact_sql(s, plan.engine)),
        root: node(&plan.root, plan.engine),
        props: redact_props(&plan.props, plan.engine),
        raw: None,
        insights: None,
        ..plan.clone()
    };
    {
        let f = &mut redacted.facts;
        // Cache handles and current query references are private lookup proof, not shareable plan measurements.
        // Clearing this optional proof preserves the typed measurements without fabricating native tokens.
        f.retained = None;
        f.flavor = f.flavor.as_deref().map(|v| redact_strings(v, plan.engine));
        f.server_version = f.server_version.as_deref().map(|v| redact_strings(v, plan.engine));
        f.memory_grant_warning = f.memory_grant_warning.as_deref().map(|v| redact_strings(v, plan.engine));
        f.compiled_parameters = f.compiled_parameters.as_deref().map(|v| redact_plan_text(v, plan.engine));
        if let Some(context) = &mut f.parameter_context {
            redact_parameter_context(context, plan.engine);
        }
        for c in &mut f.conversions {
            c.expression = redact_plan_text(&c.expression, plan.engine);
            if let crate::PlanConversionIssue::Other(v) = &mut c.issue {
                *v = redact_strings(v, plan.engine);
            }
        }
        f.generic_plan_reason = f.generic_plan_reason.as_deref().map(|v| redact_prose(v, plan.engine));
        f.cost_basis = f.cost_basis.as_deref().map(|v| redact_prose(v, plan.engine));
        f.parallelism_blocker = f.parallelism_blocker.as_deref().map(|v| redact_strings(v, plan.engine));
        f.optimization_early_abort = f.optimization_early_abort.as_deref().map(|v| redact_strings(v, plan.engine));
        f.statistics_maintenance = f.statistics_maintenance.as_deref().map(|v| redact_plan_text(v, plan.engine));
        f.last_run_at = f.last_run_at.as_deref().map(|v| redact_strings(v, plan.engine));
        f.virtual_indexes = f.virtual_indexes.iter().map(|v| redact_strings(v, plan.engine)).collect();
    }
    redacted.render_recorded_messages();
    redacted
}

/// Redact safe native parameter metadata without re-evaluating or retaining its original literal values.
pub fn redact_parameter_context(context: &mut crate::plan_facts::PlanParameterContext, engine: Engine) {
    for parameter in &mut context.parameters {
        let name = parameter
            .name
            .as_deref()
            .map(|name| redact_plan_text(name, engine))
            .filter(|name| crate::plan_facts::parameter_name_is_valid(name));
        if name.is_none() || name != parameter.name {
            parameter.comparison = crate::plan_facts::PlanParameterComparison::Unavailable;
            parameter.integer_values_equal = None;
        }
        parameter.name = name;
        let original_type = parameter.data_type.take();
        let data_type = original_type
            .as_deref()
            .and_then(|data_type| {
                if engine.sql_syntax() == crate::SqlSyntax::Mssql {
                    parameter_types::redact(data_type)
                } else {
                    Some(redact_plan_text(data_type, engine))
                }
            })
            .filter(|data_type| crate::plan_facts::parameter_type_is_valid(data_type));
        if data_type != original_type {
            parameter.integer_values_equal = None;
        }
        parameter.data_type = data_type;
    }
    context.uses =
        std::mem::take(&mut context.uses).into_iter().filter(|usage| context.parameter(usage).is_some()).collect();
}

mod native_redact {
    use std::collections::BTreeSet;
    use std::ops::Range;

    use super::*;

    const MAX_XML_DEPTH: usize = 1024;

    /// Showplan XML attributes that carry SQL text or values.
    const SHOWPLAN_TEXT: &[&str] = &[
        "StatementText",
        "ScalarString",
        "ParameterCompiledValue",
        "ParameterRuntimeValue",
        "ConstValue",
        "ParameterizedText",
        "Expression",
    ];

    /// The plan's original text (a .sqlplan, EXPLAIN JSON or text) with literal values redacted, keeping its format so it
    /// opens in the engine's own tools.
    pub fn redact_native(raw: &str, engine: Engine) -> String {
        let trimmed = raw.trim_start_matches('\u{feff}').trim_start();
        if trimmed.starts_with('<') {
            return redact_showplan(raw);
        }
        if (trimmed.starts_with('{') || trimmed.starts_with('['))
            && let Ok(mut value) = serde_json::from_str::<serde_json::Value>(trimmed)
        {
            redact_json(&mut value, engine);
            return serde_json::to_string_pretty(&value).unwrap_or_default();
        }
        raw.lines().map(|line| redact_text_line(line, engine)).collect::<Vec<_>>().join("\n")
    }

    /// True iff `xml` is a well-formed, DTD-free, PI-free XML 1.0 document bounded by `MAX_XML_DEPTH` whose single root
    /// element has local name `"ShowPlanXML"`.
    pub fn is_showplan_xml_document(xml: &str) -> bool {
        let Some(offset) = skip_optional_xml_decl(xml) else { return false };
        let mut scanner = XmlScanner::new(&xml[offset..], MAX_XML_DEPTH, true);
        scanner.scan().is_some() && scanner.root_local_name == Some("ShowPlanXML")
    }

    #[cfg(test)]
    pub(crate) fn test_xml_attribute(xml: &str, element: &str, attr_name: &str) -> Option<String> {
        let offset = skip_optional_xml_decl(xml)?;
        let mut scanner = XmlScanner::new(&xml[offset..], MAX_XML_DEPTH, false);
        scanner.scan()?;
        scanner
            .observed_attrs
            .into_iter()
            .find(|(el, name, _)| *el == element && *name == attr_name)
            .map(|(_, _, val)| val)
    }

    #[cfg(test)]
    pub(crate) fn test_xml_element_text(xml: &str, element: &str) -> Option<String> {
        let offset = skip_optional_xml_decl(xml)?;
        let mut scanner = XmlScanner::new(&xml[offset..], MAX_XML_DEPTH, false);
        scanner.scan()?;
        scanner.observed_texts.into_iter().find(|(el, _)| *el == element).map(|(_, val)| val)
    }

    fn redact_showplan(xml: &str) -> String {
        let Some(offset) = skip_optional_xml_decl(xml) else { return redaction_failed() };
        // Fragment mode matches wrapping inside `<culprit>...</culprit>`, leaving `MAX_XML_DEPTH - 1` inner levels.
        let mut scanner = XmlScanner::new(&xml[offset..], MAX_XML_DEPTH - 1, false);
        let Some(mut replacements) = scanner.scan() else { return redaction_failed() };
        if !scanner.saw_markup {
            return redaction_failed();
        }
        replacements.sort_by_key(|(range, _)| range.start);
        let mut out = String::with_capacity(xml.len());
        let mut copied = 0;
        for (range, replacement) in replacements {
            let start = range.start + offset;
            let end = range.end + offset;
            out.push_str(&xml[copied..start]);
            out.push_str(&replacement);
            copied = end;
        }
        out.push_str(&xml[copied..]);
        out
    }

    fn skip_optional_xml_decl(xml: &str) -> Option<usize> {
        let without_bom = xml.strip_prefix('\u{feff}').unwrap_or(xml);
        let bom_len = xml.len() - without_bom.len();
        let ws_len = without_bom.len() - without_bom.trim_start_matches(is_xml_whitespace).len();
        let trimmed = &without_bom[ws_len..];
        if let Some(after_xml) = trimmed.strip_prefix("<?xml")
            && after_xml.starts_with(is_xml_whitespace)
        {
            let mut pos = 5;
            let mut seen = BTreeSet::new();
            loop {
                let before_ws = pos;
                pos += after_xml[pos - 5..]
                    .chars()
                    .take_while(|c| is_xml_whitespace(*c))
                    .map(char::len_utf8)
                    .sum::<usize>();
                let rest = &trimmed[pos..];
                if rest.starts_with("?>") {
                    if seen.is_empty() {
                        return None;
                    }
                    return Some(bom_len + ws_len + pos + 2);
                }
                if pos == before_ws {
                    return None;
                }
                let (attr_name, next_pos) = parse_xml_name(rest)?;
                if !matches!(attr_name, "version" | "encoding" | "standalone") || !seen.insert(attr_name) {
                    return None;
                }
                pos += next_pos;
                pos += trimmed[pos..].chars().take_while(|c| is_xml_whitespace(*c)).map(char::len_utf8).sum::<usize>();
                if !trimmed[pos..].starts_with('=') {
                    return None;
                }
                pos += 1;
                pos += trimmed[pos..].chars().take_while(|c| is_xml_whitespace(*c)).map(char::len_utf8).sum::<usize>();
                let quote = trimmed[pos..].chars().next().filter(|c| matches!(c, '"' | '\''))?;
                pos += 1;
                let (_, _, consumed) = decode_attr_value(&trimmed[pos..], quote)?;
                pos += consumed;
            }
        }
        Some(0)
    }

    struct XmlScanner<'a> {
        input: &'a str,
        max_depth: usize,
        strict_document: bool,
        root_count: usize,
        root_local_name: Option<&'a str>,
        saw_markup: bool,
        #[cfg(test)]
        observed_attrs: Vec<(&'a str, &'a str, String)>,
        #[cfg(test)]
        observed_texts: Vec<(&'a str, String)>,
    }

    impl<'a> XmlScanner<'a> {
        fn new(input: &'a str, max_depth: usize, strict_document: bool) -> Self {
            Self {
                input,
                max_depth,
                strict_document,
                root_count: 0,
                root_local_name: None,
                saw_markup: false,
                #[cfg(test)]
                observed_attrs: Vec::new(),
                #[cfg(test)]
                observed_texts: Vec::new(),
            }
        }

        fn scan(&mut self) -> Option<Vec<(Range<usize>, String)>> {
            let mut pos = 0usize;
            let mut stack: Vec<&'a str> = Vec::new();
            let mut replacements = Vec::new();
            let s = self.input;

            while pos < s.len() {
                if s[pos..].starts_with('<') {
                    let rest = &s[pos..];
                    if let Some(after_open) = rest.strip_prefix("<!--") {
                        let end_rel = after_open.find("-->")?;
                        let body = &after_open[..end_rel];
                        if body.contains("--") || body.ends_with('-') || !body.chars().all(is_xml_char) {
                            return None;
                        }
                        let end = pos + 4 + end_rel + 3;
                        replacements.push((pos..end, "<!-- … -->".to_string()));
                        self.saw_markup = true;
                        pos = end;
                    } else if let Some(after_open) = rest.strip_prefix("<![CDATA[") {
                        if self.strict_document && stack.is_empty() {
                            return None;
                        }
                        let end_rel = after_open.find("]]>")?;
                        let raw_cdata = &after_open[..end_rel];
                        if !raw_cdata.chars().all(is_xml_char) {
                            return None;
                        }
                        let end = pos + 9 + end_rel + 3;
                        let decoded = normalize_text_newlines(raw_cdata);
                        #[cfg(test)]
                        if let Some(&parent) = stack.last() {
                            self.observed_texts.push((local_xml_name(parent), decoded.clone()));
                        }
                        if !decoded.trim().is_empty() {
                            replacements
                                .push((pos..end, xml_escape(&strip_database(&redact_sql(&decoded, Engine::Mssql)))));
                        }
                        self.saw_markup = true;
                        pos = end;
                    } else if rest.starts_with("<?") || rest.starts_with("<!") {
                        return None;
                    } else if let Some(after_close) = rest.strip_prefix("</") {
                        let (tag, name_len) = parse_xml_name(after_close)?;
                        let mut p = pos + 2 + name_len;
                        p += s[p..].chars().take_while(|c| is_xml_whitespace(*c)).map(char::len_utf8).sum::<usize>();
                        if !s[p..].starts_with('>') || stack.pop() != Some(tag) {
                            return None;
                        }
                        pos = p + 1;
                    } else {
                        let (tag, name_len) = parse_xml_name(&rest[1..])?;
                        if stack.len() >= self.max_depth {
                            return None;
                        }
                        if stack.is_empty() {
                            self.root_count += 1;
                            if self.strict_document && self.root_count > 1 {
                                return None;
                            }
                            if self.root_local_name.is_none() {
                                self.root_local_name = Some(local_xml_name(tag));
                            }
                        }
                        self.saw_markup = true;
                        let mut p = pos + 1 + name_len;
                        let mut seen_attrs = BTreeSet::new();
                        loop {
                            let ws_bytes: usize =
                                s[p..].chars().take_while(|c| is_xml_whitespace(*c)).map(char::len_utf8).sum();
                            p += ws_bytes;
                            if s[p..].starts_with("/>") {
                                pos = p + 2;
                                break;
                            }
                            if s[p..].starts_with('>') {
                                stack.push(tag);
                                pos = p + 1;
                                break;
                            }
                            if ws_bytes == 0 {
                                return None;
                            }
                            let (attr_name, attr_len) = parse_xml_name(&s[p..])?;
                            if !seen_attrs.insert(attr_name) {
                                return None;
                            }
                            p += attr_len;
                            p +=
                                s[p..].chars().take_while(|c| is_xml_whitespace(*c)).map(char::len_utf8).sum::<usize>();
                            if !s[p..].starts_with('=') {
                                return None;
                            }
                            p += 1;
                            p +=
                                s[p..].chars().take_while(|c| is_xml_whitespace(*c)).map(char::len_utf8).sum::<usize>();
                            let quote = s[p..].chars().next().filter(|c| matches!(c, '"' | '\''))?;
                            p += 1;
                            let val_start = p;
                            let (decoded, inner_len, consumed) = decode_attr_value(&s[p..], quote)?;
                            let val_end = val_start + inner_len;
                            p += consumed;
                            #[cfg(test)]
                            self.observed_attrs.push((local_xml_name(tag), local_xml_name(attr_name), decoded.clone()));
                            let replacement = match attr_name {
                                "Database" => Some("[database]".to_string()),
                                "Server" => Some("[server]".to_string()),
                                "LowBoundary" | "HighBoundary" => Some("?".to_string()),
                                "ParameterDataType" => {
                                    Some(xml_escape(&parameter_types::redact(&decoded).unwrap_or_default()))
                                }
                                name if SHOWPLAN_TEXT.contains(&name) => {
                                    Some(xml_escape(&strip_database(&redact_sql(&decoded, Engine::Mssql))))
                                }
                                _ => None,
                            };
                            if let Some(replacement) = replacement {
                                replacements.push((val_start..val_end, replacement));
                            }
                        }
                    }
                } else {
                    let next_lt = s[pos..].find('<').map_or(s.len(), |rel| pos + rel);
                    let raw_text = &s[pos..next_lt];
                    if raw_text.contains("]]>") {
                        return None;
                    }
                    let decoded = decode_text_node(raw_text)?;
                    if self.strict_document && stack.is_empty() && !decoded.chars().all(is_xml_whitespace) {
                        return None;
                    }
                    #[cfg(test)]
                    if let Some(&parent) = stack.last() {
                        self.observed_texts.push((local_xml_name(parent), decoded.clone()));
                    }
                    if !decoded.trim().is_empty() {
                        replacements
                            .push((pos..next_lt, xml_escape(&strip_database(&redact_sql(&decoded, Engine::Mssql)))));
                    }
                    pos = next_lt;
                }
            }

            if !stack.is_empty() || (self.strict_document && self.root_count != 1) {
                return None;
            }
            Some(replacements)
        }
    }

    fn local_xml_name(name: &str) -> &str {
        name.rsplit_once(':').map_or(name, |(_, local)| local)
    }

    fn is_xml_whitespace(c: char) -> bool {
        matches!(c, ' ' | '\t' | '\r' | '\n')
    }

    fn is_xml_char(c: char) -> bool {
        matches!(c, '\t' | '\n' | '\r' | '\u{20}'..='\u{D7FF}' | '\u{E000}'..='\u{FFFD}' | '\u{10000}'..='\u{10FFFF}')
    }

    fn is_name_start_char(c: char) -> bool {
        matches!(
            c,
            ':'
                | 'A'..='Z'
                | '_'
                | 'a'..='z'
                | '\u{C0}'..='\u{D6}'
                | '\u{D8}'..='\u{F6}'
                | '\u{F8}'..='\u{2FF}'
                | '\u{370}'..='\u{37D}'
                | '\u{37F}'..='\u{1FFF}'
                | '\u{200C}'..='\u{200D}'
                | '\u{2070}'..='\u{218F}'
                | '\u{2C00}'..='\u{2FEF}'
                | '\u{3001}'..='\u{D7FF}'
                | '\u{F900}'..='\u{FDCF}'
                | '\u{FDF0}'..='\u{FFFD}'
                | '\u{10000}'..='\u{EFFFF}'
        )
    }

    fn is_name_char(c: char) -> bool {
        is_name_start_char(c)
            || matches!(c, '-' | '.' | '0'..='9' | '\u{B7}' | '\u{0300}'..='\u{036F}' | '\u{203F}'..='\u{2040}')
    }

    fn parse_xml_name(s: &str) -> Option<(&str, usize)> {
        let mut chars = s.chars();
        let first = chars.next().filter(|c| is_name_start_char(*c))?;
        let rest_bytes: usize = chars.take_while(|c| is_name_char(*c)).map(char::len_utf8).sum();
        let len = first.len_utf8() + rest_bytes;
        let name = &s[..len];
        if name.starts_with(':') || name.ends_with(':') || name.matches(':').count() > 1 {
            return None;
        }
        Some((name, len))
    }

    fn decode_entity(s: &str) -> Option<(char, usize)> {
        let semi = s.find(';')?;
        let body = &s[..semi];
        let ch = match body {
            "lt" => '<',
            "gt" => '>',
            "amp" => '&',
            "apos" => '\'',
            "quot" => '"',
            _ if body.starts_with("#x") => {
                let hex = &body[2..];
                if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return None;
                }
                let code = u32::from_str_radix(hex, 16).ok()?;
                char::from_u32(code).filter(|c| is_xml_char(*c))?
            }
            _ if body.starts_with('#') => {
                let dec = &body[1..];
                if dec.is_empty() || !dec.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                let code = dec.parse::<u32>().ok()?;
                char::from_u32(code).filter(|c| is_xml_char(*c))?
            }
            _ => return None,
        };
        Some((ch, semi + 1))
    }

    /// Returns `(decoded_value, inner_byte_len, consumed_including_closing_quote)`.
    fn decode_attr_value(s: &str, quote: char) -> Option<(String, usize, usize)> {
        let mut out = String::new();
        let mut i = 0usize;
        while i < s.len() {
            let rest = &s[i..];
            let ch = rest.chars().next()?;
            if ch == quote {
                return Some((out, i, i + ch.len_utf8()));
            }
            if ch == '<' {
                return None;
            }
            if ch == '&' {
                let (decoded, used) = decode_entity(&rest[1..])?;
                out.push(decoded);
                i += 1 + used;
            } else if rest.starts_with("\r\n") {
                out.push(' ');
                i += 2;
            } else if matches!(ch, '\r' | '\n' | '\t') {
                out.push(' ');
                i += 1;
            } else if is_xml_char(ch) {
                out.push(ch);
                i += ch.len_utf8();
            } else {
                return None;
            }
        }
        None
    }

    fn decode_text_node(s: &str) -> Option<String> {
        let mut out = String::with_capacity(s.len());
        let mut i = 0usize;
        while i < s.len() {
            let rest = &s[i..];
            let ch = rest.chars().next()?;
            if ch == '&' {
                let (decoded, used) = decode_entity(&rest[1..])?;
                out.push(decoded);
                i += 1 + used;
            } else if rest.starts_with("\r\n") {
                out.push('\n');
                i += 2;
            } else if ch == '\r' {
                out.push('\n');
                i += 1;
            } else if is_xml_char(ch) {
                out.push(ch);
                i += ch.len_utf8();
            } else {
                return None;
            }
        }
        Some(out)
    }

    fn normalize_text_newlines(s: &str) -> String {
        s.replace("\r\n", "\n").replace('\r', "\n")
    }

    fn redaction_failed() -> String {
        "<!-- Culprit could not safely redact this XML plan. -->".into()
    }

    fn redact_json(value: &mut serde_json::Value, engine: Engine) {
        match value {
            serde_json::Value::String(s) if !is_measurement(s) => *s = redact_sql(s, engine),
            serde_json::Value::Array(items) => items.iter_mut().for_each(|v| redact_json(v, engine)),
            serde_json::Value::Object(map) => map.values_mut().for_each(|v| redact_json(v, engine)),
            _ => {}
        }
    }

    /// Postgres text EXPLAIN and MySQL tree output: what comes before the `(cost=…)`/`(actual …)` figures, and `Key: value`
    /// detail lines, may hold literals; the figures are measurements and stay.
    fn redact_text_line(line: &str, engine: Engine) -> String {
        let figures = ["(cost=", "(actual ", "(never executed)", "(rows="].iter().filter_map(|m| line.find(m)).min();
        if let Some(at) = figures {
            return format!("{}{}", redact_sql(&line[..at], engine), &line[at..]);
        }
        let body = line.trim_start();
        if let Some((key, value)) = body.split_once(": ")
            && !key.is_empty()
            && key.chars().all(|c| c.is_alphanumeric() || c == ' ' || c == '-' || c == '/')
        {
            const MEASURES: &[&str] = &[
                "Buffers",
                "Planning",
                "Planning Time",
                "Execution Time",
                "Workers Planned",
                "Workers Launched",
                "Sort Method",
                "Heap Blocks",
                "Batches",
                "Memory Usage",
                "I/O Timings",
                "JIT",
                "Functions",
                "Options",
                "Timing",
                "Rows Removed by Filter",
                "Rows Removed by Index Recheck",
                "Rows Removed by Join Filter",
                "Heap Fetches",
                "Peak Memory Usage",
                "Disk Usage",
                "Cache Hits",
                "Cache Misses",
                "Cache Evictions",
                "Hits",
                "Misses",
                "Evictions",
            ];
            if MEASURES.iter().any(|m| m.eq_ignore_ascii_case(key.trim())) {
                return line.to_string();
            }
            let indent = &line[..line.len() - body.len()];
            return format!("{indent}{key}: {}", redact_sql(value, engine));
        }
        redact_strings(line, engine)
    }

    fn xml_escape(text: &str) -> String {
        let mut escaped = String::with_capacity(text.len());
        for character in text.chars() {
            match character {
                '&' => escaped.push_str("&amp;"),
                '<' => escaped.push_str("&lt;"),
                '>' => escaped.push_str("&gt;"),
                '"' => escaped.push_str("&quot;"),
                '\'' => escaped.push_str("&apos;"),
                // XML normalizes literal attribute whitespace. References preserve the decoded characters on every read.
                '\t' => escaped.push_str("&#x9;"),
                '\n' => escaped.push_str("&#xA;"),
                '\r' => escaped.push_str("&#xD;"),
                other => escaped.push(other),
            }
        }
        escaped
    }
}

pub use native_redact::{is_showplan_xml_document, redact_native};
#[cfg(test)]
pub(crate) use native_redact::{test_xml_attribute, test_xml_element_text};
