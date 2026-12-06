//! XML Showplan document validation and literal/identifier redaction.

use std::collections::BTreeSet;
use std::ops::Range;

use super::parameter_types;
use culprit_model::GrammarProfile;
use culprit_model::plan::MAX_PLAN_BYTES;
use culprit_model::sql::{redact_sql_for_grammar, strip_database};

use super::xml::MAX_DEPTH as MAX_XML_DEPTH;

/// Showplan XML attributes that carry SQL text or values.
const SHOWPLAN_TEXT: &[&str] = &[
    "StatementText",
    "ScalarString",
    "ParameterCompiledValue",
    "ParameterRuntimeValue",
    "ConstValue",
    "ParameterizedText",
    "Expression",
    "RemoteQuery",
    "RemoteObject",
];

/// Structural, schema-object, and numeric-metric Showplan XML attributes safe to preserve verbatim.
/// Every other attribute fails closed so unrecognized or future value-carrying attributes never leak.
const SHOWPLAN_METADATA_ATTRS: &[&str] = &[
    "Version",
    "Build",
    "StatementId",
    "StatementCompId",
    "StatementType",
    "StatementSubTreeCost",
    "StatementEstRows",
    "StatementOptmLevel",
    "StatementOptmEarlyAbortReason",
    "StatementParameterizationType",
    "StatementSqlHandle",
    "BatchSqlHandle",
    "QueryHash",
    "QueryPlanHash",
    "QueryVariantID",
    "RetrievedFromCache",
    "CardinalityEstimationModelVersion",
    "DatabaseContextSettingsId",
    "ParentObjectId",
    "SecurityPolicyApplied",
    "BatchModeOnRowStoreUsed",
    "ContainsInlineScalarTsqlUdfs",
    "NonParallelPlanReason",
    "CachedPlanSize",
    "CompileTime",
    "CompileCPU",
    "CompileMemory",
    "DegreeOfParallelism",
    "EffectiveDOP",
    "MemoryGrant",
    "MaxQueryMemory",
    "MaxCompileMemory",
    "EstimatedAvailableMemoryGrant",
    "EstimatedPagesCached",
    "EstimatedAvailableDegreeOfParallelism",
    "SerialRequiredMemory",
    "SerialDesiredMemory",
    "RequiredMemory",
    "DesiredMemory",
    "RequestedMemory",
    "GrantedMemory",
    "MaxUsedMemory",
    "GrantWaitTime",
    "LastRequestedMemory",
    "IsMemoryGrantFeedbackAdjusted",
    "InputMemoryGrant",
    "OutputMemoryGrant",
    "UsedMemoryGrant",
    "GrantedMemoryKb",
    "UsedMemoryKb",
    "GrantWarningKind",
    "CpuTime",
    "ElapsedTime",
    "UdfCpuTime",
    "UdfElapsedTime",
    "Branches",
    "UsedThreads",
    "ReservedThreads",
    "WaitType",
    "WaitTimeMs",
    "WaitCount",
    "SpillLevel",
    "SpilledThreadCount",
    "ReadsFromTempDb",
    "WritesToTempDb",
    "Work",
    "ANSI_NULLS",
    "ANSI_PADDING",
    "ANSI_WARNINGS",
    "ARITHABORT",
    "CONCAT_NULL_YIELDS_NULL",
    "NUMERIC_ROUNDABORT",
    "QUOTED_IDENTIFIER",
    "NodeId",
    "PhysicalOp",
    "LogicalOp",
    "EstimateRows",
    "EstimateRowsWithoutRowGoal",
    "EstimatedRowsRead",
    "EstimateIO",
    "EstimateCPU",
    "AvgRowSize",
    "EstimatedTotalSubtreeCost",
    "TableCardinality",
    "Parallel",
    "EstimateRebinds",
    "EstimateRewinds",
    "EstimatedExecutionMode",
    "ActualExecutionMode",
    "IsAdaptive",
    "AdaptiveThresholdRows",
    "EstimatedJoinType",
    "Partitioned",
    "PartitioningType",
    "Ordered",
    "ScanDirection",
    "ScanType",
    "ForceScan",
    "ForceSeek",
    "ForcedIndex",
    "NoExpandHint",
    "Lookup",
    "Storage",
    "WithOrderedPrefetch",
    "WithUnorderedPrefetch",
    "BitmapCreator",
    "ManyToMany",
    "NoJoinPredicate",
    "Distinct",
    "DMLRequestSort",
    "StartupExpression",
    "WithTies",
    "IsPercent",
    "AggType",
    "CompareOp",
    "Implicit",
    "Optimized",
    "Operation",
    "Style",
    "Kind",
    "Rows",
    "RowCount",
    "Batches",
    "Length",
    "DataType",
    "ConvertIssue",
    "ObjectID",
    "Impact",
    "Usage",
    "Ascending",
    "Name",
    "IndexKind",
    "FunctionName",
    "ProcName",
    "MAX_GRANT_PERCENT",
    "MIN_GRANT_PERCENT",
    "Input",
    "Output",
    "Schema",
    "Table",
    "Index",
    "Alias",
    "Column",
    "ColumnId",
    "TableReferenceId",
    "Statistics",
    "ModificationCount",
    "SamplingPercent",
    "LastUpdate",
    "Filtered",
    "CloneAccessScope",
    "Thread",
    "ActualRows",
    "ActualRowsRead",
    "ActualExecutions",
    "ActualEndOfScans",
    "ActualRebinds",
    "ActualRewinds",
    "ActualLogicalReads",
    "ActualPhysicalReads",
    "ActualReadAheads",
    "ActualLobLogicalReads",
    "ActualLobPhysicalReads",
    "ActualLobReadAheads",
    "ActualPageServerReads",
    "ActualPageServerReadAheads",
    "ActualLobPageServerReads",
    "ActualLobPageServerReadAheads",
    "ActualScans",
    "ActualElapsedms",
    "ActualCPUms",
    "ActualLocallyAggregatedRows",
];

/// True iff `xml` is a well-formed, DTD-free, PI-free XML 1.0 document bounded by `MAX_XML_DEPTH` whose single root
/// element has local name `"ShowPlanXML"`.
pub fn is_showplan_xml_document(xml: &str) -> bool {
    let Some(offset) = skip_optional_xml_decl(xml) else { return false };
    let mut scanner = XmlScanner::new(&xml[offset..], MAX_XML_DEPTH, true);
    scanner.scan(None, false, |_| {}).is_some() && scanner.root_local_name == Some("ShowPlanXML")
}

#[doc(hidden)]
pub fn test_xml_attribute(xml: &str, element: &str, attr_name: &str) -> Option<String> {
    let offset = skip_optional_xml_decl(xml)?;
    let mut scanner = XmlScanner::new(&xml[offset..], MAX_XML_DEPTH, false);
    scanner.inspect = true;
    scanner.scan(None, false, |_| {})?;
    scanner.observed_attrs.into_iter().find(|(el, name, _)| *el == element && *name == attr_name).map(|(_, _, val)| val)
}

#[doc(hidden)]
pub fn test_xml_element_text(xml: &str, element: &str) -> Option<String> {
    let offset = skip_optional_xml_decl(xml)?;
    let mut scanner = XmlScanner::new(&xml[offset..], MAX_XML_DEPTH, false);
    scanner.inspect = true;
    scanner.scan(None, false, |_| {})?;
    scanner.observed_texts.into_iter().find(|(el, _)| *el == element).map(|(_, val)| val)
}

pub fn redact_showplan(xml: &str, grammar: &GrammarProfile) -> String {
    if xml.len() > MAX_PLAN_BYTES {
        return redaction_failed();
    }
    let Some(offset) = skip_optional_xml_decl(xml) else { return redaction_failed() };
    // Fragment mode matches wrapping inside `<culprit>...</culprit>`, leaving `MAX_XML_DEPTH - 1` inner levels.
    let mut scanner = XmlScanner::new(&xml[offset..], MAX_XML_DEPTH - 1, false);
    let Some(mut replacements) = scanner.scan(Some(grammar), false, |_| {}) else { return redaction_failed() };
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

pub fn redaction_failed() -> String {
    "<!-- Culprit could not safely redact this XML plan. -->".into()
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
            pos +=
                after_xml[pos - 5..].chars().take_while(|c| is_xml_whitespace(*c)).map(char::len_utf8).sum::<usize>();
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

pub(super) enum Element<'a> {
    Start { tag: &'a str, position: usize, statement_cost: f64 },
    End,
}

pub(super) fn walk_document<'a>(xml: &'a str, visit: impl FnMut(Element<'a>)) -> Option<()> {
    let offset = skip_optional_xml_decl(xml)?;
    let mut scanner = XmlScanner::new(&xml[offset..], MAX_XML_DEPTH, true);
    scanner.scan(None, true, visit).map(|_| ())
}

struct XmlScanner<'a> {
    input: &'a str,
    max_depth: usize,
    strict_document: bool,
    root_count: usize,
    root_local_name: Option<&'a str>,
    saw_markup: bool,
    inspect: bool,
    observed_attrs: Vec<(&'a str, &'a str, String)>,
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
            inspect: false,
            observed_attrs: Vec::new(),
            observed_texts: Vec::new(),
        }
    }

    fn scan(
        &mut self,
        grammar: Option<&GrammarProfile>,
        permit_processing_instructions: bool,
        mut visit: impl FnMut(Element<'a>),
    ) -> Option<Vec<(Range<usize>, String)>> {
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
                    if grammar.is_some() {
                        replacements.push((pos..end, "<!-- … -->".to_string()));
                    }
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
                    if self.inspect
                        && let Some(&parent) = stack.last()
                    {
                        self.observed_texts.push((local_xml_name(parent), decoded.clone()));
                    }
                    if let Some(grammar) = grammar
                        && !decoded.trim().is_empty()
                    {
                        replacements
                            .push((pos..end, xml_escape(&strip_database(&redact_sql_for_grammar(&decoded, grammar)))));
                    }
                    self.saw_markup = true;
                    pos = end;
                } else if permit_processing_instructions && let Some(body) = rest.strip_prefix("<?") {
                    pos += 2 + body.find("?>")? + 2;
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
                    visit(Element::End);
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
                    let position = pos;
                    let mut statement_cost = 0.0;
                    loop {
                        let ws_bytes: usize =
                            s[p..].chars().take_while(|c| is_xml_whitespace(*c)).map(char::len_utf8).sum();
                        p += ws_bytes;
                        if s[p..].starts_with("/>") {
                            pos = p + 2;
                            visit(Element::Start { tag: local_xml_name(tag), position, statement_cost });
                            visit(Element::End);
                            break;
                        }
                        if s[p..].starts_with('>') {
                            stack.push(tag);
                            pos = p + 1;
                            visit(Element::Start { tag: local_xml_name(tag), position, statement_cost });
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
                        p += s[p..].chars().take_while(|c| is_xml_whitespace(*c)).map(char::len_utf8).sum::<usize>();
                        if !s[p..].starts_with('=') {
                            return None;
                        }
                        p += 1;
                        p += s[p..].chars().take_while(|c| is_xml_whitespace(*c)).map(char::len_utf8).sum::<usize>();
                        let quote = s[p..].chars().next().filter(|c| matches!(c, '"' | '\''))?;
                        p += 1;
                        let val_start = p;
                        let (decoded, inner_len, consumed) = decode_attr_value(&s[p..], quote)?;
                        let val_end = val_start + inner_len;
                        p += consumed;
                        if self.inspect {
                            self.observed_attrs.push((local_xml_name(tag), local_xml_name(attr_name), decoded.clone()));
                        }
                        let local_attr = local_xml_name(attr_name);
                        if matches!(local_xml_name(tag), "StmtSimple" | "StmtCond")
                            && local_attr == "StatementSubTreeCost"
                        {
                            statement_cost = decoded.parse().unwrap_or(0.0);
                        }
                        let Some(grammar) = grammar else { continue };
                        let replacement = if attr_name == "xmlns" || attr_name.starts_with("xmlns:") {
                            None
                        } else {
                            match local_attr {
                                "Database" => Some("[database]".to_string()),
                                "Server" | "RemoteSource" => Some("[server]".to_string()),
                                "LowBoundary" | "HighBoundary" => Some("?".to_string()),
                                "ParameterDataType" => {
                                    Some(xml_escape(&parameter_types::redact(&decoded).unwrap_or_default()))
                                }
                                name if SHOWPLAN_TEXT.contains(&name) => {
                                    Some(xml_escape(&strip_database(&redact_sql_for_grammar(&decoded, grammar))))
                                }
                                name if SHOWPLAN_METADATA_ATTRS.contains(&name) => None,
                                _ => Some("…".to_string()),
                            }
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
                if self.inspect
                    && let Some(&parent) = stack.last()
                {
                    self.observed_texts.push((local_xml_name(parent), decoded.clone()));
                }
                if let Some(grammar) = grammar
                    && !decoded.trim().is_empty()
                {
                    replacements
                        .push((pos..next_lt, xml_escape(&strip_database(&redact_sql_for_grammar(&decoded, grammar)))));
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
