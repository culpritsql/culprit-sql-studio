//! XML Showplan document validation and allow-list, fail-closed redaction.

use std::collections::BTreeSet;
use std::ops::Range;

use culprit_model::GrammarProfile;
use culprit_model::plan::{MAX_PLAN_BYTES, is_scanner_identifier, sanitize_sql_type_name};
use culprit_model::redact::is_valid_timestamp;
use culprit_model::sql::{redact_expression_for_grammar, redact_sql_for_grammar};

use crate::Handle;

mod vocabulary;
use vocabulary::{AttrClass, classify_showplan_attr, is_showplan_root};

use super::parameter_types;
use super::redaction;
use super::xml::{MAX_DEPTH as MAX_XML_DEPTH, MAX_XML_ATTRS_PER_ELEMENT, MAX_XML_TOTAL_ATTRS};

/// The single XML namespace URI permitted on SQL Server Showplan documents.
pub const SHOWPLAN_NAMESPACE: &str = "http://schemas.microsoft.com/sqlserver/2004/07/showplan";

const FIXED_XML_DECL: &str = "<?xml version=\"1.0\"?>";

const ALLOWED_XML_ENCODINGS: &[&str] =
    &["ascii", "iso-8859-1", "us-ascii", "utf-8", "utf-16", "utf-16be", "utf-16le", "windows-1252"];

/// Typed reason Showplan XML redaction failed closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShowplanRedactionError {
    TooLarge,
    InvalidXmlDecl,
    DisallowedDeclaration,
    DisallowedNamespace,
    UnboundPrefix,
    DuplicateAttribute,
    TooDeep,
    TooManyAttributes,
    SplitTextElement,
    MalformedXml,
    NoMarkup,
}

pub static REDACTION: culprit_model::XmlPlanRedaction = culprit_model::XmlPlanRedaction {
    contains_markup: |raw| {
        ["<ShowPlanXML", "/>", "</", "<!--", "<![CDATA[", "<?xml"].into_iter().any(|marker| raw.contains(marker))
    },
    redact: redact_showplan,
    is_document: is_showplan_xml_document,
};

/// True iff `xml` is a well-formed, DTD-free, PI-free XML 1.0 document bounded by `MAX_XML_DEPTH` and
/// attribute limits whose single root element has local name `"ShowPlanXML"` and uses only the Showplan namespace.
pub fn is_showplan_xml_document(xml: &str) -> bool {
    if xml.len() > MAX_PLAN_BYTES {
        return false;
    }
    let Ok(decl_end) = parse_optional_xml_decl(xml) else { return false };
    let offset = decl_end.unwrap_or(0);
    let mut scanner = XmlScanner::new(&xml[offset..], ScanMode::Document);
    scanner.scan(|_| {}).is_ok() && scanner.root_local_name == Some("ShowPlanXML")
}

#[doc(hidden)]
pub fn test_xml_attribute(xml: &str, element: &str, attr_name: &str) -> Option<String> {
    let decl_end = parse_optional_xml_decl(xml).ok()?;
    let offset = decl_end.unwrap_or(0);
    let mut scanner = XmlScanner::new(&xml[offset..], ScanMode::Inspect);
    scanner.scan(|_| {}).ok()?;
    scanner.observed_attrs.into_iter().find(|(el, name, _)| *el == element && *name == attr_name).map(|(_, _, val)| val)
}

#[doc(hidden)]
pub fn test_xml_element_text(xml: &str, element: &str) -> Option<String> {
    let decl_end = parse_optional_xml_decl(xml).ok()?;
    let offset = decl_end.unwrap_or(0);
    let mut scanner = XmlScanner::new(&xml[offset..], ScanMode::Inspect);
    scanner.scan(|_| {}).ok()?;
    scanner.observed_texts.into_iter().find(|(el, _)| *el == element).map(|(_, val)| val)
}

/// Redact a Showplan XML document or fragment, returning a typed error on any structural,
/// namespace, declaration, split-text, or resource-cap refusal.
pub fn try_redact_showplan(xml: &str, grammar: &GrammarProfile) -> Result<String, ShowplanRedactionError> {
    if xml.len() > MAX_PLAN_BYTES {
        return Err(ShowplanRedactionError::TooLarge);
    }
    let decl_end = parse_optional_xml_decl(xml)?;
    let offset = decl_end.unwrap_or(0);
    let mut scanner = XmlScanner::new(&xml[offset..], ScanMode::Redact(grammar));
    scanner.scan(|_| {})?;
    if scanner.root_local_name.is_none() {
        return Err(ShowplanRedactionError::NoMarkup);
    }
    let mut replacements = scanner.replacements;
    replacements.sort_by_key(|(range, _)| range.start);
    let mut out = String::with_capacity(xml.len().min(MAX_PLAN_BYTES) + FIXED_XML_DECL.len());
    if decl_end.is_some() {
        out.push_str(FIXED_XML_DECL);
    }
    let mut copied = offset;
    for (range, replacement) in replacements {
        let start = range.start + offset;
        let end = range.end + offset;
        out.push_str(&xml[copied..start]);
        out.push_str(&replacement);
        copied = end;
    }
    out.push_str(&xml[copied..]);
    Ok(out)
}

pub fn redact_showplan(xml: &str, grammar: &GrammarProfile) -> String {
    try_redact_showplan(xml, grammar).unwrap_or_else(|_| redaction_failed())
}

pub fn redaction_failed() -> String {
    culprit_model::XmlPlanRedaction::WITHHELD.into()
}

/// Parse an optional XML 1.0 declaration strictly at byte 0 (after an optional UTF-8 BOM).
/// Returns `Ok(Some(end_byte_offset))` if a valid declaration was present, `Ok(None)` if absent,
/// and `Err(InvalidXmlDecl)` if a declaration prefix is malformed or uses unexpected attributes/values.
fn parse_optional_xml_decl(xml: &str) -> Result<Option<usize>, ShowplanRedactionError> {
    let without_bom = xml.strip_prefix('\u{feff}').unwrap_or(xml);
    let bom_len = xml.len() - without_bom.len();

    let mut cursor = XmlCursor::new(without_bom);
    if !cursor.consume("<?xml") {
        return Ok(None);
    }
    if !cursor.rest().starts_with(is_xml_whitespace) {
        return Err(ShowplanRedactionError::InvalidXmlDecl);
    }
    let mut stage = 0u8; // version, optional encoding, optional standalone, end
    loop {
        let separated = cursor.skip_whitespace();
        if cursor.consume("?>") {
            if stage == 0 {
                return Err(ShowplanRedactionError::InvalidXmlDecl);
            }
            return Ok(Some(bom_len + cursor.position));
        }
        if !separated {
            return Err(ShowplanRedactionError::InvalidXmlDecl);
        }
        let attr_name = cursor.name().ok_or(ShowplanRedactionError::InvalidXmlDecl)?;
        let decoded = cursor.attribute(attr_name).ok_or(ShowplanRedactionError::InvalidXmlDecl)?.decoded;
        match (stage, attr_name) {
            (0, "version") if decoded == "1.0" => stage = 1,
            (1, "encoding") if ALLOWED_XML_ENCODINGS.iter().any(|enc| enc.eq_ignore_ascii_case(&decoded)) => {
                stage = 2;
            }
            (1 | 2, "standalone") if matches!(decoded.as_str(), "yes" | "no") => stage = 3,
            _ => return Err(ShowplanRedactionError::InvalidXmlDecl),
        }
    }
}

pub(super) enum Element<'a> {
    Start { tag: &'a str, position: usize, statement_cost: f64 },
    End,
}

pub(super) fn walk_document<'a>(xml: &'a str, visit: impl FnMut(Element<'a>)) -> Option<()> {
    if xml.len() > MAX_PLAN_BYTES {
        return None;
    }
    let decl_end = parse_optional_xml_decl(xml).ok()?;
    let offset = decl_end.unwrap_or(0);
    let mut scanner = XmlScanner::new(&xml[offset..], ScanMode::Walk);
    scanner.scan(visit).ok()
}

struct StackFrame<'a> {
    tag: &'a str,
    namespace_base: usize,
    has_non_ws_text: bool,
    saw_child_or_comment: bool,
}

struct PendingText {
    start: usize,
    end: usize,
    decoded: String,
    has_cdata: bool,
}

struct ParsedAttr<'a> {
    name: &'a str,
    decoded: String,
    val_range: Range<usize>,
}

/// Every range is a byte offset into the original slice. Decoded text never advances this cursor.
struct XmlCursor<'a> {
    input: &'a str,
    position: usize,
}

impl<'a> XmlCursor<'a> {
    fn new(input: &'a str) -> Self {
        Self { input, position: 0 }
    }

    fn rest(&self) -> &'a str {
        &self.input[self.position..]
    }

    fn consume(&mut self, prefix: &str) -> bool {
        if !self.rest().starts_with(prefix) {
            return false;
        }
        self.position += prefix.len();
        true
    }

    fn skip_whitespace(&mut self) -> bool {
        let rest = self.rest();
        let skipped = rest.len() - rest.trim_start_matches(is_xml_whitespace).len();
        self.position += skipped;
        skipped != 0
    }

    fn name(&mut self) -> Option<&'a str> {
        let (name, bytes) = parse_xml_name(self.rest())?;
        self.position += bytes;
        Some(name)
    }

    fn attribute(&mut self, name: &'a str) -> Option<ParsedAttr<'a>> {
        self.skip_whitespace();
        if !self.consume("=") {
            return None;
        }
        self.skip_whitespace();
        let quote = self.rest().chars().next().filter(|c| matches!(c, '"' | '\''))?;
        self.position += quote.len_utf8();
        let start = self.position;
        let (decoded, inner_len, consumed) = decode_attr_value(self.rest(), quote)?;
        self.position += consumed;
        Some(ParsedAttr { name, decoded, val_range: start..start + inner_len })
    }

    fn delimited(&mut self, delimiter: &str) -> Result<&'a str, ShowplanRedactionError> {
        let rest = self.rest();
        let end = rest.find(delimiter).ok_or(ShowplanRedactionError::MalformedXml)?;
        self.position += end + delimiter.len();
        Ok(&rest[..end])
    }

    fn text(&mut self) -> Result<String, ShowplanRedactionError> {
        let rest = self.rest();
        let raw = &rest[..rest.find('<').unwrap_or(rest.len())];
        if raw.contains("]]>") {
            return Err(ShowplanRedactionError::MalformedXml);
        }
        self.position += raw.len();
        decode_text_node(raw).ok_or(ShowplanRedactionError::MalformedXml)
    }
}

#[derive(Clone, Copy)]
enum ScanMode<'g> {
    Document,
    Walk,
    Inspect,
    Redact(&'g GrammarProfile),
}

impl ScanMode<'_> {
    fn requires_single_root(self) -> bool {
        matches!(self, Self::Document | Self::Walk)
    }

    fn max_depth(self) -> usize {
        // Redacting a fragment reserves a level for the implicit enclosing element.
        if matches!(self, Self::Redact(_)) { MAX_XML_DEPTH - 1 } else { MAX_XML_DEPTH }
    }
}

struct XmlScanner<'a, 'g> {
    cursor: XmlCursor<'a>,
    mode: ScanMode<'g>,
    stack: Vec<StackFrame<'a>>,
    namespaces: Vec<(Option<&'a str>, &'static str)>,
    pending: Option<PendingText>,
    root_local_name: Option<&'a str>,
    total_attrs: usize,
    replacements: Vec<(Range<usize>, String)>,
    observed_attrs: Vec<(&'a str, &'a str, String)>,
    observed_texts: Vec<(&'a str, String)>,
}

impl<'a, 'g> XmlScanner<'a, 'g> {
    fn new(input: &'a str, mode: ScanMode<'g>) -> Self {
        Self {
            cursor: XmlCursor::new(input),
            mode,
            stack: Vec::new(),
            namespaces: Vec::new(),
            pending: None,
            root_local_name: None,
            total_attrs: 0,
            replacements: Vec::new(),
            observed_attrs: Vec::new(),
            observed_texts: Vec::new(),
        }
    }

    fn scan(&mut self, mut visit: impl FnMut(Element<'a>)) -> Result<(), ShowplanRedactionError> {
        while !self.cursor.rest().is_empty() {
            let position = self.cursor.position;
            if !self.cursor.consume("<") {
                let text = self.cursor.text()?;
                self.append_text(position, text, false);
                continue;
            }
            if self.cursor.consume("![CDATA[") {
                self.cdata(position)?;
                continue;
            }

            self.flush_text()?;
            if self.cursor.consume("!--") {
                self.comment(position)?;
            } else if self.cursor.rest().starts_with("?xml") {
                return Err(ShowplanRedactionError::InvalidXmlDecl);
            } else if matches!(self.mode, ScanMode::Walk) && self.cursor.consume("?") {
                self.cursor.delimited("?>")?;
            } else if self.cursor.rest().starts_with(['?', '!']) {
                return Err(ShowplanRedactionError::DisallowedDeclaration);
            } else if self.cursor.consume("/") {
                self.close_element()?;
                visit(Element::End);
            } else {
                let (start, self_closing) = self.open_element(position)?;
                visit(start);
                if self_closing {
                    visit(Element::End);
                }
            }
        }
        self.flush_text()?;
        if !self.stack.is_empty() || (self.mode.requires_single_root() && self.root_local_name.is_none()) {
            return Err(ShowplanRedactionError::MalformedXml);
        }
        Ok(())
    }

    fn append_text(&mut self, start: usize, decoded: String, has_cdata: bool) {
        let end = self.cursor.position;
        if let Some(run) = &mut self.pending {
            run.end = end;
            run.decoded.push_str(&decoded);
            run.has_cdata |= has_cdata;
        } else {
            self.pending = Some(PendingText { start, end, decoded, has_cdata });
        }
    }

    fn cdata(&mut self, position: usize) -> Result<(), ShowplanRedactionError> {
        if self.stack.is_empty() && !matches!(self.mode, ScanMode::Inspect) {
            return Err(ShowplanRedactionError::MalformedXml);
        }
        let raw = self.cursor.delimited("]]>")?;
        if !raw.chars().all(is_xml_char) {
            return Err(ShowplanRedactionError::MalformedXml);
        }
        self.append_text(position, normalize_text_newlines(raw), true);
        Ok(())
    }

    fn flush_text(&mut self) -> Result<(), ShowplanRedactionError> {
        let Some(run) = self.pending.take() else { return Ok(()) };
        let non_ws = !run.decoded.chars().all(is_xml_whitespace);
        if !non_ws && !run.has_cdata {
            return Ok(());
        }
        let Some(frame) = self.stack.last_mut() else {
            return if matches!(self.mode, ScanMode::Inspect) {
                Ok(())
            } else {
                Err(ShowplanRedactionError::MalformedXml)
            };
        };
        match self.mode {
            ScanMode::Inspect => self.observed_texts.push((local_xml_name(frame.tag), run.decoded)),
            ScanMode::Redact(_) => {
                if non_ws && frame.saw_child_or_comment {
                    return Err(ShowplanRedactionError::SplitTextElement);
                }
                frame.has_non_ws_text |= non_ws;
                // Only typed attributes can hold SQL. Text and CDATA always form one replacement run.
                let replacement = if non_ws { "…".into() } else { xml_escape(&run.decoded) };
                self.replacements.push((run.start..run.end, replacement));
            }
            ScanMode::Document | ScanMode::Walk => {}
        }
        Ok(())
    }

    fn mark_child_or_comment(&mut self) -> Result<(), ShowplanRedactionError> {
        if matches!(self.mode, ScanMode::Redact(_))
            && let Some(parent) = self.stack.last_mut()
        {
            if parent.has_non_ws_text {
                return Err(ShowplanRedactionError::SplitTextElement);
            }
            parent.saw_child_or_comment = true;
        }
        Ok(())
    }

    fn comment(&mut self, position: usize) -> Result<(), ShowplanRedactionError> {
        let body = self.cursor.delimited("-->")?;
        if body.contains("--") || body.ends_with('-') || !body.chars().all(is_xml_char) {
            return Err(ShowplanRedactionError::MalformedXml);
        }
        self.mark_child_or_comment()?;
        if matches!(self.mode, ScanMode::Redact(_)) {
            self.replacements.push((position..self.cursor.position, "<!-- … -->".to_string()));
        }
        Ok(())
    }

    fn open_element(&mut self, position: usize) -> Result<(Element<'a>, bool), ShowplanRedactionError> {
        let tag = self.cursor.name().ok_or(ShowplanRedactionError::MalformedXml)?;
        if self.stack.len() >= self.mode.max_depth() {
            return Err(ShowplanRedactionError::TooDeep);
        }
        self.mark_child_or_comment()?;
        let local = local_xml_name(tag);
        if self.stack.is_empty() {
            // Validate every sibling of a fragment before admitting it as a Showplan root.
            if (matches!(self.mode, ScanMode::Redact(_)) && !is_showplan_root(local))
                || (self.mode.requires_single_root() && self.root_local_name.is_some())
            {
                return Err(ShowplanRedactionError::MalformedXml);
            }
            self.root_local_name.get_or_insert(local);
        }

        let (attributes, self_closing) = self.attributes()?;
        let namespace_base = self.namespaces.len();
        self.bind_namespaces(tag, &attributes)?;
        let statement_cost = self.resolve_attributes(local, attributes)?;
        if self_closing {
            self.namespaces.truncate(namespace_base);
        } else {
            self.stack.push(StackFrame { tag, namespace_base, has_non_ws_text: false, saw_child_or_comment: false });
        }
        Ok((Element::Start { tag: local, position, statement_cost }, self_closing))
    }

    fn close_element(&mut self) -> Result<(), ShowplanRedactionError> {
        let tag = self.cursor.name().ok_or(ShowplanRedactionError::MalformedXml)?;
        self.cursor.skip_whitespace();
        let frame = self.stack.pop().ok_or(ShowplanRedactionError::MalformedXml)?;
        if !self.cursor.consume(">") || frame.tag != tag {
            return Err(ShowplanRedactionError::MalformedXml);
        }
        self.namespaces.truncate(frame.namespace_base);
        Ok(())
    }

    fn attributes(&mut self) -> Result<(Vec<ParsedAttr<'a>>, bool), ShowplanRedactionError> {
        let mut names = BTreeSet::new();
        let mut attributes = Vec::new();
        loop {
            let separated = self.cursor.skip_whitespace();
            if self.cursor.consume("/>") {
                return Ok((attributes, true));
            }
            if self.cursor.consume(">") {
                return Ok((attributes, false));
            }
            if !separated {
                return Err(ShowplanRedactionError::MalformedXml);
            }
            let name = self.cursor.name().ok_or(ShowplanRedactionError::MalformedXml)?;
            if !names.insert(name) {
                return Err(ShowplanRedactionError::DuplicateAttribute);
            }
            if attributes.len() >= MAX_XML_ATTRS_PER_ELEMENT || self.total_attrs >= MAX_XML_TOTAL_ATTRS {
                return Err(ShowplanRedactionError::TooManyAttributes);
            }
            self.total_attrs += 1;
            attributes.push(self.cursor.attribute(name).ok_or(ShowplanRedactionError::MalformedXml)?);
        }
    }

    /// The tag and all its attributes see every declaration on this tag, including later ones.
    fn bind_namespaces(&mut self, tag: &str, attributes: &[ParsedAttr<'a>]) -> Result<(), ShowplanRedactionError> {
        for attr in attributes {
            let prefix = if attr.name == "xmlns" {
                None
            } else if let Some(prefix) = attr.name.strip_prefix("xmlns:") {
                if prefix.is_empty() || matches!(prefix, "xml" | "xmlns") {
                    return Err(ShowplanRedactionError::DisallowedNamespace);
                }
                Some(prefix)
            } else {
                continue;
            };
            if attr.decoded != SHOWPLAN_NAMESPACE {
                return Err(ShowplanRedactionError::DisallowedNamespace);
            }
            self.namespaces.push((prefix, SHOWPLAN_NAMESPACE));
        }
        if let Some((prefix, _)) = split_xml_qname(tag)
            && lookup_ns(&self.namespaces, prefix).is_none()
        {
            return Err(ShowplanRedactionError::UnboundPrefix);
        }
        Ok(())
    }

    fn resolve_attributes(
        &mut self,
        tag: &'a str,
        attributes: Vec<ParsedAttr<'a>>,
    ) -> Result<f64, ShowplanRedactionError> {
        let mut seen = BTreeSet::new();
        let mut statement_cost = 0.0;
        for attr in attributes {
            if attr.name == "xmlns" || attr.name.starts_with("xmlns:") {
                continue;
            }
            let (namespace, local) = match split_xml_qname(attr.name) {
                Some((prefix, local)) => {
                    let uri = lookup_ns(&self.namespaces, prefix).ok_or(ShowplanRedactionError::UnboundPrefix)?;
                    (Some(uri), local)
                }
                None => (None, attr.name),
            };
            if !seen.insert((namespace, local)) {
                return Err(ShowplanRedactionError::DuplicateAttribute);
            }
            if matches!(tag, "StmtSimple" | "StmtCond") && local == "StatementSubTreeCost" {
                statement_cost = attr.decoded.parse().unwrap_or(0.0);
            }
            match self.mode {
                ScanMode::Inspect => self.observed_attrs.push((tag, local, attr.decoded)),
                ScanMode::Redact(grammar) => {
                    if let Some(replacement) = redact_attr_value(tag, local, &attr.decoded, grammar) {
                        self.replacements.push((attr.val_range, replacement));
                    }
                }
                ScanMode::Document | ScanMode::Walk => {}
            }
        }
        Ok(statement_cost)
    }
}

fn lookup_ns(ns_stack: &[(Option<&str>, &'static str)], prefix: &str) -> Option<&'static str> {
    ns_stack.iter().rev().find_map(|(bound, uri)| (*bound == Some(prefix)).then_some(*uri))
}

fn split_xml_qname(name: &str) -> Option<(&str, &str)> {
    name.split_once(':')
}

fn redact_attr_value(element: &str, attr: &str, decoded: &str, grammar: &GrammarProfile) -> Option<String> {
    match classify_showplan_attr(element, attr) {
        AttrClass::Boundary => Some("?".to_string()),
        AttrClass::ParameterType => Some(xml_escape(parameter_types::redact(decoded).as_deref().unwrap_or("…"))),
        AttrClass::TextSql => Some(xml_escape(&redact_sql_for_grammar(decoded, grammar))),
        AttrClass::TextExpr => Some(xml_escape(&redact_expression_for_grammar(decoded, grammar))),
        AttrClass::SqlIdent => {
            if is_valid_showplan_ident(decoded, grammar) {
                None
            } else {
                Some("…".to_string())
            }
        }
        AttrClass::SqlIdentChain => (!is_scanner_identifier(decoded, grammar, 4, false)).then(|| "…".to_string()),
        AttrClass::SqlType => sanitize_sql_type_name(decoded, grammar).is_none().then(|| "…".to_string()),
        AttrClass::Number => (!is_nonnegative_number(decoded)).then(|| "…".to_string()),
        AttrClass::SignedInt => {
            decoded.parse::<i64>().ok().is_none_or(|n| n.to_string() != decoded).then(|| "…".to_string())
        }
        AttrClass::Bool => {
            (!matches!(decoded.trim(), "0" | "1" | "true" | "false" | "TRUE" | "FALSE")).then(|| "…".to_string())
        }
        AttrClass::HexHash => (!is_showplan_hex(decoded)).then(|| "…".to_string()),
        AttrClass::Handle => {
            let handle = Handle::from(decoded);
            (!(handle.is_literal() && handle.is_of_a_module())).then(|| "…".to_string())
        }
        AttrClass::Version => (!is_dotted_version(decoded)).then(|| "…".to_string()),
        AttrClass::Timestamp => (!is_valid_timestamp(decoded)).then(|| "…".to_string()),
        AttrClass::MemoryFeedback => match redaction::memory_feedback_state(decoded) {
            None => Some(String::new()),
            Some(culprit_model::plan_facts::PlanMemoryGrantFeedbackState::Unrecognized) => Some("…".to_string()),
            Some(_) => None,
        },
        AttrClass::Enum(allowed) => {
            (!allowed.iter().any(|candidate| candidate.eq_ignore_ascii_case(decoded.trim()))).then(|| "…".to_string())
        }
        AttrClass::Mask => Some("…".to_string()),
    }
}

fn is_valid_showplan_ident(decoded: &str, grammar: &GrammarProfile) -> bool {
    // One quoted-identifier rule. A token this grammar accepts as a closed quote is already decided.
    if grammar.is_valid_quoted_identifier_token(decoded) {
        return true;
    }
    is_scanner_identifier(decoded, grammar, 1, true)
}

fn is_nonnegative_number(s: &str) -> bool {
    let v = s.trim();
    if v.is_empty() || v.len() > 64 {
        return false;
    }
    let b = v.as_bytes();
    let mut i = 0;
    let int_start = i;
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
    }
    if i == int_start {
        return false;
    }
    if i < b.len() && b[i] == b'.' {
        i += 1;
        let frac_start = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        if i == frac_start {
            return false;
        }
    }
    if i < b.len() && matches!(b[i], b'e' | b'E') {
        i += 1;
        if i < b.len() && matches!(b[i], b'+' | b'-') {
            i += 1;
        }
        let exp_start = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        if i == exp_start || i - exp_start > 4 {
            return false;
        }
    }
    i == b.len() && v.parse::<f64>().is_ok_and(f64::is_finite)
}

fn is_showplan_hex(s: &str) -> bool {
    let Some(hex) = s.trim().strip_prefix("0x").or_else(|| s.trim().strip_prefix("0X")) else {
        return false;
    };
    (8..=128).contains(&hex.len()) && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_dotted_version(s: &str) -> bool {
    let parts: Vec<&str> = s.trim().split('.').collect();
    (2..=4).contains(&parts.len())
        && parts.iter().all(|p| !p.is_empty() && p.len() <= 8 && p.bytes().all(|b| b.is_ascii_digit()))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_literal_module_handle_remains_in_a_shared_plan() {
        for name in ["StatementSqlHandle", "BatchSqlHandle"] {
            for (handle, expected) in [("0x0300bc", "0x0300bc"), ("0300bc", "…"), ("0x0200ad", "…")] {
                let xml =
                    format!("<ShowPlanXML xmlns='{SHOWPLAN_NAMESPACE}'><StmtSimple {name}='{handle}'/></ShowPlanXML>");
                let shared = try_redact_showplan(&xml, &crate::GRAMMAR).unwrap();
                assert!(shared.contains(&format!("{name}='{expected}'")), "{shared}");
            }
        }
    }

    #[test]
    fn redaction_and_walk_keep_original_utf8_locations_after_the_declaration() {
        let body = format!(
            "<p:ShowPlanXML xmlns:p='{SHOWPLAN_NAMESPACE}' Version='1.0'>\r\n<!-- été -->\
             <p:StmtCond StatementSubTreeCost='1&#x2e;5' Private='α&amp;π'>té&amp;<![CDATA[字]]>x</p:StmtCond>\
             <p:RelOp NodeId='4' /></p:ShowPlanXML>"
        );
        let xml = format!("\u{feff}<?xml version = '1.0' encoding='utf-8'?>{body}");
        assert!(is_showplan_xml_document(&xml));
        let shared = try_redact_showplan(&xml, &crate::GRAMMAR).unwrap();
        assert_eq!(
            shared,
            format!(
                "{FIXED_XML_DECL}<p:ShowPlanXML xmlns:p='{SHOWPLAN_NAMESPACE}' Version='1.0'>\r\n<!-- … -->\
                 <p:StmtCond StatementSubTreeCost='1&#x2e;5' Private='…'>…</p:StmtCond>\
                 <p:RelOp NodeId='4' /></p:ShowPlanXML>"
            )
        );
        let mut events = Vec::new();
        walk_document(&xml, |element| {
            events.push(match element {
                Element::Start { tag, position, statement_cost } => Some((tag, position, statement_cost)),
                Element::End => None,
            })
        })
        .unwrap();
        assert_eq!(
            events,
            [
                Some(("ShowPlanXML", 0, 0.0)),
                Some(("StmtCond", body.find("<p:StmtCond").unwrap(), 1.5)),
                None,
                Some(("RelOp", body.find("<p:RelOp").unwrap(), 0.0)),
                None,
                None,
            ]
        );
    }

    #[test]
    fn declaration_scope_and_processing_instructions_follow_the_scan_mode() {
        let tag = format!("<a:StmtSimple a:StatementId='1' xmlns:a='{SHOWPLAN_NAMESPACE}'/>");
        assert_eq!(try_redact_showplan(&tag, &crate::GRAMMAR).unwrap(), tag);
        let unbound = format!("<ShowPlanXML>{tag}<a:StmtSimple/></ShowPlanXML>");
        assert_eq!(try_redact_showplan(&unbound, &crate::GRAMMAR), Err(ShowplanRedactionError::UnboundPrefix));
        let xml = "<ShowPlanXML><?trace internal?></ShowPlanXML>";
        assert!(walk_document(xml, |_| {}).is_some());
        assert!(!is_showplan_xml_document(xml));
        assert_eq!(try_redact_showplan(xml, &crate::GRAMMAR), Err(ShowplanRedactionError::DisallowedDeclaration));
    }

    #[test]
    fn the_attribute_vocabulary_is_scoped_to_the_exact_element() {
        let xml = "<StmtCursor StatementType='SELECT' Lookup='1'><IndexScan StatementType='SELECT' Lookup='1'/>\
                   <RemoteDelete Lookup='1'/><StmtCustom StatementType='SELECT'/></StmtCursor>";
        assert_eq!(
            try_redact_showplan(xml, &crate::GRAMMAR).unwrap(),
            "<StmtCursor StatementType='SELECT' Lookup='…'><IndexScan StatementType='…' Lookup='1'/>\
             <RemoteDelete Lookup='…'/><StmtCustom StatementType='…'/></StmtCursor>"
        );
    }

    #[test]
    fn try_redact_showplan_returns_typed_errors_for_every_refusal_category() {
        let grammar = &crate::GRAMMAR;
        assert_eq!(
            try_redact_showplan(r#"<?xml version="1.0" encoding="SECRET"?><ShowPlanXML/>"#, grammar),
            Err(ShowplanRedactionError::InvalidXmlDecl)
        );
        assert_eq!(
            try_redact_showplan(r#"<!DOCTYPE ShowPlanXML><ShowPlanXML/>"#, grammar),
            Err(ShowplanRedactionError::DisallowedDeclaration)
        );
        assert_eq!(
            try_redact_showplan(r#"<ShowPlanXML xmlns:p="http://x.invalid/SECRET"/>"#, grammar),
            Err(ShowplanRedactionError::DisallowedNamespace)
        );
        assert_eq!(
            try_redact_showplan(r#"<ShowPlanXML><Const x:Name="SECRET"/></ShowPlanXML>"#, grammar),
            Err(ShowplanRedactionError::UnboundPrefix)
        );
        assert_eq!(
            try_redact_showplan(
                r#"<ShowPlanXML xmlns:a="http://schemas.microsoft.com/sqlserver/2004/07/showplan" xmlns:b="http://schemas.microsoft.com/sqlserver/2004/07/showplan" a:Version="1.0" b:Version="2.0"/>"#,
                grammar,
            ),
            Err(ShowplanRedactionError::DuplicateAttribute)
        );
        assert_eq!(
            try_redact_showplan("<StmtSimple>SELECT 'a <!-- c -->SECRET'</StmtSimple>", grammar),
            Err(ShowplanRedactionError::SplitTextElement)
        );
        assert_eq!(
            try_redact_showplan("<ShowPlanXML/>SELECT 'a <!-- c -->SECRET_CANARY'", grammar),
            Err(ShowplanRedactionError::MalformedXml)
        );
        assert_eq!(
            try_redact_showplan("<ShowPlanXML/><![CDATA[SECRET_TOP_CDATA]]>", grammar),
            Err(ShowplanRedactionError::MalformedXml)
        );
        assert_eq!(
            try_redact_showplan("<!-- Culprit could not safely redact this XML plan. -->", grammar),
            Err(ShowplanRedactionError::NoMarkup),
            "a comment with no element is not a showplan, so the failure marker stays a refusal"
        );
        assert_eq!(try_redact_showplan(&redaction_failed(), grammar), Err(ShowplanRedactionError::NoMarkup));
        assert_eq!(redact_showplan(&redaction_failed(), grammar), redaction_failed());
        assert_eq!(try_redact_showplan("<!-- SECRET_ONLY_COMMENT -->", grammar), Err(ShowplanRedactionError::NoMarkup));
        assert_eq!(redact_showplan("<!-- SECRET_ONLY_COMMENT -->", grammar), redaction_failed());
        let mut many_attrs = String::from("<ShowPlanXML");
        for i in 0..=MAX_XML_ATTRS_PER_ELEMENT {
            many_attrs.push_str(&format!(" a{i}=\"1\""));
        }
        many_attrs.push_str("/>");
        assert_eq!(try_redact_showplan(&many_attrs, grammar), Err(ShowplanRedactionError::TooManyAttributes));
    }
}
