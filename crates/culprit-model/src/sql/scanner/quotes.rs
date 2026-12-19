//! Delimiters, prefix policy and incomplete quoted spans for one scanner mode.
use super::{
    DollarQuote, DoubleQuote, GrammarProfile, RawSpan, Scanner, archive_dollar_quote_end, dollar_quoted_end,
    escape_string_end, skip_quoted_closed_bytes, word_before,
};

impl<'a> Scanner<'a, '_> {
    /// Grammar-specific spans take precedence over normal SQL comment and string delimiters.
    pub(super) fn grammar_span(&self, first: char) -> Option<RawSpan<'a>> {
        let grammar = self.options.grammar;
        let tail = self.tail();
        if first.is_ascii() {
            let length = grammar.parenthesized_parameter_end(tail.as_bytes())?;
            return Some(RawSpan::OpaqueText(&tail[..length]));
        }
        let (kind, length, closed) = grammar.unicode_quote(tail)?;
        let raw = &tail[..length];
        let Some(quotes) = grammar.unicode_quotes.as_ref().filter(|_| self.options.strict_redaction) else {
            return Some(RawSpan::OpaqueText(raw));
        };
        let (open, close) = match kind {
            DoubleQuote::String => quotes.string,
            DoubleQuote::Identifier => quotes.identifier,
        };
        let body = quoted_body(raw, open.len_utf8(), close.len_utf8(), closed);
        Some(match kind {
            DoubleQuote::String => RawSpan::StringLiteral { raw, quote: open, body, closed },
            DoubleQuote::Identifier => RawSpan::QuotedIdentifier { raw, open, close, body, closed },
        })
    }

    pub(super) fn quoted(&self) -> Option<RawSpan<'a>> {
        let tail = self.tail();
        let grammar = self.options.grammar;
        let first = tail.as_bytes()[0];
        if self.options.strict_redaction
            && !word_before(self.text, self.offset)
            && let Some((prefix, escape)) = strict_string_prefix(tail, grammar)
        {
            return Some(self.string_literal(prefix, b'\'', escape));
        }
        if first == b'\'' {
            if self.options.strict_redaction && word_before(self.text, self.offset) && !self.is_masked_literal() {
                // A quote glued to an undeclared prefix can shift the next literal's boundary.
                return Some(RawSpan::StringLiteral { raw: tail, quote: '\'', body: &tail[1..], closed: false });
            }
            let escape = grammar.e_prefixed_string_escapes
                && self.prev_word_is_e
                && self.text[..self.offset].ends_with(['e', 'E']);
            return Some(self.string_literal(0, b'\'', escape));
        }
        if first == b'"' && self.options.double_quote == DoubleQuote::String {
            return Some(self.string_literal(0, b'"', false));
        }
        if self.options.prefixed_strings
            && tail.as_bytes().get(1) == Some(&b'\'')
            && (matches!(first, b'x' | b'X' | b'b' | b'B' | b'n' | b'N')
                || (grammar.e_prefixed_string_escapes && matches!(first, b'e' | b'E')))
            && !word_before(self.text, self.offset)
        {
            return Some(self.string_literal(1, b'\'', matches!(first, b'e' | b'E')));
        }
        if first == b'$' {
            return self.dollar_string();
        }
        self.quoted_identifier(first)
    }

    /// Keep a second pass over an already masked dollar string or LIKE pattern stable.
    fn is_masked_literal(&self) -> bool {
        let tail = self.tail();
        let (end, closed) = skip_quoted_closed_bytes(tail, 0, b'\'', self.default_backslash);
        closed && matches!(&tail[1..end - 1], "?" | "%?" | "?%" | "%?%")
    }

    fn string_literal(&self, prefix: usize, quote: u8, escape: bool) -> RawSpan<'a> {
        let tail = self.tail();
        let (end, closed) = if escape {
            escape_string_end(tail, prefix, self.options.grammar).map_or((tail.len(), false), |end| (end, true))
        } else {
            skip_quoted_closed_bytes(tail, prefix, quote, self.default_backslash)
        };
        let raw = &tail[..end];
        let body = quoted_body(raw, prefix + 1, 1, closed);
        RawSpan::StringLiteral { raw, quote: quote as char, body, closed }
    }

    fn quoted_identifier(&self, first: u8) -> Option<RawSpan<'a>> {
        let grammar = self.options.grammar;
        let tail = self.tail();
        let (close, backslash) = match first {
            b'`' if self.options.strict_redaction && !grammar.accept_backtick_identifiers => {
                return Some(RawSpan::OpaqueText(tail));
            }
            b'`' if self.options.stop_at_backtick_run != 1 && grammar.accept_backtick_identifiers => {
                (b'`', grammar.backtick_identifier_backslash_escapes)
            }
            b'[' if grammar.accept_bracket_identifiers => (b']', false),
            b'"' if self.options.double_quote == DoubleQuote::Identifier => {
                (b'"', grammar.double_quoted_identifier_backslash_escapes)
            }
            _ => return None,
        };
        let (end, closed) = skip_quoted_closed_bytes(tail, 0, close, backslash);
        let raw = &tail[..end];
        let body = quoted_body(raw, 1, 1, closed);
        Some(RawSpan::QuotedIdentifier { raw, open: first as char, close: close as char, body, closed })
    }

    fn dollar_string(&self) -> Option<RawSpan<'a>> {
        let grammar = self.options.grammar;
        if grammar.dollar_quote == DollarQuote::Disabled {
            return None;
        }
        let tail = self.tail();
        let (end, closed) = if self.options.archive_quotes {
            archive_dollar_quote_end(grammar, tail)?
        } else {
            let tag = grammar.dollar_quote_tag(tail.as_bytes())?;
            dollar_quoted_end(tail.as_bytes(), 0, tag).map_or((tail.len(), false), |end| (end, true))
        };
        Some(RawSpan::DollarString { raw: &tail[..end], closed })
    }
}

fn quoted_body(raw: &str, body_start: usize, close_width: usize, closed: bool) -> &str {
    let end = if closed { raw.len() - close_width } else { raw.len() };
    &raw[body_start.min(end)..end]
}

/// Typed SQL string literal prefixes recognized directly adjacent to `'` in strict redaction mode (S2).
const TYPED_STRING_PREFIXES: &[&str] = &[
    "date",
    "datetime",
    "datetime2",
    "datetimeoffset",
    "smalldatetime",
    "time",
    "timetz",
    "timestamp",
    "timestamptz",
    "interval",
    "json",
    "jsonb",
    "uuid",
    "uniqueidentifier",
    "inet",
    "cidr",
    "macaddr",
    "macaddr8",
    "bytea",
    "bit",
    "varbit",
    "text",
    "citext",
    "bpchar",
    "varchar",
    "char",
    "nchar",
    "nvarchar",
    "binary",
    "varbinary",
    "numeric",
    "decimal",
    "money",
    "smallmoney",
    "bool",
    "boolean",
    "int",
    "int2",
    "int4",
    "int8",
    "integer",
    "bigint",
    "smallint",
    "float",
    "float4",
    "float8",
    "double",
    "real",
    "xml",
    "hstore",
    "ltree",
    "tsvector",
    "tsquery",
    "regclass",
    "regtype",
    "daterange",
    "tsrange",
    "tstzrange",
    "int4range",
    "int8range",
    "numrange",
];

/// Returns `(prefix_len_before_quote, force_e_escape)` when `text` starts with a prefixed, national,
/// charset (`_utf8mb4'...'`), `U&'...'`, or typed (`DATE'...'`) single-quoted string literal.
fn strict_string_prefix(text: &str, grammar: &GrammarProfile) -> Option<(usize, bool)> {
    let bytes = text.as_bytes();
    let b = bytes[0];
    if matches!(b, b'u' | b'U') && bytes.get(1) == Some(&b'&') && bytes.get(2) == Some(&b'\'') {
        return Some((2, false));
    }
    if bytes.get(1) == Some(&b'\'') {
        if matches!(b, b'e' | b'E') {
            return Some((1, grammar.e_prefixed_string_escapes));
        }
        if matches!(b, b'n' | b'N' | b'x' | b'X' | b'b' | b'B') {
            return Some((1, false));
        }
        return None;
    }
    if b == b'_' {
        let mut end = 1;
        while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
            end += 1;
        }
        if end > 1 && bytes.get(end) == Some(&b'\'') {
            return Some((end, false));
        }
        return None;
    }
    if b.is_ascii_alphabetic() {
        let mut end = 1;
        while end < bytes.len() && bytes[end].is_ascii_alphanumeric() {
            end += 1;
        }
        if bytes.get(end) == Some(&b'\'') {
            let word = &text[..end];
            if TYPED_STRING_PREFIXES.iter().any(|p| p.eq_ignore_ascii_case(word)) {
                return Some((end, false));
            }
        }
    }
    None
}
