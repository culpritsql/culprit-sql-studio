//! Lossless byte-span SQL scanner shared by `fingerprint` and `redact`, parameterized by [`GrammarProfile`] and [`DoubleQuote`].

use super::block_comment_end;
use crate::dialect::{
    Backslash, DoubleQuote, SqlMode,
    lexical::{dollar_quoted_end, dollar_tag, escape_string_end, quoted_end},
};
use crate::dialect::{DashCommentRule, DollarQuote, GrammarProfile, HashLineComment, LineCommentKind};

/// A redacted template can only be shortened between tokens of its admitted grammar.
pub fn template_prefix<'a>(template: &'a str, grammar: &GrammarProfile, max_chars: usize) -> &'a str {
    let Some((limit, _)) = template.char_indices().nth(max_chars) else { return template };
    let mut cut = 0;
    scan_spanned(template, ScanOptions::for_editor(grammar), |_, end, _| {
        if end > limit {
            return false;
        }
        cut = end;
        true
    });
    template[..cut].trim_end()
}

/// Shorten a projected statement only between complete SQL tokens. The marker counts toward the limit.
pub fn bounded_template(template: &str, policy: crate::disclosure::SqlDisclosure, max_chars: usize) -> String {
    bounded_template_for_grammar(template, policy.grammar(), max_chars)
}

/// Bound an already redacted statement using its owning grammar. Include the cut marker in the character budget.
pub fn bounded_template_for_grammar(template: &str, grammar: &GrammarProfile, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    if template.chars().nth(max_chars).is_none() {
        return template.to_owned();
    }
    let complete = template_prefix(template, grammar, max_chars - 1);
    format!("{complete}…")
}

/// Collapse whitespace between SQL tokens for a one-line display. Never split a quoted name,
/// comment, literal or redaction placeholder. The cut marker counts toward the limit.
pub fn one_line_template(redacted: &str, grammar: &GrammarProfile, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let options = ScanOptions::for_redact(grammar, crate::sql::redact::double_quote_for(grammar, false));
    let mut flat = String::new();
    let mut flat_chars = 0usize;
    let mut cut = 0;
    let mut placeholder_end = 0;
    let mut truncated = false;
    let mut gap = false;
    let mut scanned = 0usize;
    scan_spanned(redacted, options, |start, end, span| {
        scanned = end;
        if matches!(span, RawSpan::Whitespace(_)) {
            gap = !flat.is_empty();
            return true;
        }
        let raw = &redacted[start..end];
        let width = usize::from(gap) + raw.chars().count();
        if width > max_chars - flat_chars {
            truncated = true;
            return false;
        }
        if gap {
            flat.push(' ');
            gap = false;
        }
        flat.push_str(raw);
        flat_chars += width;
        // Outside bracket-quoting dialects a placeholder spans several tokens.
        if redacted[start..].starts_with(crate::REDACTED_PLACEHOLDER) {
            placeholder_end = start + crate::REDACTED_PLACEHOLDER.len();
        }
        if flat_chars < max_chars && end >= placeholder_end {
            cut = flat.len();
        }
        // A newline closes a line comment. Flattening it would turn the following SQL into
        // part of the comment and a second disclosure would then discard that SQL.
        if matches!(span, RawSpan::LineComment { .. }) {
            if redacted[end..].trim().is_empty() {
                scanned = redacted.len();
            }
            return false;
        }
        true
    });
    if truncated || scanned != redacted.len() {
        flat.truncate(cut);
        if !flat.ends_with('…') {
            flat.push('…');
        }
    }
    flat
}

/// Maximum 1-based `$N` positional parameter index preserved verbatim in redact mode; larger values are treated as numbers.
const MAX_DOLLAR_PARAM_INDEX: u32 = 65_535;

#[derive(Clone, Copy)]
pub struct ScanOptions<'grammar> {
    grammar: &'grammar GrammarProfile,
    double_quote: DoubleQuote,
    /// Explicit backslash escape override for strict single-mode scanning.
    backslash_override: Option<Backslash>,
    /// Recognize prefixed strings in the lossless fingerprint reading.
    prefixed_strings: bool,
    /// Emit placeholders in fingerprint mode; keep markers verbatim in redaction mode.
    placeholders: bool,
    /// Archive text may have been recorded under a different quoting mode.
    archive_quotes: bool,
    /// Stop scanning at an exact contiguous run of N ASCII backticks (0 = disabled, used for Markdown code spans in prose).
    stop_at_backtick_run: usize,
    /// Enable strict redaction v2 tokenization (S1–S4, S8); disabled for fingerprinting and editor scanning.
    strict_redaction: bool,
}

impl<'grammar> ScanOptions<'grammar> {
    pub fn for_fingerprint(grammar: &'grammar GrammarProfile) -> Self {
        Self {
            grammar,
            double_quote: grammar.default_double_quote,
            backslash_override: None,
            prefixed_strings: true,
            placeholders: true,
            archive_quotes: true,
            stop_at_backtick_run: 0,
            strict_redaction: false,
        }
    }

    pub fn for_editor(grammar: &'grammar GrammarProfile) -> Self {
        Self { archive_quotes: false, ..Self::for_fingerprint(grammar) }
    }

    /// Inspect source text in one of the grammar's possible session modes.
    pub fn for_statement_mode(grammar: &'grammar GrammarProfile, mode: SqlMode) -> Self {
        Self { double_quote: mode.double_quote, backslash_override: Some(mode.backslash), ..Self::for_editor(grammar) }
    }

    pub fn for_redact(grammar: &'grammar GrammarProfile, double_quote: DoubleQuote) -> Self {
        Self {
            grammar,
            double_quote,
            backslash_override: None,
            prefixed_strings: false,
            placeholders: false,
            archive_quotes: true,
            stop_at_backtick_run: 0,
            strict_redaction: false,
        }
    }

    pub fn for_redact_mode(grammar: &'grammar GrammarProfile, mode: SqlMode) -> Self {
        Self {
            grammar,
            double_quote: mode.double_quote,
            backslash_override: Some(mode.backslash),
            prefixed_strings: false,
            placeholders: false,
            archive_quotes: false,
            stop_at_backtick_run: 0,
            strict_redaction: true,
        }
    }

    pub fn stop_at_backtick(self) -> Self {
        self.stop_at_backtick_run(1)
    }

    pub fn stop_at_backtick_run(self, count: usize) -> Self {
        Self { stop_at_backtick_run: count, ..self }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RawSpan<'a> {
    Whitespace(&'a str),
    /// A line comment excluding its terminator.
    LineComment {
        raw: &'a str,
        kind: LineCommentKind,
    },
    /// Text kept opaque in archive presentation, with no SQL comment semantics.
    OpaqueText(&'a str),
    /// `/* ... */`, with nesting determined by the grammar.
    BlockComment {
        raw: &'a str,
        body: &'a str,
        closed: bool,
    },
    /// Single-quoted, prefixed (`N'...'`, `E'...'`), or string-mode double-quoted literal.
    StringLiteral {
        raw: &'a str,
        quote: char,
        body: &'a str,
        closed: bool,
    },
    /// Delimited identifier (`"..."`, `` `...` ``, `[...]`).
    QuotedIdentifier {
        raw: &'a str,
        open: char,
        close: char,
        body: &'a str,
        closed: bool,
    },
    /// Dollar-quoted string literal (`$$...$$` or `$tag$...$tag$`) on dialects that support them.
    DollarString {
        raw: &'a str,
        closed: bool,
    },
    /// Normalized placeholder in fingerprint mode (`?`, `?1`, `$1`, `:name`, `@name`, `$name`).
    Placeholder(&'a str),
    /// Parameter or session variable marker preserved verbatim in redact mode (`$1`, `@P1`, `@@ROWCOUNT`, `:name`).
    Marker(&'a str),
    /// Unquoted 8-4-4-4-12 UUID literal recognized in redact mode.
    Guid(&'a str),
    Number(&'a str),
    Word(&'a str),
    Semicolon,
    Punct(&'a str),
}

/// A closed comment can contain an apparent inner opener whose star also starts the closer.
pub fn has_apparent_inner_block_opener(raw: &str) -> bool {
    debug_assert!(raw.starts_with("/*") && raw.ends_with("*/"));
    raw[2..raw.len() - 1].contains("/*")
}

pub fn scan_spans<'a>(text: &'a str, options: ScanOptions<'_>, mut visit: impl FnMut(RawSpan<'a>) -> bool) {
    scan_spanned(text, options, |_, _, span| visit(span));
}

pub fn scan_spanned<'a>(
    text: &'a str,
    options: ScanOptions<'_>,
    mut visit: impl FnMut(usize, usize, RawSpan<'a>) -> bool,
) {
    let mut scanner = Scanner::new(text, options);
    while let Some((start, end, span)) = scanner.next_span() {
        if !visit(start, end, span) {
            break;
        }
    }
}

/// Pull-based lossless SQL span scanner with linear-time archive-quote resolution and deterministic step accounting.
pub(crate) struct Scanner<'a, 'grammar> {
    text: &'a str,
    options: ScanOptions<'grammar>,
    default_backslash: bool,
    i: usize,
    prev_word_is_e: bool,
    stopped: bool,
    #[cfg_attr(not(test), allow(dead_code))]
    steps: usize,
}

impl<'a, 'grammar> Scanner<'a, 'grammar> {
    pub(crate) fn new(text: &'a str, options: ScanOptions<'grammar>) -> Self {
        let mut steps = 0usize;
        let default_backslash = match options.backslash_override {
            Some(Backslash::Escapes) => true,
            Some(Backslash::Literal) => false,
            None => {
                let default = options.grammar.default_string_backslash_escapes;
                if options.archive_quotes && text.as_bytes().contains(&b'\\') {
                    resolve_archive_backslash(
                        text,
                        options.grammar,
                        options.double_quote,
                        default,
                        options.stop_at_backtick_run,
                        &mut steps,
                    )
                } else {
                    default
                }
            }
        };
        Self { text, options, default_backslash, i: 0, prev_word_is_e: false, stopped: false, steps }
    }

    #[cfg(test)]
    pub(crate) fn steps(&self) -> usize {
        self.steps
    }

    pub(crate) fn next_span(&mut self) -> Option<(usize, usize, RawSpan<'a>)> {
        let text = self.text;
        let bytes = text.as_bytes();
        if self.stopped || self.i >= bytes.len() {
            return None;
        }
        let options = self.options;
        let grammar = options.grammar;
        let default_backslash = self.default_backslash;
        let start_i = self.i;
        let span = self.scan_one(text, bytes, options, grammar, default_backslash);
        self.steps = self.steps.saturating_add(self.i.saturating_sub(start_i).max(1));
        span
    }

    fn scan_one(
        &mut self,
        text: &'a str,
        bytes: &'a [u8],
        options: ScanOptions<'grammar>,
        grammar: &'grammar GrammarProfile,
        default_backslash: bool,
    ) -> Option<(usize, usize, RawSpan<'a>)> {
        let i = self.i;
        let b = bytes[i];
        let next = bytes.get(i + 1).copied();
        let ch = text[i..].chars().next().unwrap_or('\0');

        if options.stop_at_backtick_run > 0 && b == b'`' {
            let run_end = backtick_run_end(bytes, i);
            let run_len = run_end - i;
            if run_len == options.stop_at_backtick_run {
                self.i = run_end;
                self.stopped = true;
                return Some((i, run_end, RawSpan::Punct(&text[i..run_end])));
            }
            if run_len > 1 || !grammar.accept_backtick_identifiers {
                self.prev_word_is_e = false;
                self.i = run_end;
                return Some((i, run_end, RawSpan::Punct(&text[i..run_end])));
            }
        }

        // Whitespace (runs coalesced losslessly).
        if ch.is_whitespace() {
            let mut end = i + ch.len_utf8();
            while end < bytes.len() {
                let next_ch = text[end..].chars().next().unwrap_or('\0');
                if next_ch.is_whitespace() {
                    end += next_ch.len_utf8();
                } else {
                    break;
                }
            }
            self.i = end;
            return Some((i, end, RawSpan::Whitespace(&text[i..end])));
        }

        if options.strict_redaction
            && !ch.is_ascii()
            && let Some((kind, len, closed)) = grammar.unicode_quote(&text[i..])
            && let Some(quotes) = grammar.unicode_quotes.as_ref()
        {
            let end = i + len;
            self.prev_word_is_e = false;
            self.i = end;
            return Some((
                i,
                end,
                match kind {
                    DoubleQuote::String => {
                        let (open, close) = quotes.string;
                        let body_end = if closed { end - close.len_utf8() } else { end };
                        RawSpan::StringLiteral {
                            raw: &text[i..end],
                            quote: open,
                            body: &text[(i + open.len_utf8()).min(body_end)..body_end],
                            closed,
                        }
                    }
                    DoubleQuote::Identifier => {
                        let (open, close) = quotes.identifier;
                        let body_end = if closed { end - close.len_utf8() } else { end };
                        RawSpan::QuotedIdentifier {
                            raw: &text[i..end],
                            open,
                            close,
                            body: &text[(i + open.len_utf8()).min(body_end)..body_end],
                            closed,
                        }
                    }
                },
            ));
        }

        let opaque_len = if !ch.is_ascii() {
            grammar.unicode_quote(&text[i..]).map(|(_, len, _)| len)
        } else {
            grammar.parenthesized_parameter_end(&bytes[i..])
        };
        if let Some(len) = opaque_len {
            let end = i + len;
            self.prev_word_is_e = false;
            self.i = end;
            return Some((i, end, RawSpan::OpaqueText(&text[i..end])));
        }

        if let Some((kind, len)) = grammar.line_comment(&text[i..], grammar.span_dash_comment) {
            let raw = &text[i..i + len];
            let clipped = clip_at_backtick_run(raw, options.stop_at_backtick_run);
            let end = i + clipped.len();
            self.prev_word_is_e = false;
            self.i = end;
            return Some((i, end, RawSpan::LineComment { raw: clipped, kind }));
        }

        // Preserve masking when the server rejects an unrecognized hash at this position.
        if !options.placeholders && b == b'#' && grammar.hash_line_comment == HashLineComment::SpaceOrBang {
            let raw = &text[i..i + grammar.line_comment_body_end(&text[i..])];
            let clipped = clip_at_backtick_run(raw, options.stop_at_backtick_run);
            let end = i + clipped.len();
            self.prev_word_is_e = false;
            self.i = end;
            return Some((i, end, RawSpan::OpaqueText(clipped)));
        }

        // A `#` at the start of a line is a comment body even when the grammar does not declare hash
        // comments. Mid-line `#` stays an operator (`a # b`, `a #> b`).
        if options.strict_redaction
            && b == b'#'
            && grammar.hash_line_comment == HashLineComment::Disabled
            && hash_starts_a_line(text, i)
            && !text[i..].starts_with("#>")
        {
            let len = grammar.line_comment_body_end(&text[i..]);
            let raw = &text[i..i + len];
            let clipped = clip_at_backtick_run(raw, options.stop_at_backtick_run);
            let end = i + clipped.len();
            self.prev_word_is_e = false;
            self.i = end;
            return Some((i, end, RawSpan::LineComment { raw: clipped, kind: LineCommentKind::Hash }));
        }

        // Block comments (`/* ... */`).
        if b == b'/' && next == Some(b'*') {
            let (end, closed) = scan_block_comment_end(grammar, text, i, default_backslash, options.double_quote);
            let body_end = if closed { end - 2 } else { end };
            self.prev_word_is_e = false;
            self.i = end;
            return Some((i, end, RawSpan::BlockComment { raw: &text[i..end], body: &text[i + 2..body_end], closed }));
        }

        // Prefixed / typed / charset / national / U& string literals in strict redaction mode (S2).
        if options.strict_redaction
            && !word_before(text, i)
            && let Some((prefix_len, force_e_escape)) = strict_string_prefix(text, i, grammar)
        {
            let quote_start = i + prefix_len;
            let (end, closed) = if force_e_escape {
                escape_string_end(text, quote_start, grammar).map_or((text.len(), false), |end| (end, true))
            } else {
                skip_quoted_closed_bytes(text, quote_start, b'\'', default_backslash)
            };
            let body_end = if closed { end - 1 } else { end };
            self.prev_word_is_e = false;
            self.i = end;
            return Some((
                i,
                end,
                RawSpan::StringLiteral {
                    raw: &text[i..end],
                    quote: '\'',
                    body: &text[(quote_start + 1).min(body_end)..body_end],
                    closed,
                },
            ));
        }

        // A quote glued to an identifier is not a declared string prefix (those are consumed from the
        // prefix). Opening a string there shifts the next literal's boundaries and emits its body as a name.
        // The mask `'?'` and the four LIKE shapes stay: a dollar quote redacts to `ä'?'`, and a second pass
        // must leave that mask in place.
        if options.strict_redaction && b == b'\'' && word_before(text, i) {
            let (end, closed) = skip_quoted_closed_bytes(text, i, b'\'', default_backslash);
            let body_end = if closed { end - 1 } else { end };
            let body = &text[(i + 1).min(body_end)..body_end];
            let already_masked = closed && matches!(body, "?" | "%?" | "?%" | "%?%");
            if !already_masked {
                self.prev_word_is_e = false;
                self.i = text.len();
                return Some((
                    i,
                    text.len(),
                    RawSpan::StringLiteral {
                        raw: &text[i..],
                        quote: '\'',
                        body: text.get(i + 1..).unwrap_or(""),
                        closed: false,
                    },
                ));
            }
        }

        // Prefixed string literals when requested (`x'..'`, `b'..'`, `n'..'`, and on Postgres `e'..'`).
        let prefixed = options.prefixed_strings
            && (matches!(b, b'x' | b'X' | b'b' | b'B' | b'n' | b'N')
                || (grammar.e_prefixed_string_escapes && matches!(b, b'e' | b'E')))
            && next == Some(b'\'')
            && !word_before(text, i);
        if b == b'\'' || (b == b'"' && options.double_quote == DoubleQuote::String) || prefixed {
            let quote = if prefixed { b'\'' } else { b };
            let quote_start = if prefixed { i + 1 } else { i };
            let force_backslash = (prefixed && matches!(b, b'e' | b'E'))
                || (!prefixed
                    && quote == b'\''
                    && grammar.e_prefixed_string_escapes
                    && self.prev_word_is_e
                    && i > 0
                    && matches!(bytes[i - 1], b'e' | b'E'));
            let (end, closed) = if force_backslash {
                escape_string_end(text, quote_start, grammar).map_or((text.len(), false), |end| (end, true))
            } else {
                skip_quoted_closed_bytes(text, quote_start, quote, default_backslash)
            };
            let body_end = if closed { end - 1 } else { end };
            self.prev_word_is_e = false;
            self.i = end;
            return Some((
                i,
                end,
                RawSpan::StringLiteral {
                    raw: &text[i..end],
                    quote: quote as char,
                    body: &text[(quote_start + 1).min(body_end)..body_end],
                    closed,
                },
            ));
        }

        // Quoted identifiers (`"..."`, `` `...` ``, `[...]`).
        if options.strict_redaction && b == b'`' && !grammar.accept_backtick_identifiers {
            self.prev_word_is_e = false;
            self.i = text.len();
            return Some((i, text.len(), RawSpan::OpaqueText(&text[i..])));
        }
        let ident_delim = match b {
            b'`' if options.stop_at_backtick_run != 1 && grammar.accept_backtick_identifiers => {
                Some(('`', b'`', grammar.backtick_identifier_backslash_escapes))
            }
            b'[' if grammar.accept_bracket_identifiers => Some(('[', b']', false)),
            b'"' if options.double_quote == DoubleQuote::Identifier => {
                Some(('"', b'"', grammar.double_quoted_identifier_backslash_escapes))
            }
            _ => None,
        };
        if let Some((open, close_byte, backslash)) = ident_delim {
            let (end, closed) = skip_quoted_closed_bytes(text, i, close_byte, backslash);
            let body_end = if closed { end - 1 } else { end };
            let body = &text[(i + 1).min(body_end)..body_end];
            self.prev_word_is_e = body.eq_ignore_ascii_case("e");
            self.i = end;
            return Some((
                i,
                end,
                RawSpan::QuotedIdentifier { raw: &text[i..end], open, close: close_byte as char, body, closed },
            ));
        }

        // Dollar-quoted string literals (`$$...$$` or `$tag$...$tag$`) on dialects that support them.
        if b == b'$' && grammar.dollar_quote != DollarQuote::Disabled {
            let dollar_span = if !options.archive_quotes {
                grammar
                    .dollar_quote_tag(&bytes[i..])
                    .map(|tag| dollar_quoted_end(bytes, i, tag).map_or((text.len() - i, false), |end| (end - i, true)))
            } else {
                archive_dollar_quote_end(grammar, &text[i..])
            };
            if let Some((len, closed)) = dollar_span {
                let end = i + len;
                self.prev_word_is_e = false;
                self.i = end;
                return Some((i, end, RawSpan::DollarString { raw: &text[i..end], closed }));
            }
            if !options.placeholders && !options.strict_redaction {
                let mut digit_end = i + 1;
                while digit_end < bytes.len() && bytes[digit_end].is_ascii_digit() {
                    digit_end += 1;
                }
                if digit_end > i + 1 {
                    let digits = &text[i + 1..digit_end];
                    let is_decimal_money =
                        bytes.get(digit_end) == Some(&b'.') && bytes.get(digit_end + 1).is_some_and(u8::is_ascii_digit);
                    let is_comma_grouped_money = bytes.get(digit_end) == Some(&b',')
                        && bytes
                            .get(digit_end + 1..digit_end + 4)
                            .is_some_and(|tri| tri.iter().all(u8::is_ascii_digit))
                        && !bytes.get(digit_end + 4).is_some_and(u8::is_ascii_digit);
                    let is_valid_param = !digits.starts_with('0')
                        && digits.parse::<u32>().is_ok_and(|n| (1..=MAX_DOLLAR_PARAM_INDEX).contains(&n));
                    self.prev_word_is_e = false;
                    if is_valid_param && !is_decimal_money && !is_comma_grouped_money {
                        self.i = digit_end;
                        return Some((i, digit_end, RawSpan::Marker(&text[i..digit_end])));
                    }
                    let mut end = digit_end;
                    if is_comma_grouped_money {
                        while bytes.get(end) == Some(&b',')
                            && bytes.get(end + 1..end + 4).is_some_and(|tri| tri.iter().all(u8::is_ascii_digit))
                            && !bytes.get(end + 4).is_some_and(u8::is_ascii_digit)
                        {
                            end += 4;
                        }
                        if bytes.get(end) == Some(&b'.') && bytes.get(end + 1).is_some_and(u8::is_ascii_digit) {
                            end = number_end_bytes(bytes, end);
                        }
                    } else {
                        end = number_end_bytes(bytes, i + 1);
                    }
                    self.i = end;
                    return Some((i, end, RawSpan::Number(&text[i..end])));
                }
            }
        }

        // Strict S4 parameter markers and sigil masking (redaction mode only).
        if options.strict_redaction {
            // `::` and `:=` are punctuation and must be tokenized before single `:`.
            if b == b':' && matches!(next, Some(b':' | b'=')) {
                if next == Some(b'=') {
                    self.prev_word_is_e = false;
                }
                self.i = i + 2;
                return Some((i, i + 2, RawSpan::Punct(&text[i..i + 2])));
            }
            if b == b'?' {
                self.prev_word_is_e = false;
                if next.is_some_and(|n| n.is_ascii_digit()) {
                    let end = sigil_value_run_end(bytes, i + 1);
                    self.i = end;
                    return Some((i, end, RawSpan::Number(&text[i..end])));
                }
                self.i = i + 1;
                return Some((i, i + 1, RawSpan::Marker(&text[i..i + 1])));
            }
            if b == b'$' {
                if looks_like_dollar_quote_opener(bytes, i) {
                    self.prev_word_is_e = false;
                    self.i = text.len();
                    return Some((i, text.len(), RawSpan::OpaqueText(&text[i..])));
                }
                if next.is_some_and(|n| n.is_ascii_digit()) {
                    let mut digit_end = i + 1;
                    while digit_end < bytes.len() && bytes[digit_end].is_ascii_digit() {
                        digit_end += 1;
                    }
                    let digits = &text[i + 1..digit_end];
                    let is_decimal_money =
                        bytes.get(digit_end) == Some(&b'.') && bytes.get(digit_end + 1).is_some_and(u8::is_ascii_digit);
                    let is_comma_grouped_money = bytes.get(digit_end) == Some(&b',')
                        && bytes
                            .get(digit_end + 1..digit_end + 4)
                            .is_some_and(|tri| tri.iter().all(u8::is_ascii_digit))
                        && !bytes.get(digit_end + 4).is_some_and(u8::is_ascii_digit);
                    let has_glued_word = bytes.get(digit_end).is_some_and(|c| c.is_ascii_alphabetic() || *c == b'_');
                    let declared = grammar.redact_parameter_markers.contains(&"$N");
                    let is_valid_param = declared
                        && !sigil_attached_to_prev(text, i)
                        && !digits.starts_with('0')
                        && digits.parse::<u32>().is_ok_and(|n| (1..=MAX_DOLLAR_PARAM_INDEX).contains(&n))
                        && !is_decimal_money
                        && !is_comma_grouped_money
                        && !has_glued_word;
                    self.prev_word_is_e = false;
                    if is_valid_param {
                        self.i = digit_end;
                        return Some((i, digit_end, RawSpan::Marker(&text[i..digit_end])));
                    }
                    let end = sigil_value_run_end(bytes, i + 1);
                    self.i = end;
                    return Some((i, end, RawSpan::Number(&text[i..end])));
                }
                if next.is_some_and(|n| n.is_ascii_alphabetic() || n == b'_') {
                    let end = sigil_value_run_end(bytes, i + 1);
                    self.prev_word_is_e = false;
                    self.i = end;
                    return Some((i, end, RawSpan::Number(&text[i..end])));
                }
            }
            if b == b'@' {
                let mut prefix_len = 1usize;
                while bytes.get(i + prefix_len) == Some(&b'@') {
                    prefix_len += 1;
                }
                let after = bytes.get(i + prefix_len).copied();
                if prefix_len >= 3 {
                    let end = sigil_value_run_end(bytes, i + prefix_len);
                    self.prev_word_is_e = false;
                    self.i = end;
                    return Some((i, end, RawSpan::Number(&text[i..end])));
                }
                if after.is_some_and(|c| c.is_ascii_alphabetic() || c == b'_') {
                    self.prev_word_is_e = false;
                    if grammar.redact_parameter_markers.contains(&"@name") && !sigil_attached_to_prev(text, i) {
                        let mut end = i + prefix_len + 1;
                        while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
                            end += 1;
                        }
                        self.i = end;
                        return Some((i, end, RawSpan::Marker(&text[i..end])));
                    }
                    let end = sigil_value_run_end(bytes, i + prefix_len);
                    self.i = end;
                    return Some((i, end, RawSpan::Number(&text[i..end])));
                }
                if after.is_some_and(|c| c.is_ascii_digit()) {
                    let end = sigil_value_run_end(bytes, i + prefix_len);
                    self.prev_word_is_e = false;
                    self.i = end;
                    return Some((i, end, RawSpan::Number(&text[i..end])));
                }
            }
            if b == b':' {
                if next.is_some_and(|c| c.is_ascii_alphabetic() || c == b'_') {
                    self.prev_word_is_e = false;
                    if grammar.redact_parameter_markers.contains(&":name") && !sigil_attached_to_prev(text, i) {
                        let mut end = i + 2;
                        while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
                            end += 1;
                        }
                        self.i = end;
                        return Some((i, end, RawSpan::Marker(&text[i..end])));
                    }
                    let end = sigil_value_run_end(bytes, i + 1);
                    self.i = end;
                    return Some((i, end, RawSpan::Number(&text[i..end])));
                }
                if next.is_some_and(|c| c.is_ascii_digit()) && !sigil_attached_to_prev(text, i) {
                    let end = sigil_value_run_end(bytes, i + 1);
                    self.prev_word_is_e = false;
                    self.i = end;
                    return Some((i, end, RawSpan::Number(&text[i..end])));
                }
            }
        }

        // Placeholders in fingerprint mode vs preserved parameter/variable markers in legacy redact mode.
        if options.placeholders {
            if b == b'?' {
                let mut end = i + 1;
                while end < bytes.len() && bytes[end].is_ascii_digit() {
                    end += 1;
                }
                self.prev_word_is_e = false;
                self.i = end;
                return Some((i, end, RawSpan::Placeholder(&text[i..end])));
            }
            if b == b'$' && grammar.fingerprint_dollar_number_parameters && next.is_some_and(|n| n.is_ascii_digit()) {
                let mut end = i + 1;
                while end < bytes.len() && bytes[end].is_ascii_digit() {
                    end += 1;
                }
                self.prev_word_is_e = false;
                self.i = end;
                return Some((i, end, RawSpan::Placeholder(&text[i..end])));
            }
            if grammar.fingerprint_named_parameters.contains(&b)
                && text.get(i + 1..).and_then(|s| s.chars().next()).is_some_and(|n| n.is_alphabetic() || n == '_')
                && !(b == b':' && i > 0 && bytes[i - 1] == b':')
            {
                let mut end = i + 1;
                while end < bytes.len() {
                    let c = text[end..].chars().next().unwrap_or('\0');
                    if c.is_alphanumeric() || c == '_' {
                        end += c.len_utf8();
                    } else {
                        break;
                    }
                }
                self.prev_word_is_e = false;
                self.i = end;
                return Some((i, end, RawSpan::Placeholder(&text[i..end])));
            }
        } else if !options.strict_redaction
            && matches!(b, b'@' | b':')
            && !(b == b':' && next == Some(b':'))
            && text
                .get(i + 1..)
                .and_then(|s| s.chars().next())
                .is_some_and(|n| n.is_alphanumeric() || n == '_' || n == '@')
        {
            let mut end = i + 1 + usize::from(next == Some(b'@'));
            while end < bytes.len() {
                if grammar.dollar_quote != DollarQuote::Disabled
                    && bytes[end] == b'$'
                    && archive_dollar_tag(grammar, &bytes[end..]).is_some()
                {
                    break;
                }
                let next_ch = text[end..].chars().next().unwrap_or('\0');
                if next_ch.is_alphanumeric()
                    || matches!(next_ch, '_' | '$' | '@')
                    || (next_ch == '#' && !grammar.hash_line_comment.ends_word())
                {
                    end += next_ch.len_utf8();
                } else {
                    break;
                }
            }
            self.prev_word_is_e = false;
            self.i = end;
            return Some((i, end, RawSpan::Marker(&text[i..end])));
        }

        // Unquoted UUID literals (`8-4-4-4-12` hex digits) in redact mode.
        if !options.placeholders && !word_before(text, i) && is_guid(&text[i..]) {
            let end = i + 36;
            self.prev_word_is_e = false;
            self.i = end;
            return Some((i, end, RawSpan::Guid(&text[i..end])));
        }

        // Numeric literals (`12`, `1.5`, `.5`, `1e-3`, `0x1F`, `0o755`, `1_234`).
        if b.is_ascii_digit() || (b == b'.' && next.is_some_and(|n| n.is_ascii_digit())) {
            let end = number_end_bytes(bytes, i);
            self.prev_word_is_e = false;
            self.i = end;
            return Some((i, end, RawSpan::Number(&text[i..end])));
        }

        // Words (identifiers / keywords).
        let is_word = |c: char, first: bool| {
            if !options.placeholders && first {
                c.is_alphabetic() || c == '_'
            } else if options.strict_redaction {
                c.is_alphanumeric() || matches!(c, '_' | '$') || (c == '#' && !grammar.hash_line_comment.ends_word())
            } else {
                c.is_alphanumeric()
                    || matches!(c, '_' | '$' | '@')
                    || (c == '#' && !grammar.hash_line_comment.ends_word())
            }
        };
        if is_word(ch, true) {
            let mut end = i + ch.len_utf8();
            while end < bytes.len() {
                // In editable SQL a dollar tag in an identifier is still part of the word,
                // just as in the statement lexer. Redaction must still mask glued literals.
                if (options.archive_quotes || options.strict_redaction)
                    && grammar.dollar_quote != DollarQuote::Disabled
                    && bytes[end] == b'$'
                    && archive_dollar_tag(grammar, &bytes[end..]).is_some()
                {
                    break;
                }
                let next_ch = text[end..].chars().next().unwrap_or('\0');
                if is_word(next_ch, false) {
                    end += next_ch.len_utf8();
                } else {
                    break;
                }
            }
            let word = &text[i..end];
            self.prev_word_is_e = word.eq_ignore_ascii_case("e");
            self.i = end;
            return Some((i, end, RawSpan::Word(word)));
        }

        if b == b';' {
            self.prev_word_is_e = false;
            self.i = i + 1;
            return Some((i, i + 1, RawSpan::Semicolon));
        }

        if b == b'.' && next == Some(b'.') && bytes.get(i + 2) == Some(&b'.') {
            self.prev_word_is_e = false;
            self.i = i + 3;
            return Some((i, i + 3, RawSpan::Punct(&text[i..i + 3])));
        }

        if options.strict_redaction {
            if bytes.get(i..i + 4) == Some(b"!~~*") {
                self.prev_word_is_e = false;
                self.i = i + 4;
                return Some((i, i + 4, RawSpan::Punct(&text[i..i + 4])));
            }
            if let Some(tri) = bytes.get(i..i + 3)
                && matches!(tri, b"!~~" | b"~~*")
            {
                self.prev_word_is_e = false;
                self.i = i + 3;
                return Some((i, i + 3, RawSpan::Punct(&text[i..i + 3])));
            }
            if bytes.get(i..i + 2) == Some(b"~~") {
                self.prev_word_is_e = false;
                self.i = i + 2;
                return Some((i, i + 2, RawSpan::Punct(&text[i..i + 2])));
            }
        }

        if let Some(pair) = bytes.get(i..i + 2)
            && matches!(pair, b"<=" | b">=" | b"<>" | b"!=" | b":=" | b"||" | b"&&" | b"<<" | b">>" | b"::")
        {
            if pair != b"::" {
                self.prev_word_is_e = false;
            }
            self.i = i + 2;
            return Some((i, i + 2, RawSpan::Punct(&text[i..i + 2])));
        }

        if options.strict_redaction && ((!ch.is_ascii() && ch != '…') || b < 0x20 || b == 0x7f) {
            self.prev_word_is_e = false;
            self.i = text.len();
            return Some((i, text.len(), RawSpan::OpaqueText(&text[i..])));
        }

        let end = i + ch.len_utf8();
        self.prev_word_is_e = false;
        self.i = end;
        Some((i, end, RawSpan::Punct(&text[i..end])))
    }
}

fn is_executable_comment_start(bytes: &[u8], start: usize) -> Option<usize> {
    if bytes.get(start..start + 2) != Some(b"/*") {
        return None;
    }
    match bytes.get(start + 2) {
        Some(b'!') => Some(start + 3),
        Some(b'M' | b'm') if bytes.get(start + 3) == Some(&b'!') => Some(start + 4),
        _ => None,
    }
}

fn executable_comment_end(
    grammar: &GrammarProfile,
    text: &str,
    body_start: usize,
    backslash: bool,
    double_quote: DoubleQuote,
) -> (usize, bool) {
    let bytes = text.as_bytes();
    let mut i = body_start;
    while i < bytes.len() {
        if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
            return (i + 2, true);
        }
        if let Some((_, len)) = grammar.line_comment(&text[i..], grammar.span_dash_comment) {
            i += len;
        } else if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            match block_comment_end(bytes, i, grammar.nested_block_comments) {
                Ok(end) => i = end,
                Err(_) => return (bytes.len(), false),
            }
        } else if bytes[i] == b'\'' {
            let (end, closed) = skip_quoted_closed_bytes(text, i, b'\'', backslash);
            if !closed {
                return (bytes.len(), false);
            }
            i = end;
        } else if bytes[i] == b'"' {
            let dq_backslash = if double_quote == DoubleQuote::Identifier {
                grammar.double_quoted_identifier_backslash_escapes
            } else {
                backslash
            };
            let (end, closed) = skip_quoted_closed_bytes(text, i, b'"', dq_backslash);
            if !closed {
                return (bytes.len(), false);
            }
            i = end;
        } else if bytes[i] == b'`' && grammar.accept_backtick_identifiers {
            let (end, closed) = skip_quoted_closed_bytes(text, i, b'`', grammar.backtick_identifier_backslash_escapes);
            if !closed {
                return (bytes.len(), false);
            }
            i = end;
        } else if bytes[i] == b'[' && grammar.accept_bracket_identifiers {
            let (end, closed) = skip_quoted_closed_bytes(text, i, b']', false);
            if !closed {
                return (bytes.len(), false);
            }
            i = end;
        } else {
            i += text[i..].chars().next().map_or(1, char::len_utf8);
        }
    }
    (bytes.len(), false)
}

fn scan_block_comment_end(
    grammar: &GrammarProfile,
    text: &str,
    start: usize,
    default_backslash: bool,
    double_quote: DoubleQuote,
) -> (usize, bool) {
    let bytes = text.as_bytes();
    let plain = match block_comment_end(bytes, start, grammar.nested_block_comments) {
        Ok(end) => (end, true),
        Err(_) => (bytes.len(), false),
    };
    let Some(body_start) = grammar.executable_comments.then(|| is_executable_comment_start(bytes, start)).flatten()
    else {
        return plain;
    };
    if !plain.1 {
        return (bytes.len(), false);
    }
    let exec = executable_comment_end(grammar, text, body_start, default_backslash, double_quote);
    if !exec.1 || exec.0 != plain.0 {
        return (bytes.len(), false);
    }
    // If the grammar also models double quotes as strings, check that reading too so an embedded
    // `*/` inside a backslash-escaped double-quoted string cannot desync quote parity across modes.
    if double_quote == DoubleQuote::Identifier
        && grammar.modes.iter().any(|mode| mode.double_quote == DoubleQuote::String)
    {
        let alt = executable_comment_end(grammar, text, body_start, default_backslash, DoubleQuote::String);
        if !alt.1 || alt.0 != plain.0 {
            return (bytes.len(), false);
        }
    }
    plain
}

fn hash_starts_a_line(text: &str, byte_idx: usize) -> bool {
    let bytes = text.as_bytes();
    let mut j = byte_idx;
    while j > 0 && matches!(bytes[j - 1], b' ' | b'\t') {
        j -= 1;
    }
    j == 0 || matches!(bytes[j - 1], b'\n' | b'\r')
}

fn word_before(text: &str, byte_idx: usize) -> bool {
    text[..byte_idx].chars().next_back().is_some_and(|c| c.is_alphanumeric() || c == '_')
}

fn sigil_attached_to_prev(text: &str, byte_idx: usize) -> bool {
    text[..byte_idx].chars().next_back().is_some_and(|c| {
        c.is_alphanumeric() || matches!(c, '_' | '@' | ')' | ']' | '\'' | '"' | '`' | '\u{2019}' | '\u{201d}')
    })
}

/// Consume a contiguous `[A-Za-z0-9_.,]` value run after a sigil, stopping before any trailing `,` or `.`
/// that is not immediately followed by an ASCII word/digit byte (so SQL list separators stay intact).
fn sigil_value_run_end(bytes: &[u8], from: usize) -> usize {
    let word_byte = |b: &u8| b.is_ascii_alphanumeric() || *b == b'_';
    let mut i = from;
    while let Some(b) = bytes.get(i) {
        let inner_separator = matches!(b, b'.' | b',') && bytes.get(i + 1).is_some_and(word_byte);
        if !word_byte(b) && !inner_separator {
            break;
        }
        i += 1;
    }
    i
}

/// True when `bytes[i..]` begins with `$$` or `$<tag-bytes>$` (ASCII word chars or UTF-8 non-ASCII bytes),
/// i.e. a dollar-quote opener on an engine that did not accept it as a dollar-quoted string literal.
fn looks_like_dollar_quote_opener(bytes: &[u8], i: usize) -> bool {
    if bytes.get(i) != Some(&b'$') {
        return false;
    }
    let mut j = i + 1;
    while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_' || bytes[j] >= 0x80) {
        j += 1;
    }
    bytes.get(j) == Some(&b'$')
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

/// Returns `(prefix_len_before_quote, force_e_escape)` when `text[i..]` starts with a prefixed, national,
/// charset (`_utf8mb4'...'`), `U&'...'`, or typed (`DATE'...'`) single-quoted string literal.
fn strict_string_prefix(text: &str, i: usize, grammar: &GrammarProfile) -> Option<(usize, bool)> {
    let bytes = text.as_bytes();
    let b = bytes[i];
    if matches!(b, b'u' | b'U') && bytes.get(i + 1) == Some(&b'&') && bytes.get(i + 2) == Some(&b'\'') {
        return Some((2, false));
    }
    if bytes.get(i + 1) == Some(&b'\'') {
        if matches!(b, b'e' | b'E') {
            return Some((1, grammar.e_prefixed_string_escapes));
        }
        if matches!(b, b'n' | b'N' | b'x' | b'X' | b'b' | b'B') {
            return Some((1, false));
        }
        return None;
    }
    if b == b'_' {
        let mut end = i + 1;
        while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
            end += 1;
        }
        if end > i + 1 && bytes.get(end) == Some(&b'\'') {
            return Some((end - i, false));
        }
        return None;
    }
    if b.is_ascii_alphabetic() {
        let mut end = i + 1;
        while end < bytes.len() && bytes[end].is_ascii_alphanumeric() {
            end += 1;
        }
        if bytes.get(end) == Some(&b'\'') {
            let word = &text[i..end];
            if TYPED_STRING_PREFIXES.iter().any(|p| p.eq_ignore_ascii_case(word)) {
                return Some((end - i, false));
            }
        }
    }
    None
}

pub fn skip_quoted_closed_bytes(text: &str, start: usize, close: u8, backslash: bool) -> (usize, bool) {
    if !backslash {
        return match quoted_end(text.as_bytes(), start, close, false) {
            Ok(end) => (end, true),
            Err(_) => (text.len(), false),
        };
    }
    let bytes = text.as_bytes();
    let mut i = start + 1;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            let step = text.get(i + 1..).and_then(|s| s.chars().next()).map_or(0, char::len_utf8);
            i += 1 + step;
        } else if bytes[i] == close {
            if bytes.get(i + 1) == Some(&close) {
                i += 2;
            } else {
                return (i + 1, true);
            }
        } else {
            let step = text[i..].chars().next().map_or(1, char::len_utf8);
            i += step;
        }
    }
    (bytes.len(), false)
}

/// Also recognize legacy tag spellings in archived or incomplete text.
fn archive_dollar_tag<'a>(grammar: &GrammarProfile, bytes: &'a [u8]) -> Option<&'a [u8]> {
    grammar
        .dollar_quote_tag(bytes)
        .or_else(|| if grammar.dollar_quote == DollarQuote::AsciiWordTag { dollar_tag(bytes, 0) } else { None })
}

pub fn archive_dollar_quote_end(grammar: &GrammarProfile, tail: &str) -> Option<(usize, bool)> {
    let bytes = tail.as_bytes();
    let tag = archive_dollar_tag(grammar, bytes)?;
    Some(dollar_quoted_end(bytes, 0, tag).map_or((tail.len(), false), |end| (end, true)))
}

/// Resolve archive backslash escaping in at most two linear O(N) passes across the input,
/// replacing quadratic per-literal lookahead.
fn resolve_archive_backslash(
    text: &str,
    grammar: &GrammarProfile,
    double_quote: DoubleQuote,
    default_backslash: bool,
    stop_at_backtick_run: usize,
    steps: &mut usize,
) -> bool {
    let primary_clean =
        scan_archive_balance(text, grammar, double_quote, default_backslash, stop_at_backtick_run, steps);
    if primary_clean {
        return default_backslash;
    }
    let alt_clean = scan_archive_balance(text, grammar, double_quote, !default_backslash, stop_at_backtick_run, steps);
    if alt_clean { !default_backslash } else { default_backslash }
}

fn scan_archive_balance(
    text: &str,
    grammar: &GrammarProfile,
    double_quote: DoubleQuote,
    backslash: bool,
    stop_at_backtick_run: usize,
    steps: &mut usize,
) -> bool {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    let is_e_prefix = |at: usize| {
        grammar.e_prefixed_string_escapes
            && at >= 1
            && matches!(bytes[at - 1], b'e' | b'E')
            && !word_before(text, at - 1)
    };
    while i < bytes.len() {
        let before = i;
        if stop_at_backtick_run > 0 && bytes[i] == b'`' {
            let run_end = backtick_run_end(bytes, i);
            if run_end - i == stop_at_backtick_run {
                *steps = steps.saturating_add(run_end - before);
                return true;
            }
            if run_end - i > 1 || !grammar.accept_backtick_identifiers {
                i = run_end;
                *steps = steps.saturating_add(i - before);
                continue;
            }
        }
        if let Some((_, len)) = grammar.line_comment(&text[i..], DashCommentRule::Always) {
            let clipped = clip_at_backtick_run(&text[i..i + len], stop_at_backtick_run);
            i += clipped.len();
        } else if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            let (end, closed) = scan_block_comment_end(grammar, text, i, backslash, double_quote);
            *steps = steps.saturating_add(end.saturating_sub(before).max(1));
            if !closed {
                return false;
            }
            i = end;
            continue;
        } else if !bytes[i].is_ascii()
            && let Some((_, len, closed)) = grammar.unicode_quote(&text[i..])
        {
            *steps = steps.saturating_add(len.max(1));
            if !closed {
                return false;
            }
            i += len;
            continue;
        } else if bytes[i] == b'[' && grammar.accept_bracket_identifiers {
            let (end, closed) = skip_quoted_closed_bytes(text, i, b']', false);
            *steps = steps.saturating_add(end.saturating_sub(before).max(1));
            if !closed {
                return false;
            }
            i = end;
            continue;
        } else if stop_at_backtick_run != 1 && bytes[i] == b'`' && grammar.accept_backtick_identifiers {
            let (end, closed) = skip_quoted_closed_bytes(text, i, b'`', grammar.backtick_identifier_backslash_escapes);
            *steps = steps.saturating_add(end.saturating_sub(before).max(1));
            if !closed {
                return false;
            }
            i = end;
            continue;
        } else if bytes[i] == b'"' {
            let dq_backslash = if double_quote == DoubleQuote::Identifier {
                grammar.double_quoted_identifier_backslash_escapes
            } else {
                backslash
            };
            let (end, closed) = skip_quoted_closed_bytes(text, i, b'"', dq_backslash);
            *steps = steps.saturating_add(end.saturating_sub(before).max(1));
            let followed_by_word = double_quote == DoubleQuote::String
                && text.get(end..).and_then(|s| s.chars().next()).is_some_and(|c| c.is_alphanumeric() || c == '_');
            if !closed || followed_by_word {
                return false;
            }
            i = end;
            continue;
        } else if bytes[i] == b'\'' {
            let (end, closed) = if is_e_prefix(i) {
                escape_string_end(text, i, grammar).map_or((text.len(), false), |end| (end, true))
            } else {
                skip_quoted_closed_bytes(text, i, b'\'', backslash)
            };
            *steps = steps.saturating_add(end.saturating_sub(before).max(1));
            let followed_by_word =
                text.get(end..).and_then(|s| s.chars().next()).is_some_and(|c| c.is_alphanumeric() || c == '_');
            if !closed || followed_by_word {
                return false;
            }
            i = end;
            continue;
        } else if bytes[i] == b'$'
            && grammar.dollar_quote != DollarQuote::Disabled
            && let Some((len, closed)) = archive_dollar_quote_end(grammar, &text[i..])
        {
            *steps = steps.saturating_add(len.max(1));
            if !closed {
                return false;
            }
            i += len;
            continue;
        } else {
            let step = text[i..].chars().next().map_or(1, char::len_utf8);
            i += step;
        }
        *steps = steps.saturating_add(i.saturating_sub(before).max(1));
    }
    true
}

fn backtick_run_end(bytes: &[u8], start: usize) -> usize {
    let mut end = start;
    while end < bytes.len() && bytes[end] == b'`' {
        end += 1;
    }
    end
}

fn clip_at_backtick_run(raw: &str, count: usize) -> &str {
    if count == 0 {
        return raw;
    }
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'`' {
            let end = backtick_run_end(bytes, i);
            if end - i == count {
                return &raw[..i];
            }
            i = end;
        } else {
            i += 1;
        }
    }
    raw
}

/// `text` starts with an 8-4-4-4-12 hex UUID that isn't part of a longer word.
pub(crate) fn is_guid(text: &str) -> bool {
    text.len() >= 36
        && text.as_bytes()[..36].iter().enumerate().all(|(n, b)| match n {
            8 | 13 | 18 | 23 => *b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
        && !text.get(36..).and_then(|s| s.chars().next()).is_some_and(|c| c.is_alphanumeric() || c == '_')
}

pub fn number_end_bytes(bytes: &[u8], from: usize) -> usize {
    let mut i = from;
    if bytes.get(i) == Some(&b'0') && matches!(bytes.get(i + 1), Some(b'x' | b'X')) {
        i += 2;
        while i < bytes.len() && (bytes[i].is_ascii_hexdigit() || bytes[i] == b'_') {
            i += 1;
        }
        if bytes.get(i) == Some(&b'.') && bytes.get(i + 1) != Some(&b'.') {
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_hexdigit() || bytes[i] == b'_') {
                i += 1;
            }
        }
        if matches!(bytes.get(i), Some(b'p' | b'P')) {
            i += 1;
            if matches!(bytes.get(i), Some(b'+' | b'-')) {
                i += 1;
            }
            while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
                i += 1;
            }
        }
    } else if bytes.get(i) == Some(&b'0') && matches!(bytes.get(i + 1), Some(b'b' | b'B')) {
        i += 2;
        while i < bytes.len() && matches!(bytes[i], b'0' | b'1' | b'_') {
            i += 1;
        }
    } else if bytes.get(i) == Some(&b'0') && matches!(bytes.get(i + 1), Some(b'o' | b'O')) {
        i += 2;
        while i < bytes.len() && (matches!(bytes[i], b'0'..=b'7') || bytes[i] == b'_') {
            i += 1;
        }
    } else {
        let mut saw_dot = false;
        let mut saw_exp = false;
        while i < bytes.len() {
            let c = bytes[i];
            if c.is_ascii_digit() || c == b'_' {
                i += 1;
            } else if c == b'.' && !saw_dot && !saw_exp && bytes.get(i + 1) != Some(&b'.') {
                saw_dot = true;
                i += 1;
            } else if matches!(c, b'e' | b'E') && !saw_exp {
                saw_exp = true;
                i += 1;
                if matches!(bytes.get(i), Some(b'+' | b'-')) {
                    i += 1;
                }
            } else {
                break;
            }
        }
    }
    // Fail closed on glued identifier/digit suffixes (`123abc`, `0o999`, `1_2foo`).
    while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
        i += 1;
    }
    i
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dialect::{IdentifierQuote, LineCommentEnd, PredicateCase, PreviewLimit, SettingTextLiteral};

    #[test]
    fn one_line_template_protects_whole_placeholders_and_stops_at_the_display_budget() {
        let grammar = dual_backslash_grammar();
        let sql = format!("  SELECT\n  {}", "[redacted] ".repeat(20_000));
        assert_eq!(one_line_template(&sql, &grammar, 0), "");
        assert_eq!(one_line_template(&sql, &grammar, 17), "SELECT…");
        assert_eq!(one_line_template(&sql, &grammar, 18), "SELECT [redacted]…");
        assert_eq!(one_line_template(" SELECT  [redacted]  ", &grammar, 17), "SELECT [redacted]");
    }

    #[test]
    fn one_line_template_ends_at_line_comments_without_reclassifying_later_tokens() {
        let mut grammar = dual_backslash_grammar();
        grammar.redact_template_leads = &["SELECT"];
        let project = |sql: &str| one_line_template(&crate::sql::redact_sql_for_grammar(sql, &grammar), &grammar, 240);
        let source = "SELECT amount FROM orders -- private customer\nWHERE account_id = 123";
        let preview = project(source);
        assert_eq!(preview, "SELECT amount FROM orders -- …");
        assert_eq!(project(&preview), preview);
        assert_eq!(one_line_template(source, &grammar, 240), "SELECT amount FROM orders -- private customer…");
        assert_eq!(one_line_template("SELECT '--ord'\nFROM orders", &grammar, 240), "SELECT '--ord' FROM orders");
    }

    fn dual_backslash_grammar() -> GrammarProfile {
        GrammarProfile {
            editor_batch_word: None,
            editor_configuration_section: None,
            strict_identifier_quote: IdentifierQuote::DoubleQuoteDoubling,
            modes: &[
                SqlMode { backslash: Backslash::Literal, double_quote: DoubleQuote::Identifier },
                SqlMode { backslash: Backslash::Escapes, double_quote: DoubleQuote::Identifier },
            ],
            default_double_quote: DoubleQuote::Identifier,
            default_string_backslash_escapes: false,
            ansi_quotes_sql_mode: false,
            accept_bracket_identifiers: false,
            accept_backtick_identifiers: false,
            unambiguous_double_quoted_identifiers: true,
            backtick_identifier_backslash_escapes: false,
            double_quoted_identifier_backslash_escapes: false,
            reject_identifier_backslashes_for_catalog_lookup: false,
            lowercase_bare_catalog_identifiers: false,
            catalog_identifier_case_may_be_ambiguous: false,
            statement_word_extra_continue: b"",
            predicate_case: PredicateCase::FoldAll,
            bare_predicate_keywords: &[],
            reserved_identifiers: &[],
            regular_identifier: crate::dialect::RegularIdentifier::ASCII_WORD,
            dollar_quote: DollarQuote::Disabled,
            as_dollar_routine_bodies: false,
            unicode_quotes: None,
            parenthesized_parameter_prefixes: b"",
            e_prefixed_string_escapes: true,
            escape_string_continuation_space: b"",
            hash_line_comment: HashLineComment::Disabled,
            slash_line_comments: false,
            line_comment_end: LineCommentEnd::Lf,
            read_dash_comment: DashCommentRule::Always,
            span_dash_comment: DashCommentRule::Always,
            nested_block_comments: false,
            executable_comments: false,
            unclosed_quote_after_separator_is_error: false,
            fingerprint_named_parameters: b"",
            fingerprint_dollar_number_parameters: false,
            fingerprint_fold_unary_sign: true,
            fingerprint_interval_unit_prefix: None,
            insert_format_has_raw_payload: false,
            setting_text_literal: SettingTextLiteral::DoubledQuote,
            preview_limit: PreviewLimit::TrailingLimit,
            limit_offset_comma: false,
            counter_update_last_insert_id: false,
            implicit_statement_boundary: None,
            maintenance: None,
            redact_template_leads: &[],
            redact_ddl_modifiers: &[],
            redact_parameter_header: false,
            redact_explain_forms: &[],
            redact_explain_paren_options: &[],
            redact_known_non_template_leads: &[],
            redact_batch_terminator: None,
            redact_implicit_boundary_words: &[],
            redact_implicit_boundary_exceptions: &[],
            redact_cut_clauses: &[],
            redact_external_relation_functions: &[],
            redact_parameter_markers: &[],
            redact_pattern_operators: &["LIKE", "ILIKE"],
            two_part_relation_leads_with_database: false,
            redact_two_part_builtin_qualifiers: &[],
            compilation_recheck_directive: None,
        }
    }

    #[test]
    fn archive_quote_scan_is_linear_in_input_length() {
        let grammar = dual_backslash_grammar();
        let input = "'a\\'b' ".repeat(2_400);
        let mut scanner = Scanner::new(&input, ScanOptions::for_fingerprint(&grammar));
        let mut spans = 0usize;
        while scanner.next_span().is_some() {
            spans += 1;
        }
        assert!(spans >= 2_400);
        assert!(
            scanner.steps() <= 4 * input.len(),
            "archive scan exceeded linear step budget: {} steps for {} bytes",
            scanner.steps(),
            input.len()
        );
    }
}
