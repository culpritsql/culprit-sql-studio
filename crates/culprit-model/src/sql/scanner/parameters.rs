//! Parameter spellings have different meanings in fingerprints, archived text, and a known session mode.
use super::{DollarQuote, MAX_DOLLAR_PARAM_INDEX, RawSpan, Scanner, number_end_bytes};

impl<'a> Scanner<'a, '_> {
    pub(super) fn parameter(&self) -> Option<RawSpan<'a>> {
        if self.options.strict_redaction {
            self.strict_marker()
        } else if self.options.placeholders {
            self.placeholder()
        } else {
            self.archive_marker()
        }
    }

    fn placeholder(&self) -> Option<RawSpan<'a>> {
        let tail = self.tail();
        let bytes = tail.as_bytes();
        let grammar = self.options.grammar;
        let first = bytes[0];
        if first == b'?'
            || (first == b'$'
                && grammar.fingerprint_dollar_number_parameters
                && bytes.get(1).is_some_and(u8::is_ascii_digit))
        {
            return Some(RawSpan::Placeholder(&tail[..digit_end(bytes)]));
        }
        if !grammar.fingerprint_named_parameters.contains(&first)
            || (first == b':' && self.text[..self.offset].ends_with(':'))
        {
            return None;
        }
        let name = tail.get(1..)?;
        if !name.starts_with(|c: char| c.is_alphabetic() || c == '_') {
            return None;
        }
        let remaining = name.trim_start_matches(|c: char| c.is_alphanumeric() || c == '_');
        Some(RawSpan::Placeholder(&tail[..tail.len() - remaining.len()]))
    }

    fn archive_marker(&self) -> Option<RawSpan<'a>> {
        let tail = self.tail();
        if self.options.grammar.dollar_quote != DollarQuote::Disabled
            && tail.starts_with('$')
            && tail.as_bytes().get(1).is_some_and(u8::is_ascii_digit)
        {
            return Some(self.dollar_number());
        }
        if !tail.starts_with(['@', ':'])
            || !tail[1..].starts_with(|c: char| c.is_alphanumeric() || matches!(c, '_' | '@'))
        {
            return None;
        }
        let start = 1 + usize::from(tail.as_bytes().get(1) == Some(&b'@'));
        Some(RawSpan::Marker(&tail[..self.word_end(start, true)]))
    }

    fn strict_marker(&self) -> Option<RawSpan<'a>> {
        let tail = self.tail();
        let bytes = tail.as_bytes();
        let next = bytes.get(1);
        match bytes[0] {
            b':' if matches!(next, Some(b':' | b'=')) => Some(RawSpan::Punct(&tail[..2])),
            b'?' if next.is_some_and(u8::is_ascii_digit) => Some(self.sigil_number(1)),
            b'?' => Some(RawSpan::Marker(&tail[..1])),
            b'$' if looks_like_dollar_quote_opener(bytes) => Some(RawSpan::OpaqueText(tail)),
            b'$' if next.is_some_and(u8::is_ascii_digit) => Some(self.dollar_number()),
            b'$' if next.is_some_and(name_start) => Some(self.sigil_number(1)),
            b'@' => {
                let width = bytes.iter().take_while(|byte| **byte == b'@').count();
                if width >= 3 {
                    return Some(self.sigil_number(width));
                }
                self.named_marker(width, "@name")
            }
            b':' => self.named_marker(1, ":name"),
            _ => None,
        }
    }

    fn named_marker(&self, prefix: usize, declaration: &str) -> Option<RawSpan<'a>> {
        let tail = self.tail();
        let after = tail.as_bytes().get(prefix)?;
        let attached = sigil_attached_to_prev(self.text, self.offset);
        if name_start(after) {
            if !attached && self.options.grammar.redact_parameter_markers.contains(&declaration) {
                let length =
                    tail.as_bytes()[prefix..].iter().take_while(|b| b.is_ascii_alphanumeric() || **b == b'_').count();
                return Some(RawSpan::Marker(&tail[..prefix + length]));
            }
            return Some(self.sigil_number(prefix));
        }
        if after.is_ascii_digit() && (tail.starts_with('@') || !attached) {
            return Some(self.sigil_number(prefix));
        }
        None
    }

    fn sigil_number(&self, prefix: usize) -> RawSpan<'a> {
        let tail = self.tail();
        RawSpan::Number(&tail[..sigil_value_run_end(tail.as_bytes(), prefix)])
    }

    /// Both modes exclude dollar amounts and out-of-range parameter indices. A strict reading
    /// also requires an isolated marker declared by this grammar.
    fn dollar_number(&self) -> RawSpan<'a> {
        let tail = self.tail();
        let bytes = tail.as_bytes();
        let end = digit_end(bytes);
        let digits = &tail[1..end];
        let allowed = !self.options.strict_redaction
            || (self.options.grammar.redact_parameter_markers.contains(&"$N")
                && !sigil_attached_to_prev(self.text, self.offset)
                && !bytes.get(end).is_some_and(name_start));
        if allowed
            && !digits.starts_with('0')
            && digits.parse::<u32>().is_ok_and(|index| (1..=MAX_DOLLAR_PARAM_INDEX).contains(&index))
            && !fraction(bytes, end)
            && !thousands_group(bytes, end)
        {
            return RawSpan::Marker(&tail[..end]);
        }
        if self.options.strict_redaction {
            return self.sigil_number(1);
        }
        RawSpan::Number(&tail[..dollar_amount_end(bytes, end)])
    }
}

fn name_start(byte: &u8) -> bool {
    byte.is_ascii_alphabetic() || *byte == b'_'
}

/// Skip the sigil, then any decimal digits.
fn digit_end(bytes: &[u8]) -> usize {
    1 + bytes[1..].iter().take_while(|byte| byte.is_ascii_digit()).count()
}

fn fraction(bytes: &[u8], offset: usize) -> bool {
    bytes.get(offset) == Some(&b'.') && bytes.get(offset + 1).is_some_and(u8::is_ascii_digit)
}

fn thousands_group(bytes: &[u8], offset: usize) -> bool {
    bytes.get(offset) == Some(&b',')
        && bytes.get(offset + 1..offset + 4).is_some_and(|group| group.iter().all(u8::is_ascii_digit))
        && !bytes.get(offset + 4).is_some_and(u8::is_ascii_digit)
}

fn dollar_amount_end(bytes: &[u8], mut offset: usize) -> usize {
    if !thousands_group(bytes, offset) {
        return number_end_bytes(bytes, 1);
    }
    while thousands_group(bytes, offset) {
        offset += 4;
    }
    if fraction(bytes, offset) { number_end_bytes(bytes, offset) } else { offset }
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

/// True when `bytes` begins with `$$` or `$<tag-bytes>$` (ASCII word chars or UTF-8 non-ASCII bytes),
/// i.e. a dollar-quote opener on an engine that did not accept it as a dollar-quoted string literal.
fn looks_like_dollar_quote_opener(bytes: &[u8]) -> bool {
    debug_assert_eq!(bytes.first(), Some(&b'$'));
    let mut j = 1;
    while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_' || bytes[j] >= 0x80) {
        j += 1;
    }
    bytes.get(j) == Some(&b'$')
}
