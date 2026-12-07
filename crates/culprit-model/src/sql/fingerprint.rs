//! Statement fingerprints: a statement with its literal values taken out, so runs of the same statement with different
//! values group together, including statements captured from native and application logs.
//!
//! Lexical scanning is shared with [`crate::sql::scanner`] so quoting, comments, dollar-quoted strings, and dialect
//! escapes agree across statement safety, redaction, and fingerprinting.

use crate::sql::scanner::{RawSpan, ScanOptions, scan_spans};

/// A statement's fingerprint (canonical tokens, for grouping and matching) and its display text (the statement as
/// written, with every literal replaced by `?`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fingerprint {
    pub key: String,
    pub display: String,
}

pub fn fingerprint_for_grammar(sql: &str, grammar: &crate::dialect::GrammarProfile) -> Fingerprint {
    let mut tokens: Vec<String> = Vec::new();
    let mut display = String::with_capacity(sql.len());
    let space = |display: &mut String| {
        if !display.is_empty() && !display.ends_with(' ') {
            display.push(' ');
        }
    };
    let value = |tokens: &mut Vec<String>, display: &mut String| {
        tokens.push("?".into());
        display.push('?');
    };

    scan_spans(sql, ScanOptions::for_fingerprint(grammar), |span| {
        match span {
            RawSpan::Whitespace(_) => space(&mut display),
            RawSpan::LineComment { .. } | RawSpan::BlockComment { .. } | RawSpan::Semicolon => {}
            RawSpan::OpaqueText(_)
            | RawSpan::StringLiteral { .. }
            | RawSpan::DollarString { .. }
            | RawSpan::Placeholder(_)
            | RawSpan::Marker(_)
            | RawSpan::Guid(_) => {
                value(&mut tokens, &mut display);
            }
            RawSpan::QuotedIdentifier { open, close, body, .. } => {
                tokens.push(body.to_lowercase());
                display.push(open);
                display.push_str(body);
                display.push(close);
            }
            RawSpan::Number(_) => {
                // `= -1` is one value, as `= 1` is: a sign right after an operator, a parenthesis, a comma, a keyword or
                // the start is the number's own. MySQL keeps it a token of its own, so a logged statement still matches
                // the digest it is compared with token for token.
                if grammar.fingerprint_fold_unary_sign && unary_sign(&tokens) {
                    tokens.pop();
                    let kept = display.trim_end().len();
                    display.truncate(kept);
                    display.pop();
                }
                value(&mut tokens, &mut display);
            }
            RawSpan::Word(word) => {
                let lower = word.to_lowercase();
                let canonical = match lower.as_str() {
                    "true" | "false" => "?".to_string(),
                    "character" => "char".to_string(),
                    // The MySQL digest names interval units by their internal names (SQL_TSI_DAY).
                    _ => {
                        if let Some(prefix) = grammar.fingerprint_interval_unit_prefix
                            && lower.starts_with(prefix)
                        {
                            lower.trim_start_matches(prefix).to_string()
                        } else {
                            lower
                        }
                    }
                };
                if canonical == "?" {
                    display.push('?');
                } else {
                    display.push_str(word);
                }
                tokens.push(canonical);
            }
            RawSpan::Punct(op) => {
                tokens.push(if op == "<>" { "!=".into() } else { op.to_string() });
                display.push_str(op);
            }
        }
        true
    });

    Fingerprint { key: collapse(tokens).join(" "), display: display.trim().to_string() }
}

/// Whether the last token is a `-` or `+` that signs the number after it rather than subtracting it: nothing that
/// could be a value (a name, a literal, a closing parenthesis) comes before it.
fn unary_sign(tokens: &[String]) -> bool {
    let [.., before, sign] = tokens else {
        return matches!(tokens, [s] if s == "-" || s == "+");
    };
    if sign != "-" && sign != "+" {
        return false;
    }
    const KEYWORDS: &[&str] = &[
        "select", "where", "and", "or", "not", "when", "then", "else", "case", "values", "in", "between", "by",
        "return", "returns", "limit", "offset", "top", "set", "on", "having", "like", "is", "as",
    ];
    let value_like = |t: &str| {
        t == "?"
            || t == ")"
            || t == "]"
            || t.chars().next().is_some_and(|c| c.is_alphanumeric() || "_\"`@#$:".contains(c))
    };
    KEYWORDS.contains(&before.as_str()) || !value_like(before)
}

/// Lists of values become `...` whatever their length (`IN (1, 2, 3)`, `IN (...)`, `?, ...`), and the MySQL digest's
/// `(unknown)` placeholder is a value.
fn collapse(tokens: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::with_capacity(tokens.len());
    let mut i = 0;
    while i < tokens.len() {
        if tokens[i] == "("
            && tokens.get(i + 1).is_some_and(|t| t == "unknown")
            && tokens.get(i + 2).is_some_and(|t| t == ")")
        {
            out.push("?".into());
            i += 3;
            continue;
        }
        if tokens[i] == "?" || tokens[i] == "..." {
            let mut j = i + 1;
            let mut values = 1;
            while j + 1 < tokens.len() && tokens[j] == "," && (tokens[j + 1] == "?" || tokens[j + 1] == "...") {
                values += 1;
                j += 2;
            }
            if values > 1 || tokens[i] == "..." {
                out.push("...".into());
            } else {
                out.push("?".into());
            }
            i = j;
            continue;
        }
        out.push(tokens[i].clone());
        i += 1;
    }
    out
}

/// A short stable id for a fingerprint (FNV-1a, 64 bits, hex).
pub fn id(key: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in key.bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    format!("{hash:016x}")
}
