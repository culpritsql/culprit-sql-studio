//! Native calls in Showplan scalar expressions.

use culprit_model::{
    dialect::lexical::skip_quoted_bytes,
    plan::{ConversionCall, ConversionUse},
};

/// Each CONVERT_IMPLICIT operand in encounter order.
pub fn convert_operands(text: &str) -> Vec<&str> {
    implicit_conversions(text).into_iter().map(|call| call.operand).collect()
}

pub fn convert_calls(text: &str) -> Vec<(&str, &str)> {
    implicit_conversions(text).into_iter().map(|call| (call.target, call.operand)).collect()
}

struct PendingCall {
    depth: usize,
    slot: usize,
    target_start: usize,
    operand_start: Option<usize>,
    operand_end: Option<usize>,
}

impl PendingCall {
    fn separator(&mut self, at: usize) {
        if self.operand_start.is_none() {
            self.operand_start = Some(at + 1);
        } else {
            self.operand_end.get_or_insert(at);
        }
    }

    fn finish<'a>(&self, text: &'a str, end: usize) -> Option<ConversionCall<'a>> {
        let start = self.operand_start?;
        let target = text[self.target_start..start - 1].trim();
        let operand = text[start..self.operand_end.unwrap_or(end)].trim();
        if self.operand_end.is_some_and(|comma| text[comma + 1..end].trim().is_empty()) {
            return None;
        }
        (!target.is_empty() && !operand.is_empty()).then_some(ConversionCall {
            target,
            operand,
            usage: ConversionUse::Embedded,
        })
    }
}

/// Reserve the outer call's position before reading a nested operand. An
/// incomplete call in a shortened saved predicate never becomes evidence.
pub(crate) fn implicit_conversions(text: &str) -> Vec<ConversionCall<'_>> {
    const NAME: &str = "CONVERT_IMPLICIT";
    let bytes = text.as_bytes();
    let mut pending = Vec::new();
    let mut calls = Vec::new();
    let mut depth = 0usize;
    let mut at = 0;
    while let Some(&byte) = bytes.get(at) {
        match byte {
            b'\'' | b'"' | b'[' => {
                let close = if byte == b'[' { b']' } else { byte };
                at = skip_quoted_bytes(bytes, at, close, false);
                continue;
            }
            b'(' => {
                depth += 1;
                if text[..at].ends_with(NAME) {
                    pending.push(PendingCall {
                        depth,
                        slot: calls.len(),
                        target_start: at + 1,
                        operand_start: None,
                        operand_end: None,
                    });
                    calls.push(None);
                }
            }
            b',' | b')' => {
                if let Some(call) = pending.last_mut().filter(|call| call.depth == depth) {
                    if byte == b',' {
                        call.separator(at);
                    } else {
                        calls[call.slot] = call.finish(text, at);
                        pending.pop();
                    }
                }
                if byte == b')' {
                    depth = depth.saturating_sub(1);
                }
            }
            _ => {}
        }
        at += 1;
    }
    let mut calls: Vec<_> = calls.into_iter().flatten().collect();
    if let [call] = calls.as_mut_slice() {
        call.usage = conversion_use(text, call.target, call.operand);
    }
    calls
}

/// The native equality proof needs a single canonical call on one side.
fn conversion_use<'a>(expression: &'a str, target: &str, operand: &str) -> ConversionUse<'a> {
    let canonical = ["CONVERT_IMPLICIT(", target, ",", operand, ",0)"];
    let trim = |value: &'a str| value.trim_matches(|ch: char| ch.is_ascii_whitespace());
    let expression = trim(expression);
    let after = canonical.into_iter().try_fold(expression, |rest, part| rest.strip_prefix(part));
    if after == Some("") {
        return ConversionUse::Standalone;
    }
    let other = after.and_then(|rest| trim(rest).strip_prefix('=')).or_else(|| {
        canonical
            .into_iter()
            .rev()
            .try_fold(expression, |rest, part| rest.strip_suffix(part))
            .and_then(|rest| trim(rest).strip_suffix('='))
    });
    match other.map(trim).filter(|other| !other.is_empty()) {
        Some(counterpart) => ConversionUse::Equality { counterpart },
        None => ConversionUse::Embedded,
    }
}

/// A CONVERT_IMPLICIT operand that is a column, not a parameter (`@1`), variable, literal or a value the optimizer made
/// up (`[Expr1002]`, `[Union1006]`, `[Bmk1000]`: letters then a number, never qualified by a table).
pub fn is_column_operand(op: &str) -> bool {
    let last = op.rsplit('.').next().unwrap_or(op).trim_matches(|c| c == '[' || c == ']' || c == '"');
    let digits = last.trim_start_matches(|c: char| c.is_ascii_alphabetic());
    let computed = !op.contains('.')
        && digits.len() >= 3
        && digits.len() < last.len()
        && digits.chars().all(|c| c.is_ascii_digit());
    !last.is_empty()
        && !op.contains('(')
        && !op.starts_with('\'')
        && !op.starts_with("N'")
        && !last.starts_with('@')
        && !last.starts_with(|c: char| c.is_ascii_digit() || c == '-')
        && !computed
}

/// Whether SQL Server text (a predicate, or a conversion warning's expression) implicitly converts a table's column to
/// compare it with a value of another type: the mismatch that costs an index seek or a good estimate. A conversion the
/// query writes itself (`CONVERT(varchar(36), id)` in a select list) is asked for, and converting a parameter, literal
/// or the optimizer's own value costs nothing: neither is a mismatch. The one rule the plan parser, insights and checks
/// share.
pub fn converts_column(text: &str) -> bool {
    implicit_conversions(text).into_iter().any(|call| is_column_operand(call.operand))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_calls_keep_escaped_names_nested_operands_and_literal_commas_intact() {
        let nested = "CONVERT_IMPLICIT(decimal(12,2),COALESCE(CONVERT_IMPLICIT(int,[t].[x]],y],0),N'a,b'),0)";
        assert_eq!(
            convert_calls(nested),
            [("decimal(12,2)", "COALESCE(CONVERT_IMPLICIT(int,[t].[x]],y],0),N'a,b')"), ("int", "[t].[x]],y]"),]
        );
        assert!(implicit_conversions("N'CONVERT_IMPLICIT(int,[x],0)'").is_empty());
    }

    #[test]
    fn shortened_calls_cannot_supply_a_column_even_after_the_operand_comma() {
        let complete = "CONVERT_IMPLICIT(decimal(12,2),[t].[name],0)";
        for (end, _) in complete.char_indices() {
            let prefix = &complete[..end];
            assert!(implicit_conversions(prefix).is_empty(), "{prefix}");
            assert!(!converts_column(prefix), "{prefix}");
        }
        assert!(implicit_conversions("CONVERT_IMPLICIT(int,[name], )").is_empty());
        assert_eq!(convert_operands(complete), ["[t].[name]"]);
        assert!(converts_column(complete));
    }

    #[test]
    fn canonical_equality_identifies_the_counterpart_in_either_direction() {
        let call = "CONVERT_IMPLICIT(nvarchar(40),[t].[c],0)";
        assert_eq!(implicit_conversions(call)[0].usage, ConversionUse::Standalone);
        for expression in [format!("{call} = [x]"), format!("[x] = {call}")] {
            assert_eq!(implicit_conversions(&expression)[0].usage, ConversionUse::Equality { counterpart: "[x]" });
        }
        assert_eq!(implicit_conversions(&format!("{call} > [x]"))[0].usage, ConversionUse::Embedded);
    }
}
