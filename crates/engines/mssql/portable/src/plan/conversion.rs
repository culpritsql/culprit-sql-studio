/// Each CONVERT_IMPLICIT operand in a predicate as written: `[db].[s].[t].[c]`, `[@1]`, `N'x'`, `[Expr1004]`.
pub fn convert_operands(text: &str) -> Vec<&str> {
    convert_calls(text).into_iter().map(|(_, operand)| operand).collect()
}

/// Each CONVERT_IMPLICIT as (the type it converts to, its operand): `nvarchar(64)`, `[db].[s].[t].[c]`.
pub fn convert_calls(text: &str) -> Vec<(&str, &str)> {
    const CALL: &str = "CONVERT_IMPLICIT(";
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(i) = rest.find(CALL) {
        let after = &rest[i + CALL.len()..];
        // The target type comes first and may have its own parentheses: nvarchar(200).
        let mut depth = 0i32;
        let start = after.char_indices().find_map(|(j, ch)| {
            match ch {
                '(' => depth += 1,
                ')' => depth -= 1,
                ',' if depth == 0 => return Some(j + 1),
                _ => {}
            }
            None
        });
        if let Some(start) = start {
            let operand = &after[start..];
            let (mut depth, mut bracket, mut quote) = (0i32, false, false);
            let mut end = None;
            for (j, ch) in operand.char_indices() {
                match ch {
                    '[' if !quote => bracket = true,
                    ']' if !quote => bracket = false,
                    '\'' if !bracket => quote = !quote,
                    '(' if !bracket && !quote => depth += 1,
                    ')' if !bracket && !quote => {
                        if depth == 0 {
                            end = Some(j);
                            break;
                        }
                        depth -= 1;
                    }
                    ',' if depth == 0 && !bracket && !quote => {
                        end = Some(j);
                        break;
                    }
                    _ => {}
                }
            }
            // An incomplete saved expression is not a column name. Older parsers shortened predicates in the
            // middle of operands; retain no advice from those fragments when the raw plan is unavailable.
            if let Some(end) = end {
                out.push((after[..start - 1].trim(), operand[..end].trim()));
            }
        }
        rest = after;
    }
    out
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
    convert_operands(text).into_iter().any(is_column_operand)
}
