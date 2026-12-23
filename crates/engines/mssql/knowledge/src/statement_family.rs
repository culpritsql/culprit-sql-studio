//! SQL Server's declaration spelling and database-level parameterization advice.

use culprit_check_kit::{
    Wording,
    workload_family::{FamilyPolicy, SampleSplit},
};

pub const POLICY: FamilyPolicy =
    FamilyPolicy { sample_split: |text| Some(sample_split(text)), statement_body, parameterize_database };

pub fn sample_split(text: &str) -> SampleSplit {
    match split_declaration(text) {
        (Some(declaration), body) if !auto_parameterized(declaration) && !has_literals(body) => {
            SampleSplit::Declarations(vec![declaration.trim().to_owned()])
        }
        _ => SampleSplit::Unknown,
    }
}

pub fn parameterize_database(wording: &Wording<'_>) -> Option<culprit_model::SuggestedSql> {
    use culprit_model::{AdviceSql, SuggestedSql};
    use culprit_mssql_portable::advice_fragments as frag;

    (wording.server().engine == culprit_mssql_portable::ID).then(|| {
        let mut sql = crate::config_check::alter_database(&wording.server().database);
        sql.fragment(frag::FORCE_PARAMETERIZATION);
        SuggestedSql::advice(AdviceSql::from_fragment(frag::PARAMETERIZATION_GUIDANCE).concat(sql.build()))
    })
}

/// `(@p0 nvarchar(7),@p1 int)SELECT …` as (declaration, statement), the way Query Store keeps a parameterized text.
fn split_declaration(text: &str) -> (Option<&str>, &str) {
    let trimmed = text.trim_start();
    if !trimmed.starts_with('(') || !trimmed[1..].trim_start().starts_with('@') {
        return (None, text);
    }
    let mut depth = 0usize;
    for (i, c) in trimmed.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return (Some(&trimmed[1..i]), trimmed[i + 1..].trim_start());
                }
            }
            _ => {}
        }
    }
    (None, text)
}

pub fn statement_body(text: &str) -> &str {
    split_declaration(text).1
}

/// SQL Server's own parameterization names parameters by number (`@1`, `@2`): the application sent literals.
fn auto_parameterized(declaration: &str) -> bool {
    declaration
        .split(',')
        .any(|d| d.trim().strip_prefix('@').is_some_and(|n| n.starts_with(|c: char| c.is_ascii_digit())))
}

/// A string or number literal in a statement (outside names, parameters and `TOP (n)`).
fn has_literals(body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    let chars: Vec<char> = lower.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '\'' {
            return true;
        }
        if c == '[' {
            while i < chars.len() && chars[i] != ']' {
                i += 1;
            }
        } else if c.is_ascii_digit() {
            let prev = i.checked_sub(1).map(|p| chars[p]);
            let in_name = prev.is_some_and(|p| p.is_ascii_alphanumeric() || matches!(p, '_' | '@' | '#' | '$'));
            let before: String = chars[..i].iter().collect();
            let top = before.trim_end().trim_end_matches('(').trim_end().ends_with("top");
            if !in_name && !top {
                return true;
            }
            while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '.') {
                i += 1;
            }
            continue;
        }
        i += 1;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::sample_split;
    use culprit_check_kit::workload_family::SampleSplit;

    #[test]
    fn only_a_statement_without_values_shows_the_types_its_application_declared() {
        let declared = |body: &str| matches!(sample_split(&format!("(@p0 int){body}")), SampleSplit::Declarations(_));
        assert!(declared("SELECT total FROM orders2 WHERE id = @p0"), "a digit in a name");
        assert!(declared("SELECT TOP (10) total FROM orders WHERE id = @p0"));
        assert!(!declared("SELECT total FROM orders WHERE id = @p0 AND kind = 5"));
        assert!(!declared("SELECT total FROM orders WHERE id = @p0 AND kind = 'open'"));
    }
}
