use crate::dialect::GrammarProfile;

use super::scanner::{RawSpan, ScanOptions, has_apparent_inner_block_opener, scan_spans};

/// Compare native predicates by spelling. Unsupported or ambiguous token forms require exact text.
pub fn same_predicate(grammar: &GrammarProfile, a: &str, b: &str) -> bool {
    a == b
        || tokens(grammar, a)
            .zip(tokens(grammar, b))
            .is_some_and(|(a, b)| a.len() == b.len() && (0..a.len()).all(|i| same_token(grammar, &a, &b, i)))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Token<'a> {
    Word(&'a str),
    Quoted(&'a str),
    Number(&'a str),
    Operator(&'a str),
    Delimiter(&'a str),
}

impl Token<'_> {
    fn atom(self) -> bool {
        matches!(self, Self::Word(_) | Self::Quoted(_) | Self::Number(_))
    }
}

fn same_token(grammar: &GrammarProfile, a: &[Token<'_>], b: &[Token<'_>], i: usize) -> bool {
    if a[i] == b[i] {
        return true;
    }
    let (Token::Word(left), Token::Word(right)) = (a[i], b[i]) else { return false };
    left.eq_ignore_ascii_case(right)
        && [a, b].into_iter().all(|tokens| {
            let before = &tokens[..i];
            let after = &tokens[i + 1..];
            let qualified =
                before.last() == Some(&Token::Delimiter(".")) || after.first() == Some(&Token::Delimiter("."));
            grammar.folds_bare_predicate_identifiers(qualified)
                || !qualified && predicate_keyword(grammar, left, before, after)
        })
}

fn predicate_keyword(grammar: &GrammarProfile, word: &str, before: &[Token<'_>], after: &[Token<'_>]) -> bool {
    let word = word.to_ascii_lowercase();
    if !grammar.bare_predicate_keywords.is_empty() {
        return grammar.bare_predicate_keywords.contains(&word.as_str());
    }
    // ClickHouse keywords are contextual. Recognize standard predicate operators in their operator positions;
    // a bare word such as `and` in an operand position can still be a case-sensitive column or function.
    let is_word = |token: Option<&Token<'_>>, keyword: &str| matches!(token, Some(Token::Word(raw)) if raw.eq_ignore_ascii_case(keyword));
    let operand = |token: &Token<'_>| match token {
        Token::Word(raw) => !matches!(
            raw.to_ascii_lowercase().as_str(),
            "and"
                | "or"
                | "is"
                | "not"
                | "between"
                | "in"
                | "like"
                | "as"
                | "case"
                | "when"
                | "then"
                | "else"
                | "from"
                | "select"
        ),
        Token::Quoted(_) | Token::Number(_) => true,
        _ => false,
    };
    let left_operand =
        |left: &[Token<'_>]| left.last().is_some_and(|token| operand(token) || *token == Token::Delimiter(")"));
    let right_operand = after.first().is_some_and(|token| operand(token) || *token == Token::Delimiter("("));
    let has_is = |left: &[Token<'_>]| {
        left.split_last().is_some_and(|(last, rest)| is_word(Some(last), "is") && left_operand(rest))
    };
    let is_test = |token| ["null", "true", "false", "unknown"].iter().any(|value| is_word(token, value));
    match word.as_str() {
        "and" | "or" | "in" | "like" | "between" => {
            right_operand
                && (left_operand(before)
                    || before.split_last().is_some_and(|(last, rest)| {
                        matches!(word.as_str(), "in" | "like" | "between")
                            && is_word(Some(last), "not")
                            && left_operand(rest)
                    }))
        }
        "is" => {
            left_operand(before) && (is_test(after.first()) || is_word(after.first(), "not") && is_test(after.get(1)))
        }
        "not" => {
            has_is(before) && is_test(after.first())
                || left_operand(before) && ["in", "like", "between"].iter().any(|op| is_word(after.first(), op))
                || (before.is_empty() || before.last() == Some(&Token::Delimiter("(")))
                    && after.first().is_some_and(operand)
        }
        "null" | "true" | "false" | "unknown" => {
            has_is(before) || before.split_last().is_some_and(|(last, rest)| is_word(Some(last), "not") && has_is(rest))
        }
        _ => false,
    }
}

fn tokens<'a>(grammar: &GrammarProfile, text: &'a str) -> Option<Vec<Token<'a>>> {
    let mut tokens = Vec::new();
    let mut separated = true;
    let mut valid = true;
    let line_endings_agree = !text.match_indices('\r').any(|(i, _)| !text[i + 1..].starts_with('\n'));
    scan_spans(text, ScanOptions::for_fingerprint(grammar), |span| {
        let token = match span {
            RawSpan::Whitespace(raw) if raw.is_ascii() => {
                separated = true;
                return true;
            }
            // Some dialects end line comments on LF only. Keep ambiguous CR endings out of normalization.
            RawSpan::LineComment { raw, .. } if raw.is_ascii() && line_endings_agree => {
                separated = true;
                return true;
            }
            RawSpan::BlockComment { raw, body, closed: true }
                if !has_apparent_inner_block_opener(raw)
                    && !body.starts_with(['!', '+'])
                    && !body.starts_with("M!")
                    && !body.starts_with("m!") =>
            {
                separated = true;
                return true;
            }
            RawSpan::Word(raw) if raw.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') => Token::Word(raw),
            RawSpan::StringLiteral { raw, closed: true, .. }
            | RawSpan::DollarString { raw, closed: true }
            | RawSpan::QuotedIdentifier { raw, closed: true, .. }
                if !raw.contains('\\') =>
            {
                Token::Quoted(raw)
            }
            RawSpan::Number(raw) => Token::Number(raw),
            RawSpan::Punct(raw @ ("(" | ")" | "," | ".")) => Token::Delimiter(raw),
            RawSpan::Punct(
                raw @ ("=" | "<" | ">" | "<=" | ">=" | "<>" | "!=" | "||" | "+" | "-" | "*" | "/" | "%" | "::"),
            ) => Token::Operator(raw),
            _ => {
                valid = false;
                return false;
            }
        };
        // A dialect can combine adjacent operator symbols, and some modes concatenate adjacent quoted strings
        // across a newline. Require exact text for these forms and for atom boundaries the scanner cannot certify.
        if tokens.last().is_some_and(|previous: &Token<'_>| {
            !separated && previous.atom() && token.atom()
                || matches!(
                    (previous, token),
                    (Token::Operator(_), Token::Operator(_)) | (Token::Quoted(_), Token::Quoted(_))
                )
        }) {
            valid = false;
            return false;
        }
        tokens.push(token);
        separated = false;
        true
    });
    if !valid {
        return None;
    }
    strip_outer_pairs(&mut tokens)?;
    Some(tokens)
}

fn strip_outer_pairs(tokens: &mut Vec<Token<'_>>) -> Option<()> {
    let mut opens = Vec::new();
    let mut closing = vec![None; tokens.len()];
    for (i, token) in tokens.iter().enumerate() {
        match token {
            Token::Delimiter("(") => opens.push(i),
            Token::Delimiter(")") => closing[opens.pop()?] = Some(i),
            _ => {}
        }
    }
    if !opens.is_empty() {
        return None;
    }
    let (mut first, mut end) = (0, tokens.len());
    while first < end && closing[first] == Some(end - 1) {
        first += 1;
        end -= 1;
    }
    tokens.truncate(end);
    tokens.drain(..first);
    (!tokens.is_empty()).then_some(())
}

#[cfg(test)]
mod tests {
    use super::{
        GrammarProfile, RawSpan, ScanOptions, Token, has_apparent_inner_block_opener, predicate_keyword,
        same_predicate, same_token, scan_spans, strip_outer_pairs, tokens,
    };

    #[test]
    fn identifier_case_follows_syntax_and_keywords_still_fold() {
        let roster = culprit_portable_roster::builtin_roster();
        let clickhouse_grammar = crate::test_support::engine(&roster, &crate::engine_ids::CLICKHOUSE).grammar();
        for (engine, same_identifier) in [
            (crate::engine_ids::POSTGRES, true),
            (crate::engine_ids::SQLITE, true),
            (crate::engine_ids::MYSQL, true),
            (crate::engine_ids::MSSQL, false),
            (crate::engine_ids::CLICKHOUSE, false),
        ] {
            assert_eq!(
                same_predicate(
                    crate::test_support::engine(&roster, &engine).grammar(),
                    "Tag IS NOT NULL",
                    "tag is not null"
                ),
                same_identifier,
                "{engine:?}"
            );
            assert!(same_predicate(
                crate::test_support::engine(&roster, &engine).grammar(),
                "Tag > 1 AND Enabled IS NOT NULL",
                "Tag > 1 and Enabled is not null"
            ));
        }
        assert!(!same_predicate(
            crate::test_support::engine(&roster, &crate::engine_ids::MSSQL).grammar(),
            "Tag = 1 AND [Enabled] = 1",
            "tag = 1 AND [Enabled] = 1"
        ));
        assert!(same_predicate(
            crate::test_support::engine(&roster, &crate::engine_ids::SQLITE).grammar(),
            "amount IS NOT NULL",
            "AMOUNT is not null"
        ));
        assert!(!same_predicate(
            crate::test_support::engine(&roster, &crate::engine_ids::MYSQL).grammar(),
            "Orders.Tag = 1",
            "orders.Tag = 1"
        ));
        assert!(!same_predicate(clickhouse_grammar, "tag = AND", "tag = and"));
        assert!(!same_predicate(clickhouse_grammar, "tag = and(1, 0)", "tag = AND(1, 0)"));
    }

    #[test]
    fn spelling_changes_keep_literals_and_inner_grouping_exact() {
        let roster = culprit_portable_roster::builtin_roster();
        let sqlite_grammar = crate::test_support::engine(&roster, &crate::engine_ids::SQLITE).grammar();
        assert!(same_predicate(sqlite_grammar, "amount>1", " (( AMOUNT /* note */ > -- note\n 1 )) "));
        assert!(same_predicate(
            crate::test_support::engine(&roster, &crate::engine_ids::MSSQL).grammar(),
            "[Tag] = N'A'",
            "(([Tag]=N'A'))"
        ));
        assert!(!same_predicate(sqlite_grammar, "\"Tag\" = 'A'", "\"tag\" = 'A'"));
        assert!(!same_predicate(sqlite_grammar, "a AND b", "(a) AND b"));
    }

    #[test]
    fn ambiguous_boundaries_and_comments_require_exact_text() {
        let roster = culprit_portable_roster::builtin_roster();
        for (engine, a, b) in [
            (crate::engine_ids::POSTGRES, "tag = 'a'\n'b'", "tag = 'a' 'b'"),
            (crate::engine_ids::POSTGRES, "a * -b", "a *- b"),
            (crate::engine_ids::POSTGRES, "tag = e'a\\nb'", "tag=e 'a\\nb'"),
            (crate::engine_ids::SQLITE, "amount > 1 /* nested /* comment */ + 1 */", "amount > 1"),
            (crate::engine_ids::SQLITE, "amount > 1 -- note\rAND b", "amount > 1 AND b"),
            (crate::engine_ids::MYSQL, "a > 1 /*! AND b */", "a > 1"),
            (crate::engine_ids::MYSQL, "a > 1 /*m! AND b */", "a > 1"),
        ] {
            assert!(!same_predicate(crate::test_support::engine(&roster, &engine).grammar(), a, b), "{a:?} and {b:?}");
        }
    }
}
