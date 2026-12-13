//! Consume only a closed no-operand locking-hint clause. Hints are syntax, never acquired lock/row evidence.
use super::{MssqlRelationName, Token, word};
use culprit_model::sql::lexer::literal_fragments_for_grammar;
use std::{collections::BTreeSet, ops::Range};

const MAX_LOCKING_HINTS: usize = 4;
const HELD: &[&str] = &["UPDLOCK", "XLOCK", "HOLDLOCK", "REPEATABLEREAD", "SERIALIZABLE"];
const OTHER: &[&str] = &["READCOMMITTEDLOCK", "ROWLOCK", "NOWAIT"];

#[derive(Default)]
pub(super) struct TableHints {
    pub ranges: Vec<Range<usize>>,
    pub retained: Vec<MssqlRelationName>,
}

impl TableHints {
    pub(super) fn read(
        &mut self,
        text: &str,
        tokens: &[Token<'_>],
        at: &mut usize,
        name: &MssqlRelationName,
    ) -> Option<()> {
        let start = *at;
        let Token::Word(first) = tokens.get(start)? else { return None };
        if !word(tokens.get(start), "WITH") || tokens.get(start + 1) != Some(&Token::Punct('(')) {
            return None;
        }
        *at += 2;
        let mut seen = BTreeSet::new();
        loop {
            let Token::Word(hint) = tokens.get(*at)? else { return None };
            let canonical = HELD.iter().chain(OTHER).find(|name| hint.eq_ignore_ascii_case(name))?;
            if !seen.insert(*canonical) || seen.len() > MAX_LOCKING_HINTS {
                return None;
            }
            *at += 1;
            match tokens.get(*at)? {
                Token::Punct(')') => {
                    *at += 1;
                    break;
                }
                Token::Punct(',') => *at += 1,
                _ => return None,
            }
        }
        let isolation_hints = ["READCOMMITTEDLOCK", "HOLDLOCK", "REPEATABLEREAD", "SERIALIZABLE"];
        if isolation_hints.iter().filter(|hint| seen.contains(**hint)).count() > 1
            || seen.contains("READCOMMITTEDLOCK") && seen.contains("ROWLOCK")
            || seen.contains("UPDLOCK") && seen.contains("XLOCK")
        {
            return None;
        }
        let from = (first.as_ptr() as usize).checked_sub(text.as_ptr() as usize)?;
        let until = tokens[*at..]
            .iter()
            .find_map(|token| match token {
                Token::Word(word) | Token::Quoted(word, _) => {
                    (word.as_ptr() as usize).checked_sub(text.as_ptr() as usize)
                }
                Token::Semicolon(offset) => Some(*offset),
                Token::Punct(_) | Token::OpaqueIdentifier(_) => None,
            })
            .unwrap_or(text.len());
        if !literal_fragments_for_grammar(text.get(from..until)?, crate::filter_grammar())?.is_empty() {
            return None;
        }
        self.ranges.push(start..*at);
        if HELD.iter().any(|hint| seen.contains(*hint)) {
            self.retained.push(name.clone());
        }
        Some(())
    }
}
