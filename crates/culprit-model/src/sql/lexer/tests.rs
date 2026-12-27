//! What the lexer reads as one word.

use super::{Token, lex_for_grammar};
use crate::advice_sql::tests::test_grammar;
use crate::dialect::{GrammarProfile, IdentifierChars, RegularIdentifier};

fn read<'a>(text: &'a str, grammar: &GrammarProfile) -> Vec<Token<'a>> {
    lex_for_grammar(text, grammar, grammar.modes[0]).unwrap()
}

#[test]
fn a_hash_and_the_word_behind_it_are_one_name_only_where_a_name_can_begin_so() {
    let start = IdentifierChars { letters: true, digits: false, extra: b"_@#" };
    let regular_identifier = RegularIdentifier { start, rest: start };
    let hashes = GrammarProfile { regular_identifier, statement_word_extra_continue: b"@#", ..test_grammar() };
    for name in ["#open", "##open", "#_open", "@open"] {
        assert_eq!(read(name, &hashes), [Token::Word(name)]);
        let text = format!("FROM {name} o");
        assert_eq!(read(&text, &hashes), [Token::Word("FROM"), Token::Word(name), Token::Word("o")]);
    }
    assert_eq!(read("# open", &hashes), [Token::Punct('#'), Token::Word("open")]);
    assert_eq!(read("#4", &hashes)[0], Token::Punct('#'), "a number is a value");

    let starts_only = GrammarProfile { regular_identifier, ..test_grammar() };
    for grammar in [&test_grammar(), &starts_only] {
        assert_eq!(read("#open", grammar), [Token::Punct('#'), Token::Word("open")]);
        assert_eq!(read("@open", grammar), [Token::Punct('@'), Token::Word("open")]);
    }
}
