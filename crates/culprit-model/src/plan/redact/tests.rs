use super::*;
use crate::{
    advice_sql::tests::test_grammar,
    dialect::{Backslash, DoubleQuote, SqlMode},
};

/// A text plan goes into a report line by line. After the name of a table a line can have a value, and nobody may see that
/// one. If the name isn't recognized, the whole line is hidden.
#[test]
fn a_line_shows_the_name_of_its_table_only_if_nothing_else_is_stuck_to_it() {
    let grammar = GrammarProfile {
        accept_bracket_identifiers: true,
        modes: &[
            SqlMode { backslash: Backslash::Literal, double_quote: DoubleQuote::Identifier },
            SqlMode { backslash: Backslash::Literal, double_quote: DoubleQuote::String },
        ],
        ..test_grammar()
    };
    let longest = "a".repeat(MAX_IDENTIFIER_COMPONENT_BYTES);
    let too_long = format!("{longest}a");
    for (line, most_parts, name) in [
        ("orders", 1, Some("orders")),
        ("shop.orders o", 2, Some("shop.orders")),
        ("shop.[new orders](amount)", 2, Some("shop.[new orders]")),
        // Between these quotes this grammar can have a value.
        ("shop.\"new orders\"", 2, None),
        ("shop.2026orders", 2, Some("shop.2026orders")),
        (&longest, 1, Some(longest.as_str())),
        (&too_long, 1, None),
        ("shop.orders", 1, None),
        ("shop. orders", 2, None),
        ("shop.", 2, None),
        ("orders'4711'", 1, None),
    ] {
        let found = take_scanner_identifier_prefix(line, &grammar, most_parts);
        assert_eq!(found.map(|(name, _)| name), name, "{line}");
    }
}

/// The sender of a statement chooses what its parameters are called, and `dbo.@limit` is the name of nothing.
#[test]
fn a_parameter_is_a_name_only_where_one_can_stand_and_only_by_itself() {
    let grammar = GrammarProfile { redact_parameter_markers: &["@name"], ..test_grammar() };
    let is_name = |text: &str, allow_marker: bool| is_scanner_identifier(text, &grammar, 4, allow_marker);
    assert!(is_name("@limit", true) && !is_name("@limit", false));
    assert!(is_name("dbo.orders", true) && !is_name("dbo.@limit", true));
}
