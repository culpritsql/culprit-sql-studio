//! Rule P4 failing-first corpus: ambiguous spans withhold the entire remainder from the opener.

use super::{all_engines, assert_prose_clean, grammar_of};
use crate::redact::{ProseSource, redact_prose_for_grammar};

#[test]
fn p4_ambiguous_spans_withhold_the_rest_of_the_text_from_the_opener() {
    for engine in all_engines() {
        for (input, canary) in [
            // Round 38 #1 & Round 39 P-3: unbalanced inner delimiter inside closed fence or quote.
            ("Check ``SELECT `a`` WHERE ssn = 987654321 AND tok = 'SECRET_CANARY' ` `` done", "SECRET_CANARY"),
            ("Check ``SELECT `a`` WHERE ssn = 987654321 AND tok = 'SECRET_CANARY' ` `` done", "987654321"),
            ("Error in `SELECT 'a` SECRET_CANARY '`", "SECRET_CANARY"),
            (r#"Error in 'he said "foo' SECRET_CANARY ""#, "SECRET_CANARY"),
            // Round 38 #1: unclosed backtick span with apostrophe.
            ("Error in `SELECT a FROM t (it's value is 'SECRET_CANARY')", "SECRET_CANARY"),
            // Round 38 #2: contraction-shaped quote inside open single-quoted span.
            ("Error: 'it's SECRET_CANARY'", "SECRET_CANARY"),
            // Round 39 P-2: plural possessive `<word>'<space>` and multiline quote span.
            ("The tables' filter is 'SECRET_CANARY'", "SECRET_CANARY"),
            ("Line 1: 'unclosed\nLine 2: 'SECRET_CANARY'", "SECRET_CANARY"),
            // Round 39 P-4: odd backslash run directly before closing quote.
            (r"Error: 'C:\' and 'SECRET_CANARY'", "SECRET_CANARY"),
            (r"Error: 'a\'b' and 'SECRET_CANARY'", "SECRET_CANARY"),
            (r#"Error: "a\"b" and "SECRET_CANARY""#, "SECRET_CANARY"),
            // Unclosed spans of each delimiter kind.
            ("Error near 'unclosed SECRET_CANARY", "SECRET_CANARY"),
            (r#"Error near "unclosed SECRET_CANARY"#, "SECRET_CANARY"),
            ("Error near [unclosed SECRET_CANARY", "SECRET_CANARY"),
            ("Error near $$unclosed SECRET_CANARY", "SECRET_CANARY"),
            ("Error near \u{2018}unclosed SECRET_CANARY", "SECRET_CANARY"),
            ("Error near \u{201c}unclosed SECRET_CANARY", "SECRET_CANARY"),
        ] {
            let out = assert_prose_clean(&engine, ProseSource::Product, input, &[canary]);
            assert!(out.contains('…'), "{engine:?} expected withholding ellipsis in {out:?} (from {input:?})");
        }
    }
}

#[test]
fn p4_round43b_c1_any_inner_delimiter_or_backslash_withholds_from_opener() {
    // 5 exact R43b-C1 repros + contraction inside double quotes.
    let exact_repros: &[(&str, &[&str], &str)] = &[
        ("[outer [inner] SECRET_VALUE]", &["SECRET_VALUE", "inner", "outer"], "…"),
        (r"[foo\] SECRET_VALUE]", &["SECRET_VALUE", "foo"], "…"),
        ("\u{201c}outer \u{201c}inner\u{201d} SECRET_VALUE\u{201d}", &["SECRET_VALUE", "inner", "outer"], "…"),
        ("\u{201c}outer \u{00ab}inner\u{201d} SECRET_VALUE\u{00bb}", &["SECRET_VALUE", "inner", "outer"], "…"),
        ("$$outer $a$inner$$ SECRET_VALUE $a$", &["SECRET_VALUE", "inner", "outer"], "…"),
        ("\"Alice's and Bob's\"", &["Alice", "Bob"], "…"),
        ("Prefix \"Alice's and Bob's\" suffix", &["Alice", "Bob", "suffix"], "Prefix …"),
    ];

    // Full delimiter-in-delimiter matrix + backslash inside every delimiter kind (10:37 Amendment to P2/P4).
    let outer_spans: &[(&str, &str, &str)] = &[
        ("'", "'", "'"),
        ("\"", "\"", "\""),
        ("`", "`", "`"),
        ("``", "``", "``"),
        ("[", "]", "]"),
        ("\u{2018}", "\u{2019}", "\u{2019}"),
        ("\u{201c}", "\u{201d}", "\u{201d}"),
        ("\u{00ab}", "\u{00bb}", "\u{00bb}"),
        ("\u{2039}", "\u{203a}", "\u{203a}"),
        ("\u{201e}", "\u{201d}", "\u{201c}|\u{201d}"),
        ("\u{201a}", "\u{2019}", "\u{2019}"),
        ("\u{ff07}", "\u{ff07}", "\u{ff07}"),
        ("\u{ff02}", "\u{ff02}", "\u{ff02}"),
        ("\u{ff3b}", "\u{ff3d}", "\u{ff3d}"),
        ("$$", "$$", "$$"),
        ("$tag$", "$tag$", "$tag$"),
    ];
    let inner_delims: &[&str] = &[
        "'",
        "\"",
        "`",
        "[",
        "]",
        "\\",
        "\u{2018}",
        "\u{2019}",
        "\u{201c}",
        "\u{201d}",
        "\u{00ab}",
        "\u{00bb}",
        "\u{2039}",
        "\u{203a}",
        "\u{201e}",
        "\u{201a}",
        "\u{ff07}",
        "\u{ff02}",
        "\u{ff3b}",
        "\u{ff3d}",
        "$$",
        "$other$",
    ];

    for engine in all_engines() {
        let grammar = grammar_of(&engine);
        for &(input, canaries, expected) in exact_repros {
            let out = assert_prose_clean(&engine, ProseSource::Product, input, canaries);
            assert_eq!(out, expected, "{engine:?} exact repro {input:?}");
        }

        // Doubled own closer still masks cleanly and keeps trailing prose.
        assert_eq!(redact_prose_for_grammar("See 'it''s' ok", grammar, ProseSource::Product), "See '?' ok");
        assert_eq!(redact_prose_for_grammar(r#"See "a""b" ok"#, grammar, ProseSource::Product), "See \"?\" ok");
        assert_eq!(redact_prose_for_grammar("See [a]]b] ok", grammar, ProseSource::Product), "See […] ok");

        for &(open, close, own_closers) in outer_spans {
            for &inner in inner_delims {
                if inner == close || own_closers.split('|').any(|c| c == inner) {
                    continue;
                }
                // For multi-backtick outer fences, a single inner backtick is still an inner delimiter of different length.
                let input = format!("Prefix {open}before {inner} SECRET_CANARY{close} tail");
                let out = assert_prose_clean(&engine, ProseSource::Product, &input, &["SECRET_CANARY", "before", "tail"]);
                assert_eq!(
                    out, "Prefix …",
                    "{engine:?} outer ({open:?},{close:?}) with inner {inner:?} must withhold from opener: {input:?}"
                );
            }
        }
    }
}
