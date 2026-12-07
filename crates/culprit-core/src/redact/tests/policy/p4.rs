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

/// R45a-M1 & R45a-L1: Unicode quote closers followed by a word character withhold from the opener
/// (preventing German low-9 + English double-quote early close), and nested block comments inside
/// a backtick fence track depth rather than a single boolean flag.
#[test]
fn unicode_quote_word_after_closer_and_nested_backtick_block_comments_r45a() {
    for engine in all_engines() {
        let grammar = grammar_of(&engine);

        // R45a-M1: German low-9 + English double quote nesting and word-attached Unicode closers withhold.
        for input in [
            "\u{201e}outer \u{201c}SECRET_VALUE\u{201d}",
            "\u{201e}outer \u{201c}inner\u{201d} SECRET_VALUE\u{201d}",
            "\u{201c}outer\u{201d}SECRET_VALUE",
            "Prefix \u{201e}outer \u{201c}SECRET_VALUE\u{201d}",
        ] {
            let expected = if input.starts_with("Prefix ") { "Prefix …" } else { "…" };
            let out = assert_prose_clean(&engine, ProseSource::Product, input, &["SECRET_VALUE", "outer", "inner"]);
            assert_eq!(out, expected, "{engine:?} R45a-M1 repro {input:?}");
        }
        // Positive control: German low-9 span closed before whitespace/punctuation still masks cleanly.
        assert_eq!(
            redact_prose_for_grammar("\u{201e}value\u{201c} ok.", grammar, ProseSource::Product),
            "'?' ok.",
            "{engine:?} German low-9 positive control"
        );

        // R45a-L1: nested block comments inside backtick fence must track nesting depth.
        let nested_comment = "`/* /* */` SECRET_VALUE */";
        let out = assert_prose_clean(&engine, ProseSource::Product, nested_comment, &["SECRET_VALUE"]);
        assert_eq!(out, "…", "{engine:?} R45a-L1 nested block comment inside backtick");
        let balanced_nested = "`/* /* */ */` ok.";
        let first = redact_prose_for_grammar(balanced_nested, grammar, ProseSource::Product);
        assert_eq!(
            first,
            "`…` ok.",
            "{engine:?} balanced nested block comment inside backtick"
        );
        assert_eq!(
            redact_prose_for_grammar(&first, grammar, ProseSource::Product),
            first,
            "{engine:?} balanced nested block comment inside backtick must be idempotent"
        );
    }
}

/// R46b-M3 & R46b-L2:
/// - R46b-M3: a stray closing quote outside any span withholds from the opener of the most recent closed span whose
///   closer can also open a span (e.g. German low-9 `„` closing on English opener `“`), or from the stray closer if
///   none exists.
/// - R46b-L2: fullwidth quotes followed by an ASCII word character withhold from the opener while fullwidth brackets
///   followed by CJK particles stay idempotent.
#[test]
fn stray_closer_after_ambiguous_closer_and_fullwidth_word_after_closer_r46b() {
    for engine in all_engines() {
        let grammar = grammar_of(&engine);

        // R46b-M3: space, paren, prefixed, intermediate-span, and multiple-ambiguous-span cases.
        for (input, expected) in [
            ("\u{201e}outer \u{201c} SECRET_VALUE\u{201d}", "…"),
            ("\u{201e}outer \u{201c}(SECRET_VALUE)\u{201d}", "…"),
            ("Prefix \u{201e}outer \u{201c} SECRET_VALUE\u{201d}", "Prefix …"),
            ("Prefix \u{201e}outer \u{201c}(SECRET_VALUE)\u{201d}", "Prefix …"),
            ("Prefix \u{201e}outer \u{201c} 'mid' SECRET_VALUE\u{201d}", "Prefix …"),
            (
                "First \u{201e}a\u{201c} ok. Second \u{201e}outer \u{201c} SECRET_VALUE\u{201d}",
                "First '?' ok. Second …",
            ),
            ("Normal text stray \u{201d}SECRET_VALUE", "Normal text stray …"),
        ] {
            let out = assert_prose_clean(&engine, ProseSource::Product, input, &["SECRET_VALUE", "outer", "mid"]);
            assert_eq!(out, expected, "{engine:?} R46b-M3 repro {input:?}");
        }
        // Positive control: German low-9 closed cleanly with no stray closer keeps trailing text.
        assert_eq!(
            assert_prose_clean(&engine, ProseSource::Product, "\u{201e}value\u{201c} ok.", &["value"]),
            "'?' ok.",
            "{engine:?} German low-9 without stray closer"
        );

        // R46b-L2: fullwidth quotes followed by ASCII word chars withhold from opener.
        for input in [
            "\u{ff02}outer\u{ff02}SECRET_VALUE",
            "\u{ff07}outer\u{ff07}SECRET_VALUE",
            "\u{ff3b}outer\u{ff3d}SECRET_VALUE",
            "Prefix \u{ff02}outer\u{ff02}_secret",
        ] {
            let expected = if input.starts_with("Prefix ") { "Prefix …" } else { "…" };
            let out = assert_prose_clean(&engine, ProseSource::Product, input, &["SECRET_VALUE", "_secret", "outer"]);
            assert_eq!(out, expected, "{engine:?} R46b-L2 fullwidth word-after-closer {input:?}");
        }
        // Positive controls: fullwidth quote before whitespace, and Japanese fullwidth bracket before CJK particle.
        assert_eq!(
            assert_prose_clean(&engine, ProseSource::Product, "\u{ff02}value\u{ff02} ok.", &["value"]),
            "'?' ok.",
            "{engine:?} fullwidth quote before space"
        );
        assert_eq!(
            assert_prose_clean(&engine, ProseSource::Product, "\u{ff3b}値\u{ff3d}に", &["値"]),
            "[…]に",
            "{engine:?} fullwidth bracket before CJK particle stays idempotent"
        );
        let _ = grammar;
    }
}
