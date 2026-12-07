//! Rule P4 failing-first corpus: ambiguous spans withhold the entire remainder from the opener.

use super::{all_engines, assert_prose_clean};
use crate::redact::ProseSource;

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
