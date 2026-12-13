//! Rules P1 & P2 failing-first corpus: prose is never SQL-parsed; every quoted span is masked whole.

use super::{all_engines, assert_prose_clean};
use culprit_model::sql::ProseSource;

#[test]
fn p2_masks_all_quoted_and_fenced_spans_whole_across_every_grammar() {
    for engine in all_engines() {
        for (input, canary) in [
            ("Observed `SELECT 'SECRET' WHERE id = 987654` on table", "SELECT"),
            ("Observed `SELECT 'SECRET' WHERE id = 987654` on table", "SECRET"),
            ("Observed `SELECT 'SECRET' WHERE id = 987654` on table", "987654"),
            ("Check ``double fenced SECRET_CANARY`` done", "SECRET_CANARY"),
            ("Check ```triple fenced SECRET_CANARY``` done", "SECRET_CANARY"),
            ("Error near 'SECRET_SINGLE' and 'it''s SECRET_DOUBLED'", "SECRET_"),
            (r#"Error near "SECRET_DOUBLE" and "a""b SECRET_DOUBLED_DQ""#, "SECRET_"),
            // `[...]` masked on EVERY grammar, even non-bracket engines!
            ("Error near [10.20.30.40, prod-db-01] and [a]]b SECRET_BR]", "prod-db-01"),
            ("Error near [10.20.30.40, prod-db-01] and [a]]b SECRET_BR]", "SECRET_BR"),
            // Unicode quote pairs.
            ("Error near \u{2018}SECRET_UQ1\u{2019}", "SECRET_UQ1"),
            ("Error near \u{201c}SECRET_UQ2\u{201d}", "SECRET_UQ2"),
            ("Error near \u{00ab}SECRET_GUIL\u{00bb}", "SECRET_GUIL"),
            ("Error near \u{2039}SECRET_SGUIL\u{203a}", "SECRET_SGUIL"),
            ("Error near \u{201e}SECRET_LOWDQ\u{201c}", "SECRET_LOWDQ"),
            ("Error near \u{201a}SECRET_LOWSQ\u{2019}", "SECRET_LOWSQ"),
            ("Error near \u{ff07}SECRET_FWSQ\u{ff07}", "SECRET_FWSQ"),
            ("Error near \u{ff02}SECRET_FWDQ\u{ff02}", "SECRET_FWDQ"),
            // Dollar quotes.
            ("Error near $$SECRET_DOLLAR$$ and $tag$SECRET_TAG$tag$", "SECRET_DOLLAR"),
            ("Error near $$SECRET_DOLLAR$$ and $tag$SECRET_TAG$tag$", "SECRET_TAG"),
        ] {
            assert_prose_clean(&engine, ProseSource::Product, input, &[canary]);
        }
    }
}
