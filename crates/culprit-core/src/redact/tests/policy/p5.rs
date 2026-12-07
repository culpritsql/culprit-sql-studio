//! Rule P5 failing-first corpus: Product prose masks IPv4, IPv6, UUIDs, hex, hyphenated digits, currency, bare >=3 digits; keeps unit measurements.

use super::{all_engines, assert_prose_clean, grammar_of};
use crate::redact::{ProseSource, redact_prose_for_grammar};

#[test]
fn p5_product_prose_masks_pii_and_bare_large_numbers_while_keeping_unit_measurements() {
    for engine in all_engines() {
        let grammar = grammar_of(&engine);
        assert_prose_clean(
            &engine,
            ProseSource::Product,
            "Connect to 10.20.30.40:5432 for customer 987654321 (SSN 123-45-6789)",
            &["10.20.30.40", "5432", "987654321", "123-45-6789"],
        );
        assert_prose_clean(
            &engine,
            ProseSource::Product,
            "Host 2001:db8:85a3:0:0:8a2e:370:7334 paid $49,120.00 ref 0xDEADBEEF uuid 550e8400-e29b-41d4-a716-446655440000 port 1433",
            &["2001:db8", "8a2e", "49,120", "DEADBEEF", "550e8400", "1433"],
        );
        // Unit-attached measurements stay in Product prose.
        let kept = "Index uses 94% of 4.2 GB (12 ms) across 1500 rows and 250 pages in 300 seconds";
        assert_eq!(redact_prose_for_grammar(kept, grammar, ProseSource::Product), kept, "{engine:?}");
    }
}
