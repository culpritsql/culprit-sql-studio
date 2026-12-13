//! Rule P5 failing-first corpus: Product prose masks IPv4, IPv6, UUIDs, hex, hyphenated digits, currency, bare >=3 digits; keeps unit measurements.

use super::{all_engines, assert_prose_clean, grammar_of};
use culprit_model::sql::{ProseSource, redact_prose_for_grammar};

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

        // R43b-M1: IPv4-mapped IPv6 masks the entire address including the trailing dotted quad.
        let mapped = assert_prose_clean(
            &engine,
            ProseSource::Product,
            "Endpoint ::ffff:192.0.2.128 failed",
            &["192", "0.2", "128"],
        );
        assert_eq!(mapped, "Endpoint ? failed", "{engine:?}");

        // R43b-M1: Alphanumeric tokens like `s1` or `B2` are NOT measurement units.
        let bad_units = assert_prose_clean(
            &engine,
            ProseSource::Product,
            "Customer 123456 s1 and card 4111111111111111 B2",
            &["123456", "4111111111111111"],
        );
        assert_eq!(bad_units, "Customer ? s1 and card ? B2", "{engine:?}");
    }
}
