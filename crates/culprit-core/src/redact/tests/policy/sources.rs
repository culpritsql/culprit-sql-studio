//! ProseSource failing-first corpus: Engine withholds whole; User masks all numbers; Product applies P5.

use super::{all_engines, assert_prose_clean, grammar_of};
use culprit_model::sql::{ProseSource, redact_prose_for_grammar};

#[test]
fn prose_sources_enforce_strict_engine_user_and_product_rules() {
    for engine in all_engines() {
        let grammar = grammar_of(&engine);

        // Engine prose is ALWAYS withheld whole.
        assert_eq!(
            redact_prose_for_grammar("Index uses 94% of 4.2 GB", grammar, ProseSource::Engine),
            "…",
            "{engine:?}"
        );
        assert_eq!(
            redact_prose_for_grammar("Cannot find server prod-01", grammar, ProseSource::Engine),
            "…",
            "{engine:?}"
        );

        // User prose runs P1–P4 and masks EVERY number (zero measurement exemption), including word-attached digits (R43b-M1).
        assert_prose_clean(
            &engine,
            ProseSource::User,
            "Deploy 7 uses 94% of 4.2 GB (12 ms) for customer 987654321",
            &["7", "94", "4.2", "12", "987654321"],
        );
        assert_prose_clean(
            &engine,
            ProseSource::User,
            "Check ticket123456 and order_987654 on v1.4.2",
            &["123456", "987654", "1", "4", "2"],
        );

        // Product prose keeps unit-attached measurements while masking bare >= 3-digit numbers.
        let product = assert_prose_clean(
            &engine,
            ProseSource::Product,
            "Index uses 94% of 4.2 GB (12 ms) for customer 987654321",
            &["987654321"],
        );
        assert!(
            product.contains("94%") && product.contains("4.2 GB") && product.contains("12 ms"),
            "{engine:?}: {product}"
        );
    }
}
