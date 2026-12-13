//! Rule P3 failing-first corpus: strict apostrophe rules vs word-prefixed quoted literals.

use super::{all_engines, assert_prose_clean, grammar_of};
use culprit_model::sql::{ProseSource, redact_prose_for_grammar};

#[test]
fn p3_apostrophes_never_flip_parity_and_prefixed_literals_mask_with_prefix() {
    for engine in all_engines() {
        let grammar = grammar_of(&engine);

        // Round 38 #2 & Round 39: typed/charset/national prefixes directly before `'` mask with the literal.
        for (input, canary) in [
            ("Error near TEXT'SECRET_CANARY'", "SECRET_CANARY"),
            ("Error near BINARY'SECRET_CANARY'", "SECRET_CANARY"),
            (r#"Error near JSON'{"k":"SECRET_CANARY"}'"#, "SECRET_CANARY"),
            ("Error near VARCHAR'SECRET_CANARY'", "SECRET_CANARY"),
            (r"Error near BYTEA'\xDEADBEEF'", "DEADBEEF"),
            ("Error near INET'10.20.30.40'", "10.20.30.40"),
            ("Error near DATE'SECRET_CANARY'", "SECRET_CANARY"),
            ("Error near _utf8mb4'SECRET_CANARY'", "SECRET_CANARY"),
            ("Error near N'SECRET_CANARY'", "SECRET_CANARY"),
            // Round 39 P-1: single-letter prefixes with contraction-shaped interior MUST NOT flip parity!
            ("WHERE code = N's' OR token = 'SECRET_CANARY'", "SECRET_CANARY"),
            ("WHERE flag = b't' AND x = 'SECRET_CANARY'", "SECRET_CANARY"),
            ("WHERE code = x'd' OR token = 'SECRET_CANARY'", "SECRET_CANARY"),
            ("WHERE code = N're' OR token = 'SECRET_CANARY'", "SECRET_CANARY"),
            ("WHERE code = N've' OR token = 'SECRET_CANARY'", "SECRET_CANARY"),
            ("WHERE code = N'll' OR token = 'SECRET_CANARY'", "SECRET_CANARY"),
            ("WHERE code = N'm' OR token = 'SECRET_CANARY'", "SECRET_CANARY"),
            ("WHERE code = text's' OR token = 'SECRET_CANARY'", "SECRET_CANARY"),
            // Round 38 #2: single-letter possessive `Plan B's` MUST NOT flip parity on `'SECRET_CANARY'`.
            ("Plan B's value is 'SECRET_CANARY'", "SECRET_CANARY"),
            ("Plan E's value is 'SECRET_CANARY'", "SECRET_CANARY"),
            ("Plan N's value is 'SECRET_CANARY'", "SECRET_CANARY"),
            ("Plan Q's value is 'SECRET_CANARY'", "SECRET_CANARY"),
            ("Plan X's value is 'SECRET_CANARY'", "SECRET_CANARY"),
        ] {
            assert_prose_clean(&engine, ProseSource::Product, input, &[canary]);
        }

        // Valid English contractions/possessives (>= 2 letters or `I`) survive outside open spans.
        let kept = assert_prose_clean(&engine, ProseSource::Product, "Can't find 'SECRET_CANARY'", &["SECRET_CANARY"]);
        assert!(kept.starts_with("Can't find "), "{engine:?}: {kept}");
        assert_eq!(
            redact_prose_for_grammar("It's over 95% and I'm sure they're done", grammar, ProseSource::Product),
            "It's over 95% and I'm sure they're done",
            "{engine:?}"
        );
    }
}
