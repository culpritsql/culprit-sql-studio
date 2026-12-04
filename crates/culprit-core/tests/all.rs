#![cfg(feature = "telemetry")]

use culprit_core::{builtin_roster, source_id, telemetry};
use std::collections::BTreeSet;

#[test]
fn archive_source_declarations_cover_the_historical_list_in_order() {
    // The historical placeholders were the first 136 canonical source IDs.
    let historical = &source_id::ALL[..136];
    assert_eq!(
        telemetry::digest(historical.join("\n").as_bytes()),
        "0ca3fe3772a2ea37f009ae1ed3f696b7949b10851e4eee82cc43dd96746cb632"
    );
    let mut union = BTreeSet::new();
    for owner in builtin_roster().engines() {
        let sources = owner.spec().archive_placeholder_sources;
        assert!(source_id::ARCHIVE_FRAMEWORK_SOURCES.iter().all(|source| sources.contains(source)));
        let in_order: Vec<_> = historical.iter().copied().filter(|id| sources.contains(id)).collect();
        assert_eq!(sources, in_order, "{owner:?}");
        union.extend(sources.iter().copied());
    }
    assert_eq!(union, historical.iter().copied().collect());
}
