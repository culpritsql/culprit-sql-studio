//! Scan sources come from the engine’s knowledge declarations.

pub use culprit_sqlite_knowledge::reads::SOURCES as ALL;

use culprit_core::Source;
use culprit_sqlite_knowledge::reads;

const fn declared(name: &str) -> Source {
    let mut index = 0;
    while index < ALL.len() {
        if same_name(ALL[index].name, name) {
            return ALL[index];
        }
        index += 1;
    }
    panic!("SQLite scan source must be declared in knowledge");
}

const fn same_name(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut index = 0;
    while index < a.len() {
        if a[index] != b[index] {
            return false;
        }
        index += 1;
    }
    true
}

pub const CATALOG: Source = declared(reads::CATALOG);
pub const PLANNER_STATISTICS: Source = declared(reads::STATISTICS);
pub const SIZES: Source = declared(reads::SIZES);
pub const SETTINGS: Source = declared(reads::SETTINGS);
pub const QUERY_LOG: Source = declared(reads::QUERY_LOG);
pub const WAL_FILE: Source = declared(reads::WAL_FILE);

#[cfg(test)]
mod archive_sources_tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn archive_sources_match_provider_coverage() {
        let roster = culprit_portable_roster::builtin_roster();
        let owner = roster.require(&culprit_core::engine_ids::SQLITE).unwrap();
        let declared =
            culprit_core::native_spec(owner).archive_placeholder_sources().iter().copied().collect::<BTreeSet<_>>();
        let mut expected = ALL.iter().map(|source| source.name).collect::<BTreeSet<_>>();
        expected.extend(culprit_core::source_id::ARCHIVE_FRAMEWORK_SOURCES);
        assert_eq!(declared, expected);
    }
}
