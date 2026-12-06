//! Expose the declarations through the workspace's source inventory API.
use culprit_clickhouse_knowledge::reads::{DeclaredRead, READS, Tables};
use culprit_model::Source;

pub const TABLES: Source = Tables::READ.source;

pub const ALL: &[Source] = &{
    let mut sources = [TABLES; READS.len()];
    let mut index = 0;
    while index < READS.len() {
        sources[index] = READS[index].source;
        index += 1;
    }
    sources
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn archive_sources_match_provider_coverage() {
        let owner = crate::native_owner();
        let declared: BTreeSet<_> =
            culprit_core::native_spec(owner).archive_placeholder_sources().iter().copied().collect();
        let mut expected = BTreeSet::from(["tables", "columns", "workload"]);
        assert!(expected.iter().all(|name| ALL.iter().any(|entry| entry.name == *name)));
        expected.extend(culprit_core::source_id::ARCHIVE_FRAMEWORK_SOURCES);
        assert_eq!(declared, expected);
    }
}
