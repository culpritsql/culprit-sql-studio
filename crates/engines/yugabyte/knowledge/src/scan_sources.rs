use crate::{
    DocdbRead,
    family::rights,
    reads::{CHECKED, LISTED},
};
use culprit_model::{Capability, Source};
use culprit_protocol::{
    declared_reads::{count_outside_archive, count_with_checked, outside_archive, with_checked},
    scan_sources::{ArchiveSources, OptionalSources, ScanSources},
};
pub const TABLES: Source = Source {
    name: culprit_model::coverage::sources::TABLES,
    reads: culprit_model::key!("provider.yugabyte.source.tables"),
    delivers: &[Capability::TableStats, Capability::Statistics],
    needs: rights::OPEN,
};
pub const INDEXES: Source = Source {
    name: culprit_model::coverage::sources::INDEXES,
    reads: culprit_model::key!("provider.yugabyte.source.indexes"),
    delivers: &[],
    needs: rights::OPEN,
};
pub const SIZES: Source = Source {
    name: culprit_model::coverage::sources::SIZES,
    reads: culprit_model::key!("provider.yugabyte.source.sizes"),
    delivers: &[],
    needs: rights::OPEN,
};
pub const STORAGE: Source = Source {
    name: culprit_model::coverage::sources::TABLE_STORAGE,
    reads: culprit_model::key!("provider.yugabyte.source.storage"),
    delivers: &[],
    needs: rights::OPEN,
};
pub const COLUMNS: Source = Source {
    name: culprit_model::coverage::sources::COLUMNS,
    reads: culprit_model::key!("provider.yugabyte.source.columns"),
    delivers: &[],
    needs: rights::OPEN,
};
pub const FOREIGN_KEYS: Source = Source {
    name: culprit_model::coverage::sources::FOREIGN_KEYS,
    reads: culprit_model::key!("provider.yugabyte.source.foreign_keys"),
    delivers: &[],
    needs: rights::OPEN,
};
pub const CONSTRAINTS: Source = Source {
    name: culprit_model::coverage::sources::CONSTRAINTS,
    reads: culprit_model::key!("provider.yugabyte.source.constraints"),
    delivers: &[],
    needs: rights::OPEN,
};
pub const WORKLOAD: Source = Source {
    name: culprit_model::coverage::sources::WORKLOAD,
    reads: culprit_model::key!("provider.yugabyte.source.workload"),
    delivers: &[Capability::StatementStats],
    needs: rights::ALL_STATS,
};
pub const COSTS: Source = Source {
    name: culprit_model::coverage::sources::QUERY_COSTS,
    reads: culprit_model::key!("provider.yugabyte.source.costs"),
    delivers: &[],
    needs: rights::ALL_STATS,
};
pub const PLAN_HISTORY: Source = DocdbRead::PlanHistory.source();
pub const ACTIVITY_HISTORY: Source = DocdbRead::ActivityHistory.source();
pub const TERMINATIONS: Source = DocdbRead::Terminations.source();
pub const NODE_RESOURCES: Source = DocdbRead::NodeResources.source();
pub const EPOCHS: Source = DocdbRead::CounterEpochs.source();
pub const SETTINGS: Source = Source {
    name: culprit_model::coverage::sources::SETTINGS,
    reads: culprit_model::key!("provider.yugabyte.source.settings"),
    delivers: &[],
    needs: rights::OPEN,
};
pub const INDEX_USAGE: Source = DocdbRead::IndexUsage.source();
/// Every source that a scan reads: those below, and those of the reads whose rows a check looks at.
pub const ALL: &[Source] = &with_checked::<{ count_with_checked(SOURCES, &CHECKED) }>(SOURCES, &CHECKED);

const SOURCES: &[Source] = &[
    TABLES,
    INDEXES,
    SIZES,
    STORAGE,
    COLUMNS,
    FOREIGN_KEYS,
    CONSTRAINTS,
    WORKLOAD,
    COSTS,
    PLAN_HISTORY,
    ACTIVITY_HISTORY,
    TERMINATIONS,
    NODE_RESOURCES,
    EPOCHS,
    SETTINGS,
    INDEX_USAGE,
];

const ARCHIVE: ArchiveSources = ArchiveSources { scan: ALL, independent: &[], additional: &[] };

pub const SCAN_SOURCES: ScanSources = ScanSources {
    described: ALL,
    archive: &ARCHIVE.names::<{ ARCHIVE.count() }>(),
    others: &outside_archive::<{ count_outside_archive(&LISTED, &ARCHIVE) }>(&LISTED, &ARCHIVE),
    retained_plans: Some(PLAN_HISTORY),
    query_history: None,
    optional: OptionalSources {
        request_memory: &[Source::CURRENT_REQUEST_MEMORY.name],
        native_failures: &[],
        shared_resources: &[Source::SHARED_RESOURCE_DETAILS.name],
        own: &[],
    },
    in_app: &[],
};

#[cfg(test)]
mod archive_sources_tests {
    use super::*;

    #[test]
    fn declared_docdb_sources_match_the_provider_inventory() {
        let inventory = [PLAN_HISTORY, ACTIVITY_HISTORY, TERMINATIONS, NODE_RESOURCES, EPOCHS, INDEX_USAGE];
        for source in crate::sources() {
            let entry = inventory.iter().find(|entry| entry.name == source.name).expect(source.name);
            assert_eq!(entry.reads, source.reads);
            assert_eq!(entry.delivers, source.delivers);
        }
        assert_eq!(crate::sources().count(), inventory.len());
    }
}
