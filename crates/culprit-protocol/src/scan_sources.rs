//! Declare the reads that account for a scan beside the engine's source catalog.
//! Archives use a common wire order regardless of the collector's execution order.
use culprit_model::Source;

pub const ARCHIVE_FRAMEWORK_SOURCES: [&str; 2] = [Source::QUERY_LOG.name, Source::SHARED_RESOURCE_DETAILS.name];

pub struct ScanSources<Archive> {
    pub archive: Archive,
    pub retained_plans: Option<Source>,
    pub optional: OptionalSources,
}

/// The reports that can satisfy each explicit request. An empty list leaves the
/// outcome to the host, which must still account for the request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OptionalSources {
    pub request_memory: &'static [&'static str],
    pub session_memory: &'static [&'static str],
    pub page_wait_targets: &'static [&'static str],
    pub task_space: &'static [&'static str],
    pub memory_failures: &'static [&'static str],
    pub native_failures: &'static [&'static str],
    pub shared_resources: &'static [&'static str],
}

impl OptionalSources {
    pub const NONE: Self = Self {
        request_memory: &[],
        session_memory: &[],
        page_wait_targets: &[],
        task_space: &[],
        memory_failures: &[],
        native_failures: &[],
        shared_resources: &[],
    };
}

/// A source belongs to the archive unless its independent report already
/// supplies coverage. An archive can also include evidence outside the scan.
pub struct ArchiveSources {
    pub scan: &'static [Source],
    pub independent: &'static [&'static str],
    pub additional: &'static [&'static str],
}

impl ArchiveSources {
    pub const fn count(&self) -> usize {
        self.scan.len() - self.independent.len() + self.additional.len() + ARCHIVE_FRAMEWORK_SOURCES.len()
    }

    /// Reject drift at registration time. An absent, duplicate, or misspelled
    /// source cannot silently shrink an archived evidence inventory.
    pub const fn ordered<const N: usize>(&self, canonical: &[&'static str]) -> [&'static str; N] {
        assert!(self.count() == N, "expected the declared archive size");
        let mut index = 0;
        while index < self.independent.len() {
            assert!(self.in_scan(self.independent[index]), "separate coverage must refer to a declared scan source");
            assert!(
                !contains_id(self.additional, self.independent[index]),
                "a source with independent coverage cannot supply an additional placeholder"
            );
            index += 1;
        }
        let mut sources = [""; N];
        let mut next = 0;
        index = 0;
        while index < canonical.len() {
            let source = canonical[index];
            if contains_id(&ARCHIVE_FRAMEWORK_SOURCES, source)
                || contains_id(self.additional, source)
                || (self.in_scan(source) && !contains_id(self.independent, source))
            {
                assert!(next < N, "overlapping or unknown coverage exclusions");
                sources[next] = source;
                next += 1;
            }
            index += 1;
        }
        assert!(next == N, "archive sources must be distinct canonical IDs");
        sources
    }

    /// Whether an archive of this engine keeps a place for the source.
    pub const fn accounts_for(&self, source: &str) -> bool {
        self.in_scan(source) || contains_id(self.additional, source)
    }

    const fn in_scan(&self, source: &str) -> bool {
        let mut index = 0;
        while index < self.scan.len() {
            if same_id(self.scan[index].name, source) {
                return true;
            }
            index += 1;
        }
        false
    }
}

const fn contains_id(sources: &[&str], source: &str) -> bool {
    let mut index = 0;
    while index < sources.len() {
        if same_id(sources[index], source) {
            return true;
        }
        index += 1;
    }
    false
}

/// Compare two IDs while a list of them compiles.
pub const fn same_id(left: &str, right: &str) -> bool {
    let (left, right) = (left.as_bytes(), right.as_bytes());
    if left.len() != right.len() {
        return false;
    }
    let mut index = 0;
    while index < left.len() {
        if left[index] != right[index] {
            return false;
        }
        index += 1;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::{ARCHIVE_FRAMEWORK_SOURCES, ArchiveSources, Source};

    #[test]
    #[should_panic(expected = "separate coverage must refer to a declared scan source")]
    fn an_unknown_independent_source_cannot_suppress_an_archive_placeholder() {
        let catalog = ArchiveSources {
            scan: &[Source::CURRENT_REQUEST_MEMORY],
            independent: &[Source::QUERY_LOG.name],
            additional: &[],
        };
        catalog.ordered::<2>(&ARCHIVE_FRAMEWORK_SOURCES);
    }

    #[test]
    #[should_panic(expected = "a source with independent coverage cannot supply an additional placeholder")]
    fn independent_coverage_cannot_reappear_through_an_additional_archive_source() {
        let catalog = ArchiveSources {
            scan: &[Source::CURRENT_REQUEST_MEMORY],
            independent: &[Source::CURRENT_REQUEST_MEMORY.name],
            additional: &[Source::CURRENT_REQUEST_MEMORY.name],
        };
        let [log, resources] = ARCHIVE_FRAMEWORK_SOURCES;
        catalog.ordered::<3>(&[log, resources, Source::CURRENT_REQUEST_MEMORY.name]);
    }
}
