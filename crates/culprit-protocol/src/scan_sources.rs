//! Each engine declares the sources its reads record beside those reads. Core joins the declarations, so a new
//! source has no second list to be added to.
use culprit_model::{Capability, Source};

/// The host accounts for these in the archive of every engine's scan.
pub const ARCHIVE_FRAMEWORK_SOURCES: [&str; 2] = [Source::QUERY_LOG.name, Source::SHARED_RESOURCE_DETAILS.name];

pub struct ScanSources {
    /// Every source with a description, as `culprit sources` lists them.
    pub described: &'static [Source],
    /// What an archive of the engine's scan keeps a place for. [`ArchiveSources::names`] builds the list.
    pub archive: &'static [&'static str],
    /// Sources that a read outside the scan records, and that have no description.
    pub others: &'static [&'static str],
    pub retained_plans: Option<Source>,
    /// The server's own history of statements, if hours of it are saved as captures.
    pub query_history: Option<Source>,
    pub optional: OptionalSources,
    /// The sources that the app's own code asks for, each under the name that it uses there.
    pub in_app: &'static [(&'static str, &'static str)],
}

impl ScanSources {
    /// The names this engine records coverage under. One can come up more than once.
    pub fn names(&self) -> impl Iterator<Item = &'static str> + use<> {
        let described = self.described.iter().map(|source| source.name);
        described.chain(self.archive.iter().copied()).chain(self.others.iter().copied())
    }

    /// What a saved hour of the server's own history supplies to the checks.
    pub fn history_delivers(&self, has_plans: bool) -> impl Iterator<Item = Capability> + use<> {
        let history: &'static [Capability] = self.query_history.as_ref().map_or(&[], |source| source.delivers);
        history.iter().copied().chain(has_plans.then_some(Capability::QueryPlans))
    }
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

    /// The archive's inventory, sorted by name. An engine builds it as a constant, so one that names a source twice or
    /// leaves out a source it doesn't have fails to compile instead of losing a place in the archive.
    pub const fn names<const N: usize>(&self) -> [&'static str; N] {
        let mut index = 0;
        while index < self.independent.len() {
            assert!(self.in_scan(self.independent[index]), "separate coverage must refer to a declared scan source");
            assert!(
                !contains_id(self.additional, self.independent[index]),
                "a source with independent coverage cannot supply an additional placeholder"
            );
            index += 1;
        }
        let mut names = [""; N];
        let mut next = 0;
        index = 0;
        while index < self.scan.len() {
            if !contains_id(self.independent, self.scan[index].name) {
                insert(&mut names, next, self.scan[index].name);
                next += 1;
            }
            index += 1;
        }
        index = 0;
        while index < self.additional.len() {
            insert(&mut names, next, self.additional[index]);
            next += 1;
            index += 1;
        }
        index = 0;
        while index < ARCHIVE_FRAMEWORK_SOURCES.len() {
            insert(&mut names, next, ARCHIVE_FRAMEWORK_SOURCES[index]);
            next += 1;
            index += 1;
        }
        assert!(next == N, "expected the declared archive size");
        names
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

/// Put a name in its place among the first `held` names.
const fn insert(names: &mut [&'static str], held: usize, name: &'static str) {
    assert!(held < names.len(), "a source with independent coverage is listed twice");
    let mut index = held;
    while index > 0 && !comes_before(names[index - 1], name) {
        assert!(!same_id(names[index - 1], name), "a source is declared twice");
        names[index] = names[index - 1];
        index -= 1;
    }
    names[index] = name;
}

const fn comes_before(left: &str, right: &str) -> bool {
    let (left, right) = (left.as_bytes(), right.as_bytes());
    let mut index = 0;
    while index < left.len() && index < right.len() {
        if left[index] != right[index] {
            return left[index] < right[index];
        }
        index += 1;
    }
    left.len() < right.len()
}

/// Look an ID up while a list of them compiles.
pub const fn contains_id(sources: &[&str], source: &str) -> bool {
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
    use super::{ArchiveSources, Source};

    const MEMORY: Source = Source::CURRENT_REQUEST_MEMORY;
    const WAITS: Source = Source { name: "waits", ..MEMORY };

    #[test]
    fn an_archive_lists_its_sources_by_name() {
        let names: [&str; 5] =
            ArchiveSources { scan: &[WAITS, MEMORY], independent: &[], additional: &["backups"] }.names();
        assert_eq!(names, ["backups", "current request memory", "query log", "shared-resource-details", "waits"]);
    }

    #[test]
    #[should_panic(expected = "separate coverage must refer to a declared scan source")]
    fn an_unknown_independent_source_cannot_suppress_an_archive_placeholder() {
        ArchiveSources { scan: &[MEMORY], independent: &[Source::QUERY_LOG.name], additional: &[] }.names::<2>();
    }

    #[test]
    #[should_panic(expected = "a source with independent coverage cannot supply an additional placeholder")]
    fn independent_coverage_cannot_reappear_through_an_additional_archive_source() {
        ArchiveSources { scan: &[MEMORY], independent: &[MEMORY.name], additional: &[MEMORY.name] }.names::<3>();
    }

    #[test]
    #[should_panic(expected = "a source is declared twice")]
    fn a_source_cannot_take_two_places_in_an_archive() {
        ArchiveSources { scan: &[MEMORY], independent: &[], additional: &[MEMORY.name] }.names::<4>();
    }

    #[test]
    #[should_panic(expected = "a source with independent coverage is listed twice")]
    fn a_repeated_independent_source_cannot_shrink_an_archive() {
        ArchiveSources { scan: &[MEMORY, WAITS], independent: &[MEMORY.name, MEMORY.name], additional: &[] }
            .names::<2>();
    }
}
