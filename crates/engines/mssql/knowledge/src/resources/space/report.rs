//! Exact allocation and catalog-file evidence is informational; unlike populations are never added together.
use culprit_model::Counter;
use culprit_model::{
    Result, SourceOutcome, SourceState, StateSourceCoverage,
    error_detail::DeliveryProblem,
    format,
    i18n::LocalizedText,
    locate_error,
    resources::FileScope,
    storage_summary::{StorageField, StorageFileSummary},
    t,
};
use culprit_protocol::{
    CollectionStop, CollectionTarget, DatasetFields, ObservationReadContext, captured_snapshot::CapturedSnapshotRead,
};

use super::{
    OperationalSpace, SpaceAllocationKind, StoragePopulation,
    allocations::{tempdb_log_explanation, tempdb_log_free_bytes},
};
use crate::{
    facts::snapshot::OwnSource,
    resources::files::{MssqlDatabaseFile, StorageFileSizeBasis},
    storage_file_census,
};

pub const REPORT_TITLE: culprit_check_kit::sections::SectionTitle =
    culprit_check_kit::sections::SectionTitle::new(culprit_model::catalog_key!("view.storage.title"));

pub const MAX_STORAGE_ENTRIES: usize = 256;

pub use culprit_mssql_portable::reports::storage::StorageEntry;

pub type StorageReport = culprit_mssql_portable::reports::storage::StorageReport<
    culprit_protocol::CollectionTarget,
    culprit_protocol::ObservationReadContext,
>;

pub use super::read::{StorageObservationRow, StorageRow};
use super::read::{StorageRead, StorageSource};

/// The files and spaces of one saved capture. A capture without a source of either is another kind of read.
pub fn explain_captured<Source: OwnSource + StorageSource>(
    read: &CapturedSnapshotRead<Source, Source::Row>,
) -> Result<StorageReport> {
    if read.description.operational_header().is_none_or(|header| {
        header.dataset != DatasetFields::Operational
            || !header.sources.iter().any(|source| StorageRead::recognizes(&source.source))
    }) {
        return Err(DeliveryProblem::UnsupportedSchema.error());
    }
    if !read.is_valid() {
        return Err(locate_error!(CollectionStop::InvalidPage.error()));
    }
    explain(&StorageRead::from_source(&read.description, &read.observations, read.read_complete)?)
}

pub fn explain(read: &StorageRead) -> Result<StorageReport> {
    if !read.is_valid() {
        return Err(locate_error!(CollectionStop::InvalidPage.error()));
    }
    let rows: Vec<_> = read.observations.iter().map(|row| row.storage_row()).collect();
    let file_summary = read.file_census().and_then(|census| storage_file_census::explain(&census));
    render(read.target.clone(), read.context.clone(), &read.sources, &rows, read.read_complete, file_summary)
}

fn render(
    target: CollectionTarget,
    context: ObservationReadContext,
    native_sources: &[StateSourceCoverage],
    observations: &[StorageObservationRow<'_>],
    read_complete: bool,
    file_summary: Option<Box<StorageFileSummary>>,
) -> Result<StorageReport> {
    let native_rows = native_sources
        .iter()
        .try_fold(0u32, |total, source| total.checked_add(source.records))
        .ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))?;
    let observed_rows = observations.len() as u32;
    let entries = observations.iter().take(MAX_STORAGE_ENTRIES).map(render_entry).collect::<Vec<_>>();
    let entries_limited = observations.len() > entries.len();
    let mut limitations =
        vec![t!("view.storage.limit.population"), t!("view.storage.limit.files"), t!("view.storage.limit.growth")];
    if !read_complete {
        limitations.push(t!("view.storage.limit.read"));
    }
    if entries_limited {
        limitations.push(t!("view.storage.limit.presentation"));
    }
    let state = if native_sources.iter().all(|source| source.state == SourceState::NotApplicable) {
        SourceState::NotApplicable
    } else if native_sources.iter().all(|source| source.state == SourceState::Unavailable) {
        SourceState::Unavailable
    } else if !read_complete
        || native_sources.iter().any(|source| matches!(source.state, SourceState::Partial | SourceState::Unavailable))
    {
        SourceState::Partial
    } else if observed_rows == 0 {
        SourceState::Empty
    } else {
        SourceState::Collected
    };
    let sources = source_outcomes(native_sources, observations.iter().map(|row| row.source), read_complete)?;
    Ok(StorageReport {
        target,
        context,
        native_sources: native_sources.to_vec(),
        sources,
        source_state: state,
        read_complete,
        native_rows,
        observed_rows,
        presented_rows: entries.len() as u32,
        entries_limited,
        file_summary,
        title: REPORT_TITLE.display(),
        summary: if observed_rows == 0 {
            t!("view.storage.summary.unavailable")
        } else {
            t!("view.storage.summary.recorded")
        },
        limitations,
        entries,
    })
}

/// Keep coverage for the whole native population, independently of the presentation cap.
pub(super) fn source_outcomes<'a>(
    native: &[StateSourceCoverage],
    observations: impl IntoIterator<Item = &'a str>,
    read_complete: bool,
) -> Result<Vec<SourceOutcome>> {
    let mut population = culprit_protocol::captured_snapshot::population::SourcePopulation::new(native)?;
    for source in observations {
        population.claim(source)?;
    }
    population
        .into_source_counts()
        .into_iter()
        .map(|(source, rows)| {
            let missing = source.state.has_read_gap(read_complete && rows == source.records as usize);
            Ok(SourceOutcome {
                source: source.source_id()?,
                state: if missing { SourceState::Partial } else { source.state },
                reason: (if missing {
                    Some(culprit_model::message!("view.storage.limit.read"))
                } else {
                    source.failure_message(|_| culprit_model::message!("view.storage.summary.unavailable"))
                })
                .map(LocalizedText::new),
            })
        })
        .collect()
}

fn render_entry(row: &StorageObservationRow<'_>) -> StorageEntry {
    match row.row {
        StorageRow::DatabaseFile(file) => database_file_entry(row.source, row.key, file),
        StorageRow::OperationalSpace(space) => operational_space_entry(row.source, row.key, space),
    }
}

fn database_file_entry(source: &str, key: &str, file: &MssqlDatabaseFile) -> StorageEntry {
    let fields = vec![
        field("observed_at", t!("view.storage.field.observed_at"), Some(file.observed_at.clone())),
        field("file_id", t!("view.storage.field.file_id"), Some(file.file_id.clone())),
        field("native_type", t!("view.storage.field.native_type"), Some(file.native_type.clone())),
        field("native_state", t!("view.storage.field.native_state"), Some(file.native_state.clone())),
        field("type_description", t!("view.storage.field.type_description"), file.type_description.clone()),
        field("state_description", t!("view.storage.field.state_description"), file.state_description.clone()),
        number("size_pages", t!("view.storage.field.size_pages"), Some(file.size_pages)),
        field(
            "page_size_bytes",
            t!("view.storage.field.page_size_bytes"),
            Some(format::digits(file.page_size_bytes.to_string())),
        ),
        number("used_pages", t!("view.storage.field.used_pages"), file.used_pages),
        field("maximum_size_pages", t!("view.storage.field.maximum_size_pages"), Some(file.maximum_size_pages.clone())),
        field("growth", t!("view.storage.field.growth"), Some(file.growth.into())),
        boolean("growth_is_percent", t!("view.storage.field.growth_is_percent"), file.growth_is_percent),
        boolean("is_read_only", t!("view.storage.field.is_read_only"), file.is_read_only),
        boolean("filegroup_read_only", t!("view.storage.field.filegroup_read_only"), file.filegroup_read_only),
        boolean("is_sparse", t!("view.storage.field.is_sparse"), file.is_sparse),
        boolean("database_is_snapshot", t!("view.storage.field.database_is_snapshot"), file.database_is_snapshot),
    ];
    StorageEntry {
        source: source.to_owned(),
        observation_key: key.to_owned(),
        scope: FileScope::Database,
        title: file.logical_name.clone(),
        explanation: basis(file.size_basis),
        fields,
    }
}

fn operational_space_entry(source: &str, key: &str, space: &OperationalSpace) -> StorageEntry {
    let title = if space.population == StoragePopulation::SharedTempdbTransactionLog {
        t!("view.storage.temp_log.title")
    } else {
        space.native_name.clone().unwrap_or_else(|| population(space.population))
    };
    let explanation = if space.population == StoragePopulation::SharedTempdbTransactionLog {
        tempdb_log_explanation(space)
    } else {
        population(space.population)
    };
    StorageEntry {
        source: source.to_owned(),
        observation_key: key.to_owned(),
        scope: space.scope,
        title,
        explanation,
        fields: allocation_fields(space),
    }
}

fn field(key: &str, label: String, value: Option<String>) -> StorageField {
    StorageField { key: key.into(), label, value }
}

fn number(key: &str, label: String, value: Option<Counter>) -> StorageField {
    field(key, label, value.map(|value| format::digits(value.into())))
}

fn boolean(key: &str, label: String, value: Option<bool>) -> StorageField {
    field(key, label, value.map(|v| if v { t!("view.storage.yes") } else { t!("view.storage.no") }))
}

fn allocation_fields(space: &OperationalSpace) -> Vec<StorageField> {
    let mut fields = vec![
        field("observed_at", t!("view.storage.field.observed_at"), Some(space.observed_at.clone())),
        number("total_bytes", t!("view.storage.field.total_bytes"), space.total_bytes),
        number("used_bytes", t!("view.storage.field.used_bytes"), space.used_bytes),
        number("limit_bytes", t!("view.storage.field.limit_bytes"), space.limit_bytes),
        boolean("growth_enabled", t!("view.storage.field.growth_enabled"), space.growth_enabled),
        field("reuse_wait", t!("view.storage.field.reuse_wait"), space.reuse_wait.clone()),
    ];
    if space.population == StoragePopulation::SharedTempdbDataFiles {
        for (kind, key, label) in [
            (SpaceAllocationKind::UserObjects, "user_bytes", t!("view.storage.field.user_bytes")),
            (SpaceAllocationKind::InternalObjects, "internal_bytes", t!("view.storage.field.internal_bytes")),
            (SpaceAllocationKind::VersionStore, "version_bytes", t!("view.storage.field.version_bytes")),
        ] {
            fields.push(number(
                key,
                label,
                space.parts.iter().find(|part| part.kind == kind).and_then(|part| part.bytes),
            ));
        }
    } else if space.population == StoragePopulation::SharedTempdbTransactionLog {
        fields.push(number(
            "allocated_free_bytes",
            t!("view.storage.temp_log.field.free_bytes"),
            tempdb_log_free_bytes(space),
        ));
    }
    fields
}

fn population(population: StoragePopulation) -> String {
    match population {
        StoragePopulation::DatabaseTransactionLog => t!("view.storage.population.log"),
        StoragePopulation::WritableOnlineDataFilegroups => t!("view.storage.population.writable"),
        StoragePopulation::SharedTempdbDataFiles => t!("view.storage.population.temp"),
        StoragePopulation::SharedTempdbTransactionLog => t!("view.storage.population.temp_log"),
    }
}

fn basis(basis: StorageFileSizeBasis) -> String {
    match basis {
        StorageFileSizeBasis::Allocated => t!("view.storage.basis.allocated"),
        StorageFileSizeBasis::ContainerUsed => t!("view.storage.basis.container"),
        StorageFileSizeBasis::SnapshotMaximum => t!("view.storage.basis.snapshot"),
        StorageFileSizeBasis::Unknown => t!("view.storage.basis.unknown"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{DatabaseIdentity, ErrorCode, FileKind};
    use culprit_protocol::{NativeReadContext, SourcePartition};

    fn target() -> CollectionTarget {
        DatabaseIdentity::server(crate::ID, "shop", "sql.internal", 1433, None).into()
    }

    fn context() -> ObservationReadContext {
        ObservationReadContext::Native {
            context: Box::new(NativeReadContext {
                target: target(),
                partition: SourcePartition::Target,
                observed_from: "2026-01-01T00:00:00Z".into(),
                observed_until: "2026-01-01T00:00:01Z".into(),
                database_writable: Some(true),
            }),
        }
    }

    fn log_space() -> OperationalSpace {
        OperationalSpace {
            kind: FileKind::Log,
            population: StoragePopulation::DatabaseTransactionLog,
            observed_at: "2026-01-01T00:00:00Z".into(),
            database: Some("shop".into()),
            scope: FileScope::Database,
            native_name: None,
            total_bytes: Some(Counter::new(1_048_576)),
            used_bytes: Some(Counter::new(524_288)),
            limit_bytes: None,
            growth_enabled: Some(true),
            reuse_wait: Some("NOTHING".into()),
            parts: vec![],
        }
    }

    /// A complete read of these sources, with `rows` log files from the first of them.
    fn read(sources: &[StateSourceCoverage], rows: usize) -> StorageReport {
        let space = log_space();
        let keys = (0..rows).map(|n| n.to_string()).collect::<Vec<_>>();
        let rows = keys.iter().map(|key| StorageObservationRow {
            source: "log-space",
            key,
            row: StorageRow::OperationalSpace(&space),
        });
        render(target(), context(), sources, &rows.collect::<Vec<_>>(), true, None).unwrap()
    }

    #[test]
    fn a_storage_read_names_each_of_its_own_sources_once() {
        use crate::pressure_checks::allocation::{FILE_CAPACITY_SOURCE, LOG_CAPACITY_SOURCE};
        let accepted = |target: CollectionTarget, sources: &[StateSourceCoverage], rows: &[&str]| {
            let space = log_space();
            let rows = rows.iter().map(|&source| {
                Some(StorageObservationRow { source, key: "1", row: StorageRow::OperationalSpace(&space) })
            });
            crate::resources::space::read::is_valid(&target, &context(), sources, rows, true)
        };
        let collected = |source: &str, rows| StateSourceCoverage::collected(source.into(), rows);
        let own = collected(LOG_CAPACITY_SOURCE, 1);
        assert!(accepted(target(), std::slice::from_ref(&own), &[LOG_CAPACITY_SOURCE]));
        assert!(accepted(target(), &[own.clone(), collected(FILE_CAPACITY_SOURCE, 0)], &[LOG_CAPACITY_SOURCE]));
        assert!(!accepted(target(), &[], &[]));
        assert!(!accepted(target(), &[own.clone(), own.clone()], &[LOG_CAPACITY_SOURCE]));
        assert!(!accepted(target(), &[own.clone(), collected("another-source", 0)], &[LOG_CAPACITY_SOURCE]));
        let mut damaged = own.clone();
        damaged.complete_scope = false;
        assert!(!accepted(target(), &[damaged], &[LOG_CAPACITY_SOURCE]), "it can't be collected and incomplete");
        assert!(!accepted(target(), std::slice::from_ref(&own), &[]), "a row is missing from a finished read");
        assert!(!accepted(target(), std::slice::from_ref(&own), &[FILE_CAPACITY_SOURCE]));
        let another = DatabaseIdentity::server(crate::ID, "orders", "sql.internal", 1433, None).into();
        assert!(!accepted(another, &[own], &[LOG_CAPACITY_SOURCE]));
    }

    #[test]
    fn a_source_that_could_not_be_read_is_not_an_empty_one() {
        let log = |rows| StateSourceCoverage::collected("log-space".into(), rows);
        let denied = |source: &str| StateSourceCoverage::unavailable(source.into(), ErrorCode::PermissionDenied, None);
        let absent = |source: &str| StateSourceCoverage::not_applicable(source.into());
        for (sources, rows, state) in [
            (vec![log(1)], 1, SourceState::Collected),
            (vec![log(0)], 0, SourceState::Empty),
            (vec![log(1), denied("file-space")], 1, SourceState::Partial),
            (vec![log(1), absent("file-space")], 1, SourceState::Collected),
            (vec![denied("log-space"), denied("file-space")], 0, SourceState::Unavailable),
            (vec![absent("log-space"), absent("file-space")], 0, SourceState::NotApplicable),
            (vec![absent("log-space"), denied("file-space")], 0, SourceState::Partial),
        ] {
            let report = read(&sources, rows);
            assert_eq!(report.source_state, state, "{sources:?}");
            let recorded = report.summary == t!("view.storage.summary.recorded");
            assert_eq!(recorded, rows > 0, "{sources:?}");
        }
    }

    #[test]
    fn a_report_that_shows_only_the_first_files_says_so() {
        for (rows, cut) in [(MAX_STORAGE_ENTRIES, false), (MAX_STORAGE_ENTRIES + 1, true)] {
            let report = read(&[StateSourceCoverage::collected("log-space".into(), rows as u32)], rows);
            assert_eq!(report.presented_rows as usize, MAX_STORAGE_ENTRIES);
            assert_eq!(report.entries_limited, cut);
            assert_eq!(report.limitations.contains(&t!("view.storage.limit.presentation")), cut);
        }
    }

    #[test]
    fn renders_database_log_and_partial_read_limitations() {
        let space = log_space();
        let coverage = StateSourceCoverage::collected("log-space".into(), 2);
        let report = render(
            target(),
            context(),
            &[coverage],
            &[StorageObservationRow { source: "log-space", key: "k1", row: StorageRow::OperationalSpace(&space) }],
            false,
            None,
        )
        .unwrap();
        assert_eq!(report.source_state, SourceState::Partial);
        assert_eq!(report.entries.len(), 1);
        assert_eq!(report.entries[0].title, t!("view.storage.population.log"));
        assert!(report.limitations.contains(&t!("view.storage.limit.read")));
    }
}
