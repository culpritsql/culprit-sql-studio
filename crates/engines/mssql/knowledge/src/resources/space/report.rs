//! Exact allocation and catalog-file evidence is informational; unlike populations are never added together.
use culprit_model::{
    Result, SourceOutcome, SourceState, StateSourceCoverage, format,
    i18n::LocalizedText,
    locate_error,
    resources::FileScope,
    storage_summary::{StorageField, StorageFileSummary},
    t,
};
use culprit_protocol::{CollectionStop, CollectionTarget, ObservationReadContext};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use super::{
    OperationalSpace, SpaceAllocationKind, StoragePopulation,
    allocations::{tempdb_log_explanation, tempdb_log_free_bytes},
};
use crate::resources::files::{MssqlDatabaseFile, StorageFileSizeBasis};

pub const MAX_STORAGE_ENTRIES: usize = 256;

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct StorageEntry {
    pub source: String,
    pub observation_key: String,
    pub scope: FileScope,
    pub title: String,
    pub explanation: String,
    pub fields: Vec<StorageField>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct StorageReport {
    pub target: CollectionTarget,
    pub context: ObservationReadContext,
    pub native_sources: Vec<StateSourceCoverage>,
    pub sources: Vec<SourceOutcome>,
    pub source_state: SourceState,
    pub read_complete: bool,
    pub native_rows: u32,
    pub observed_rows: u32,
    pub presented_rows: u32,
    pub entries_limited: bool,
    pub file_summary: Option<Box<StorageFileSummary>>,
    pub title: String,
    pub summary: String,
    pub limitations: Vec<String>,
    pub entries: Vec<StorageEntry>,
}

#[derive(Clone, Copy)]
pub enum StorageRow<'a> {
    DatabaseFile(&'a MssqlDatabaseFile),
    OperationalSpace(&'a OperationalSpace),
}

pub struct StorageObservationRow<'a> {
    pub source: &'a str,
    pub key: &'a str,
    pub row: StorageRow<'a>,
}

pub fn render(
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
    let sources = native_sources
        .iter()
        .map(|source| {
            let rows = observations.iter().filter(|row| row.source == source.source).count() as u32;
            let missing = matches!(source.state, SourceState::Collected | SourceState::Empty | SourceState::Partial)
                && (!read_complete || rows != source.records);
            Ok(SourceOutcome {
                source: source.source_id()?,
                state: if missing { SourceState::Partial } else { source.state },
                reason: (if missing {
                    Some(t!("view.storage.limit.read"))
                } else if let Some(stop) = source.stopped {
                    Some(stop.error().message)
                } else if source.error_code.is_some() {
                    Some(t!("view.storage.summary.unavailable"))
                } else {
                    None
                })
                .map(LocalizedText::raw),
            })
        })
        .collect::<Result<Vec<_>>>()?;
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
        title: t!("view.storage.title"),
        summary: if observed_rows == 0 {
            t!("view.storage.summary.unavailable")
        } else {
            t!("view.storage.summary.recorded")
        },
        limitations,
        entries,
    })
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
        number("size_pages", t!("view.storage.field.size_pages"), &Some(file.size_pages.clone())),
        field(
            "page_size_bytes",
            t!("view.storage.field.page_size_bytes"),
            Some(format::digits(file.page_size_bytes.to_string())),
        ),
        number("used_pages", t!("view.storage.field.used_pages"), &file.used_pages),
        field("maximum_size_pages", t!("view.storage.field.maximum_size_pages"), Some(file.maximum_size_pages.clone())),
        field("growth", t!("view.storage.field.growth"), Some(file.growth.clone())),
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

fn number(key: &str, label: String, value: &Option<String>) -> StorageField {
    field(key, label, value.clone().map(format::digits))
}

fn boolean(key: &str, label: String, value: Option<bool>) -> StorageField {
    field(key, label, value.map(|v| if v { t!("view.storage.yes") } else { t!("view.storage.no") }))
}

fn allocation_fields(space: &OperationalSpace) -> Vec<StorageField> {
    let mut fields = vec![
        field("observed_at", t!("view.storage.field.observed_at"), Some(space.observed_at.clone())),
        number("total_bytes", t!("view.storage.field.total_bytes"), &space.total_bytes),
        number("used_bytes", t!("view.storage.field.used_bytes"), &space.used_bytes),
        number("limit_bytes", t!("view.storage.field.limit_bytes"), &space.limit_bytes),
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
                &space.parts.iter().find(|part| part.kind == kind).and_then(|part| part.bytes.clone()),
            ));
        }
    } else if space.population == StoragePopulation::SharedTempdbTransactionLog {
        fields.push(number(
            "allocated_free_bytes",
            t!("view.storage.temp_log.field.free_bytes"),
            &tempdb_log_free_bytes(space),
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
    use culprit_model::{DatabaseIdentity, FileKind};
    use culprit_protocol::{NativeReadContext, SourcePartition};

    #[test]
    fn renders_database_log_and_partial_read_limitations() {
        let target: CollectionTarget = DatabaseIdentity::server(crate::ID, "shop", "sql.internal", 1433, None).into();
        let context = ObservationReadContext::Native {
            context: Box::new(NativeReadContext {
                target: target.clone(),
                partition: SourcePartition::Target,
                observed_from: "2026-01-01T00:00:00Z".into(),
                observed_until: "2026-01-01T00:00:01Z".into(),
                database_writable: Some(true),
            }),
        };
        let space = OperationalSpace {
            kind: FileKind::Log,
            population: StoragePopulation::DatabaseTransactionLog,
            observed_at: "2026-01-01T00:00:00Z".into(),
            database: Some("shop".into()),
            scope: FileScope::Database,
            native_name: None,
            total_bytes: Some("1048576".into()),
            used_bytes: Some("524288".into()),
            limit_bytes: None,
            growth_enabled: Some(true),
            reuse_wait: Some("NOTHING".into()),
            parts: vec![],
        };
        let coverage = StateSourceCoverage::collected("log-space".into(), 2);
        let report = render(
            target,
            context,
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
