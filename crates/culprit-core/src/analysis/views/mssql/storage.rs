//! The source's allocation populations and visible files remain separate, exact and bounded in every consumer.
use crate::{
    SnapshotDraft as Snapshot, SourceOutcome, SourceState, StorageEntry, StorageField, StorageReport, telemetry::*,
};
use culprit_model::{Result, format, locate_error, t};
pub const MAX_STORAGE_ENTRIES: usize = 256;
mod allocations;
mod tempdb_log;
pub(crate) use allocations::AllocationEvidence;

pub fn explain_snapshot(snapshot: &Snapshot) -> Result<Option<StorageReport>> {
    crate::facts::mssql::storage_read(snapshot).map(explain).transpose()
}
pub fn explain_captured(read: &CapturedOperationalRead) -> Result<StorageReport> {
    if read.description.observation.snapshot().is_none_or(|header| {
        header.dataset != SnapshotDataset::Operational
            || !header.sources.iter().any(|source| StorageRead::recognizes(&source.source))
    }) {
        return Err(DeliveryProblem::UnsupportedSchema.error());
    }
    if !read.is_valid() {
        return Err(locate_error!(CollectionStop::InvalidPage.error()));
    }
    explain(&StorageRead::from_source(&read.description, read.observations.clone(), read.read_complete)?)
}
pub fn explain(read: &StorageRead) -> Result<StorageReport> {
    if !read.is_valid() {
        return Err(locate_error!(CollectionStop::InvalidPage.error()));
    }
    let native_rows = read
        .sources
        .iter()
        .try_fold(0u32, |total, source| total.checked_add(source.records))
        .ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))?;
    let observed_rows = read.observations.len() as u32;
    let entries = read.observations.iter().take(MAX_STORAGE_ENTRIES).map(entry).collect::<Result<Vec<_>>>()?;
    let entries_limited = read.observations.len() > entries.len();
    let mut limitations =
        vec![t!("view.storage.limit.population"), t!("view.storage.limit.files"), t!("view.storage.limit.growth")];
    if !read.read_complete {
        limitations.push(t!("view.storage.limit.read"));
    }
    if entries_limited {
        limitations.push(t!("view.storage.limit.presentation"));
    }
    let state = if read.sources.iter().all(|source| source.state == SourceState::NotApplicable) {
        SourceState::NotApplicable
    } else if read.sources.iter().all(|source| source.state == SourceState::Unavailable) {
        SourceState::Unavailable
    } else if !read.read_complete
        || read.sources.iter().any(|source| matches!(source.state, SourceState::Partial | SourceState::Unavailable))
    {
        SourceState::Partial
    } else if observed_rows == 0 {
        SourceState::Empty
    } else {
        SourceState::Collected
    };
    Ok(StorageReport {
        target: read.target.clone(),
        context: read.context.clone(),
        native_sources: read.sources.clone(),
        sources: read
            .sources
            .iter()
            .map(|source| {
                let rows = read.observations.iter().filter(|row| row.source == source.source).count() as u32;
                let missing =
                    matches!(source.state, SourceState::Collected | SourceState::Empty | SourceState::Partial)
                        && (!read.read_complete || rows != source.records);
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
                    .map(crate::LocalizedText::raw),
                })
            })
            .collect::<Result<Vec<_>>>()?,
        source_state: state,
        read_complete: read.read_complete,
        native_rows,
        observed_rows,
        presented_rows: entries.len() as u32,
        entries_limited,
        file_summary: crate::analysis::views::mssql::file_summary::explain(read),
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
pub(crate) fn field(key: &str, label: String, value: Option<String>) -> StorageField {
    StorageField { key: key.into(), label, value }
}
pub(crate) fn number(key: &str, label: String, value: &Option<String>) -> StorageField {
    field(key, label, value.clone().map(format::digits))
}
pub(crate) fn boolean(key: &str, label: String, value: Option<bool>) -> StorageField {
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
            &tempdb_log::free_bytes(space),
        ));
    }
    fields
}
fn entry(row: &crate::Observation) -> Result<StorageEntry> {
    if let Some(entry) = crate::analysis::views::mssql::storage_files::database_file_entry(row) {
        return Ok(entry);
    }
    let crate::ObservationBody::OperationalSpace(space) = &row.body else {
        return Err(locate_error!(CollectionStop::InvalidPage.error()));
    };
    let (scope, title, explanation, fields) = (
        space.scope,
        if space.population == StoragePopulation::SharedTempdbTransactionLog {
            t!("view.storage.temp_log.title")
        } else {
            space.native_name.clone().unwrap_or_else(|| population(space.population))
        },
        if space.population == StoragePopulation::SharedTempdbTransactionLog {
            tempdb_log::explanation(space)
        } else {
            population(space.population)
        },
        allocation_fields(space),
    );
    Ok(StorageEntry {
        source: row.source.to_string(),
        observation_key: row.key.clone(),
        scope,
        title,
        explanation,
        fields,
    })
}
fn population(population: StoragePopulation) -> String {
    match population {
        StoragePopulation::DatabaseTransactionLog => t!("view.storage.population.log"),
        StoragePopulation::WritableOnlineDataFilegroups => t!("view.storage.population.writable"),
        StoragePopulation::SharedTempdbDataFiles => t!("view.storage.population.temp"),
        StoragePopulation::SharedTempdbTransactionLog => t!("view.storage.population.temp_log"),
    }
}

#[cfg(test)]
pub(crate) mod tests;
