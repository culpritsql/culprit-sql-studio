//! File totals describe only a complete native catalog census of the selected database.
use culprit_model::file_kind::FileKind;
use culprit_model::storage_summary::{StorageField, StorageFileSummary};
use culprit_model::time::canonical_time;
use culprit_model::{SourceState, StateSourceCoverage, format, t};
use culprit_protocol::{CollectionTarget, ObservationReadContext, SourcePartition};

use crate::resources::{
    files::{MssqlDatabaseFile, StorageFileSizeBasis},
    space::{
        StoragePopulation,
        read::{StorageEvidence, StorageRead, StorageRow},
    },
};

impl<Sample: StorageEvidence> StorageRead<Sample> {
    pub fn file_census(&self) -> Option<Read<'_>> {
        let source = self
            .sources
            .iter()
            .find(|source| source.source == crate::pressure_checks::allocation::FILE_CAPACITY_SOURCE)?;
        let rows = self
            .observations
            .iter()
            .filter(|row| row.sample_identity().source.as_str() == source.source)
            .map(|row| match row.storage_row().map(|point| point.row) {
                Some(StorageRow::DatabaseFile(file)) => Row::File(File {
                    kind: file.kind,
                    observed_at: &file.observed_at,
                    database_id: &file.native_database_id,
                    allocated_size: file.size_basis == StorageFileSizeBasis::Allocated,
                    size_pages: &file.size_pages,
                    used_pages: file.used_pages.as_deref(),
                }),
                Some(StorageRow::OperationalSpace(space))
                    if space.population == StoragePopulation::WritableOnlineDataFilegroups =>
                {
                    Row::WritableDataFilegroups { observed_at: &space.observed_at }
                }
                _ => Row::Other,
            })
            .collect();
        Some(Read { target: &self.target, context: &self.context, source, rows })
    }
}

#[derive(Clone, Copy)]
pub struct File<'a> {
    pub kind: FileKind,
    pub observed_at: &'a str,
    pub database_id: &'a str,
    pub allocated_size: bool,
    pub size_pages: &'a str,
    pub used_pages: Option<&'a str>,
}

pub enum Row<'a> {
    File(File<'a>),
    WritableDataFilegroups { observed_at: &'a str },
    Other,
}

pub struct Read<'a> {
    pub target: &'a CollectionTarget,
    pub context: &'a ObservationReadContext,
    pub source: &'a StateSourceCoverage,
    pub rows: Vec<Row<'a>>,
}

pub struct Totals<'a> {
    pub observed_at: String,
    pub database_id: &'a str,
    pub data_files: u32,
    pub log_files: u32,
    pub other_files: u32,
    pub data_allocated_bytes: Option<String>,
    pub data_used_bytes: Option<String>,
    pub log_catalog_allocated_bytes: Option<String>,
}

pub fn explain(read: &Read<'_>) -> Option<Box<StorageFileSummary>> {
    if read.target.engine() != crate::ID {
        return None;
    }
    let database = read.target.database()?;
    let source = read.source;
    let census = read.totals();
    let mut result = StorageFileSummary {
        database: database.database.clone(),
        source: source.source.clone(),
        source_state: if census.is_some() {
            SourceState::Collected
        } else if source.state == SourceState::Unavailable || source.state == SourceState::NotApplicable {
            source.state
        } else {
            SourceState::Partial
        },
        observed_at: census.as_ref().map(|census| census.observed_at.clone()),
        native_database_id: census.as_ref().map(|census| census.database_id.to_owned()),
        data_file_count: None,
        log_file_count: None,
        other_file_count: None,
        data_allocated_bytes: None,
        data_used_bytes: None,
        log_catalog_allocated_bytes: None,
        title: t!("view.storage.file_summary.title"),
        summary: if census.is_some() {
            t!("view.storage.file_summary.recorded")
        } else {
            t!("view.storage.file_summary.unavailable")
        },
        fields: vec![],
        limitations: vec![
            t!("view.storage.file_summary.limit.types"),
            t!("view.storage.file_summary.limit.log"),
            t!("view.storage.file_summary.limit.overlap"),
            t!("view.storage.file_summary.limit.original"),
        ],
    };
    if let Some(census) = census {
        result.data_file_count = Some(census.data_files);
        result.log_file_count = Some(census.log_files);
        result.other_file_count = Some(census.other_files);
        result.data_allocated_bytes = census.data_allocated_bytes;
        result.data_used_bytes = census.data_used_bytes;
        result.log_catalog_allocated_bytes = census.log_catalog_allocated_bytes;
        if result.data_allocated_bytes.is_none()
            || result.data_used_bytes.is_none()
            || result.log_catalog_allocated_bytes.is_none()
        {
            result.limitations.push(t!("view.storage.file_summary.limit.quantities"));
        }
    }
    if read.context.native().is_none() {
        result.limitations.push(t!("view.storage.file_summary.limit.collector_clock"));
    }
    result.fields = fields(&result);
    Some(Box::new(result))
}
impl<'a> Read<'a> {
    pub fn totals(&self) -> Option<Totals<'a>> {
        let source = self.source;
        if self.target.engine() != crate::ID
            || self.target.database().is_none()
            || source.source != super::pressure_checks::allocation::FILE_CAPACITY_SOURCE
            || source.state != SourceState::Collected
            || !source.complete_scope
            || source.error_code.is_some()
            || source.stopped.is_some()
            || self.rows.len() != source.records as usize
            || self.context.native().is_some_and(|context| {
                context.partition != SourcePartition::Target && !context.has_qualified_local_owner()
            })
        {
            return None;
        }
        let first = self.rows.iter().find_map(|row| match row {
            Row::File(file) => Some(file),
            _ => None,
        })?;
        let observed_at = canonical_time(first.observed_at).ok()?;
        let same_time = |at| canonical_time(at).ok().as_deref() == Some(observed_at.as_str());
        let mut data = Vec::new();
        let mut log = Vec::new();
        let mut other = 0u32;
        for row in &self.rows {
            match row {
                Row::File(file) if file.database_id == first.database_id && same_time(file.observed_at) => {
                    match file.kind {
                        FileKind::Data => data.push(*file),
                        FileKind::Log => log.push(*file),
                        _ => other = other.checked_add(1)?,
                    }
                }
                Row::WritableDataFilegroups { observed_at } if same_time(observed_at) => (),
                _ => return None,
            }
        }
        Some(Totals {
            observed_at,
            database_id: first.database_id,
            data_files: u32::try_from(data.len()).ok()?,
            log_files: u32::try_from(log.len()).ok()?,
            other_files: other,
            data_allocated_bytes: allocated_bytes(&data),
            data_used_bytes: used_bytes(&data),
            log_catalog_allocated_bytes: allocated_bytes(&log),
        })
    }
}
fn allocated_bytes(files: &[File<'_>]) -> Option<String> {
    page_bytes(files.iter().map(|file| {
        if !file.allocated_size {
            return None;
        }
        file.size_pages.parse::<u128>().ok().filter(|pages| *pages > 0)
    }))
}
fn used_bytes(files: &[File<'_>]) -> Option<String> {
    page_bytes(files.iter().map(|file| {
        let used = file.used_pages?.parse::<u128>().ok()?;
        if file.allocated_size {
            let allocated = file.size_pages.parse::<u128>().ok()?;
            if allocated > 0 && used > allocated {
                return None;
            }
        }
        Some(used)
    }))
}
fn page_bytes(mut pages: impl Iterator<Item = Option<u128>>) -> Option<String> {
    pages
        .try_fold(0u128, |total, pages| total.checked_add(pages?))?
        .checked_mul(u128::from(MssqlDatabaseFile::PAGE_SIZE_BYTES))
        .map(|bytes| bytes.to_string())
}
fn fields(summary: &StorageFileSummary) -> Vec<StorageField> {
    vec![
        field("database", t!("view.storage.file_summary.field.database"), Some(summary.database.clone())),
        field("observed_at", t!("view.storage.file_summary.field.observed_at"), summary.observed_at.clone()),
        field(
            "native_database_id",
            t!("view.storage.file_summary.field.database_id"),
            summary.native_database_id.clone(),
        ),
        number(
            "data_file_count",
            t!("view.storage.file_summary.field.data_count"),
            &summary.data_file_count.map(|count| count.to_string()),
        ),
        number(
            "log_file_count",
            t!("view.storage.file_summary.field.log_count"),
            &summary.log_file_count.map(|count| count.to_string()),
        ),
        number(
            "other_file_count",
            t!("view.storage.file_summary.field.other_count"),
            &summary.other_file_count.map(|count| count.to_string()),
        ),
        number(
            "data_allocated_bytes",
            t!("view.storage.file_summary.field.data_allocated"),
            &summary.data_allocated_bytes,
        ),
        number("data_used_bytes", t!("view.storage.file_summary.field.data_used"), &summary.data_used_bytes),
        number(
            "log_catalog_allocated_bytes",
            t!("view.storage.file_summary.field.log_allocated"),
            &summary.log_catalog_allocated_bytes,
        ),
    ]
}

fn field(key: &str, label: String, value: Option<String>) -> StorageField {
    StorageField { key: key.into(), label, value }
}

fn number(key: &str, label: String, value: &Option<String>) -> StorageField {
    field(key, label, value.clone().map(format::digits))
}
