//! Targeted file statistics shared by interactive storage analysis and raw collection.
use crate::row::NativeRow;
use crate::row::{integer, invalid_data, optional_integer, optional_signed_integer, optional_text};
use crate::session::{ReadError, SqlServerSession};
use culprit_model::resources::{FileIo, FileIoCounters, FileScope, FileSize, FileSizeLimit};
use culprit_model::{Counter, FileKind, ResetMarker, Result};
use culprit_protocol::CollectionStop;
use std::collections::BTreeSet;

pub mod context;
#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
pub mod sql;

pub const MAX_NATIVE_FILES: usize = 10_000;
const MAX_DISPLAY_FILES: usize = 24;
const BYTES_PER_FILE_PAGE: u64 = 8192;
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Selection {
    Database,
    DatabaseAndSharedTempdb,
    /// Explicit qualified pool owner only; native database IDs remain pool-local.
    Pool,
}
pub async fn read<R: SqlServerSession>(
    reader: &mut R,
    selection: Selection,
    limit: usize,
) -> Result<Vec<FileIoCounters>> {
    if selection == Selection::Pool {
        return Err(invalid_data());
    }
    read_scoped(reader, selection, limit, None).await
}
pub async fn read_pool<R: SqlServerSession>(
    reader: &mut R,
    limit: usize,
    owner: &crate::resources::reads::history::pool::native::Context,
) -> Result<Vec<FileIoCounters>> {
    read_scoped(reader, Selection::Pool, limit, Some(owner)).await
}
async fn read_scoped<R: SqlServerSession>(
    reader: &mut R,
    selection: Selection,
    limit: usize,
    pool: Option<&crate::resources::reads::history::pool::native::Context>,
) -> Result<Vec<FileIoCounters>> {
    let limit = limit.min(MAX_NATIVE_FILES);
    let rows = reader.query(&sql::statement(selection), vec![], limit + 1).await.map_err(ReadError::into_error)?;
    if rows.len() > limit {
        return Err(CollectionStop::RowLimit.error());
    }
    let mut identities = BTreeSet::new();
    let mut native_context = None;
    rows.iter()
        .map(|row| {
            if let Some(owner) = pool
                && !owner.accepts_profile(row)?
            {
                return Err(CollectionStop::SourceChanged.error());
            }
            let context = context::NativeContext::decode(row)?;
            if native_context.as_ref().is_some_and(|previous| previous != &context) {
                return Err(invalid_data());
            }
            let counters = decode(row, &context)?;
            native_context = Some(context);
            if !identities.insert((counters.native_database_id.clone(), counters.file_id.clone())) {
                return Err(invalid_data());
            }
            Ok(counters)
        })
        .collect()
}
fn decode(row: &NativeRow, context: &context::NativeContext) -> Result<FileIoCounters> {
    let native_type = optional_text(row, "native_type")?;
    if native_type.as_ref().is_some_and(|value| value.parse::<u32>().is_err()) {
        return Err(invalid_data());
    }
    let shared = match integer(row, "shared")? {
        0 => false,
        1 => true,
        _ => return Err(invalid_data()),
    };
    let temporary = crate::row::boolean(row, "temporary")?;
    let cache = crate::row::boolean(row, "cache")?;
    let kind = match (native_type.as_deref(), temporary) {
        (Some("1"), _) => FileKind::Log,
        (Some("0"), true) => FileKind::Temp,
        (Some("0"), false) => FileKind::Data,
        _ => FileKind::Other,
    };
    let counter = |name| Counter::from_i64(integer(row, name)?).ok_or_else(invalid_data);
    let optional_counter =
        |name| optional_integer(row, name)?.map(|value| Counter::from_i64(value).ok_or_else(invalid_data)).transpose();
    let counters = FileIoCounters {
        context: context.accounting(row, kind)?,
        native_database_id: integer(row, "database_id")?.to_string(),
        database: optional_text(row, "database_name")?,
        file_id: integer(row, "file_id")?.to_string(),
        native_name: optional_text(row, "file_name")?,
        native_type,
        kind,
        scope: if shared || cache { FileScope::Server } else { FileScope::Database },
        reset: ResetMarker::Unknown,
        reads: counter("reads")?,
        read_ms: Some(counter("read_ms")?),
        queued_read_ms: optional_counter("queued_read_ms")?,
        read_bytes: Some(counter("read_bytes")?),
        writes: counter("writes")?,
        write_ms: Some(counter("write_ms")?),
        queued_write_ms: optional_counter("queued_write_ms")?,
        write_bytes: Some(counter("write_bytes")?),
        logical_size: logical_size(row)?,
        maximum_size: maximum_size(row)?,
        size_on_disk_bytes: Some(counter("size_on_disk_bytes")?),
        sample_uptime_ms: Some(counter("sample_ms")?),
    };
    if !counters.is_valid() {
        return Err(invalid_data());
    }
    Ok(counters)
}

fn logical_size(row: &NativeRow) -> Result<Option<FileSize>> {
    // This sentinel belongs specifically to sys.database_files.size. A generic measured zero remains bytes=0.
    // https://learn.microsoft.com/sql/relational-databases/system-catalog-views/sys-database-files-transact-sql
    match optional_signed_integer(row, "logical_pages")? {
        None => Ok(None),
        Some(0) => Ok(Some(FileSize::NotApplicable)),
        Some(pages) => Ok(Some(FileSize::Bytes { bytes: file_bytes(pages)? })),
    }
}

fn maximum_size(row: &NativeRow) -> Result<Option<FileSizeLimit>> {
    match optional_signed_integer(row, "maximum_pages")? {
        None => Ok(None),
        Some(-1) => Ok(Some(FileSizeLimit::Unlimited)),
        Some(0) => Ok(Some(FileSizeLimit::NoGrowth)),
        Some(pages) => Ok(Some(FileSizeLimit::Bytes { bytes: file_bytes(pages)? })),
    }
}

fn file_bytes(pages: i64) -> Result<culprit_model::Counter> {
    // The catalog exposes int pages, not bigint bytes. Reject malformed native values before multiplication.
    let pages = crate::row::narrow::<u64>(crate::row::narrow::<i32>(pages)?)?;
    pages.checked_mul(BYTES_PER_FILE_PAGE).map(culprit_model::Counter::new).ok_or_else(invalid_data)
}
pub fn display(rows: &[FileIoCounters]) -> Vec<FileIo> {
    let number = |value: Counter| value.get() as f64;
    let mut files: Vec<_> = rows
        .iter()
        .filter(|row| row.reads.get() != 0 || row.writes.get() != 0)
        .map(|row| FileIo {
            context: row.context.clone(),
            name: row.native_name.clone().unwrap_or_else(|| row.file_id.clone()),
            name_token: None,
            kind: row.kind,
            database: row.database.clone(),
            reads: number(row.reads),
            read_ms: row.read_ms.map(number),
            queued_read_ms: row.queued_read_ms,
            read_bytes: row.read_bytes.map(number),
            writes: number(row.writes),
            write_ms: row.write_ms.map(number),
            queued_write_ms: row.queued_write_ms,
            write_bytes: row.write_bytes.map(number),
            logical_size: row.logical_size.clone(),
            maximum_size: row.maximum_size.clone(),
            scope: Some(row.scope),
            stats_reset: None,
            write_operation: None,
        })
        .collect();
    let stall = |file: &FileIo| file.read_ms.unwrap_or_default() + file.write_ms.unwrap_or_default();
    files.sort_by(|a, b| {
        stall(b).total_cmp(&stall(a)).then_with(|| a.database.cmp(&b.database)).then_with(|| a.name.cmp(&b.name))
    });
    files.truncate(MAX_DISPLAY_FILES);
    files
}

#[cfg(test)]
mod tests;
