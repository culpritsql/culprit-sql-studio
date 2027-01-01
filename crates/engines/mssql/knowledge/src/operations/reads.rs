//! Native operational facts, without localized space names or inferred counter epochs.
pub mod cdc;
pub mod change_capture;
pub mod change_feed;
pub mod cleanup;
pub mod current;
pub mod open_transactions;
pub mod point;
pub mod queues;
pub mod version_store;
pub use crate::operations::storage::OperationalRows as Facts;
use crate::operations::storage::SequenceReading;
use crate::resources::files::MssqlDatabaseFile;
use crate::resources::space::{SpaceReading, StoragePopulation};
use crate::row::{integer, invalid_data};
use crate::session::{ReadError, SqlServerSession};
use crate::sql_parameter::SqlParameter;
use culprit_model::Result;
use culprit_protocol::CollectionStop;
pub const MAX_OPERATION_ROWS: usize = 10_000;
#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
pub mod log;
pub mod suspect_pages;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Log,
    Filegroups,
    Temp,
    TempLog,
    Sequences,
    SuspectPages,
}
impl Kind {
    // The shared log requires the explicit instance-qualified source, never an extra database scan read.
    pub const SCAN: [Self; 5] = [Self::Log, Self::Filegroups, Self::Temp, Self::Sequences, Self::SuspectPages];
    pub fn source(self) -> &'static culprit_model::Source {
        match self {
            Self::Log | Self::TempLog => &crate::sources::LOG_CAPACITY,
            Self::Filegroups => &crate::sources::FILE_CAPACITY,
            Self::Temp => &crate::sources::TEMP_CAPACITY,
            Self::Sequences => &crate::sources::SEQUENCE_CAPACITY,
            Self::SuspectPages => &crate::sources::SUSPECT_PAGES,
        }
    }
    pub fn sql(self) -> String {
        match self {
            Self::Log | Self::TempLog => serial_select(&log::query(self)),
            Self::Filegroups => files_sql(),
            Self::Temp => serial_select(TEMP_SQL),
            Self::Sequences => sequences_sql(),
            Self::SuspectPages => suspect_pages::query(),
        }
    }
}
// Builders return complete executable SQL. A read owner must not append syntax after a batch.
fn serial_select(select: &str) -> String {
    format!("{select} OPTION(MAXDOP 1)")
}

pub async fn read<R: SqlServerSession>(io: &mut R, kind: Kind, limit: usize) -> Result<Facts> {
    if kind == Kind::TempLog {
        if limit == 0 {
            return Err(CollectionStop::RowLimit.error());
        }
        log::require_tempdb_layout(io).await?;
    }
    let sql = kind.sql();
    let limit = limit.min(MAX_OPERATION_ROWS);
    if kind == Kind::Sequences && limit == 0 {
        return Err(CollectionStop::RowLimit.error());
    }
    // The server itself keeps the first sequences, and counts the others.
    let parameters = if kind == Kind::Sequences { vec![SqlParameter::Integer(limit as i64)] } else { vec![] };
    let rows = io.query(&sql, parameters, limit + 1).await.map_err(ReadError::into_error)?;
    if rows.len() > limit {
        return Err(CollectionStop::RowLimit.error());
    }
    match kind {
        Kind::Filegroups => {
            let (mut spaces, mut files, mut unread_counts) = (Vec::new(), Vec::new(), Vec::new());
            crate::row::decode_rows(&rows, &mut unread_counts, |row| {
                match integer(row, "row_kind")? {
                    0 => spaces.push(SpaceReading::decode(row, StoragePopulation::WritableOnlineDataFilegroups)?),
                    1 => files.push(MssqlDatabaseFile::decode(row)?),
                    _ => return Err(invalid_data().into()),
                }
                Ok(())
            })?;
            if files.is_empty() {
                return Err(invalid_data());
            }
            let mut ids = std::collections::BTreeSet::new();
            if files.iter().any(|file| !ids.insert(file.file_id.clone())) {
                return Err(invalid_data());
            }
            Ok(Facts::Files { spaces, files, unread_counts })
        }
        Kind::Log => read_space(&rows, StoragePopulation::DatabaseTransactionLog),
        Kind::Temp => read_space(&rows, StoragePopulation::SharedTempdbDataFiles),
        Kind::TempLog => read_space(&rows, StoragePopulation::SharedTempdbTransactionLog),
        Kind::Sequences => sequences(&rows),
        Kind::SuspectPages => suspect_pages::decode(&rows).map(Facts::SuspectPages),
    }
}
/// Those closest to their end, and how many there are.
fn sequences(rows: &[crate::row::NativeRow]) -> Result<Facts> {
    let all = rows.first().map_or(Ok(0), |first| crate::row::code::<u64>(first, ALL_SEQUENCES))?;
    let rows = rows.iter().map(SequenceReading::decode).collect::<Result<Vec<_>>>()?;
    // A server that counts fewer than it shows has no list that anybody can trust.
    if all < rows.len() as u64 {
        return Err(invalid_data());
    }
    Ok(Facts::Sequences { rows, all })
}
fn read_space(rows: &[crate::row::NativeRow], population: StoragePopulation) -> Result<Facts> {
    let [row] = rows else { return Err(invalid_data()) };
    Ok(Facts::Spaces(vec![SpaceReading::decode(row, population)?]))
}
/// Every visible file, and the sums of each filegroup that can take more rows. No statement sorts or hashes, because that would
/// take query memory: the few files are kept once, and the first file of a filegroup stands for it.
pub fn files_sql() -> String {
    crate::database_identity::catalog::bind(&format!("DECLARE /* culprit */ @observed_at varchar(40)=CONVERT(varchar(40),SYSUTCDATETIME(),127)+'Z';
 DECLARE @files table(file_id int,name sysname,file_guid uniqueidentifier,type tinyint,type_desc nvarchar(60),state tinyint,state_desc nvarchar(60),
 data_space_id int,size int,max_size int,growth int,is_percent_growth bit,is_read_only bit,is_sparse bit,filegroup_name sysname NULL,
 filegroup_read_only bit,used_pages int,adds_up bit);
 INSERT @files SELECT df.file_id,df.name,df.file_guid,df.type,df.type_desc,df.state,df.state_desc,
 df.data_space_id,df.size,df.max_size,df.growth,df.is_percent_growth,df.is_read_only,df.is_sparse,fg.name,
 fg.is_read_only,CASE WHEN df.type=0 AND df.state=0 THEN FILEPROPERTY(df.name,'SpaceUsed') END,
 CASE WHEN df.type=0 AND df.state=0 AND fg.is_read_only=0 THEN 1 ELSE 0 END
 FROM sys.database_files df LEFT JOIN sys.filegroups fg ON fg.data_space_id=df.data_space_id OPTION(LOOP JOIN,MAXDOP 1);
 DECLARE @database_is_snapshot bit;
 SELECT @database_is_snapshot=CASE WHEN source_database_id IS NULL THEN 0 ELSE 1 END FROM sys.databases WHERE {catalog_predicate} OPTION(MAXDOP 1);
 SELECT /* culprit */ 0 AS row_kind,@observed_at AS observed_at,{current_name} AS database_name,{current_id} AS database_id,
 first.data_space_id AS native_id,first.filegroup_name AS name,added.total,added.used,added.can_grow,added.max_bytes,
 CAST(NULL AS varchar(36)) AS file_guid,CAST(NULL AS tinyint) AS file_type,CAST(NULL AS nvarchar(60)) AS file_type_desc,
 CAST(NULL AS tinyint) AS file_state,CAST(NULL AS nvarchar(60)) AS file_state_desc,CAST(NULL AS int) AS data_space_id,
 CAST(NULL AS int) AS size_pages,CAST(NULL AS int) AS max_size_pages,CAST(NULL AS int) AS growth,
 CAST(NULL AS bit) AS is_percent_growth,CAST(NULL AS bit) AS is_read_only,CAST(NULL AS bit) AS filegroup_read_only,
 CAST(NULL AS bit) AS is_sparse,CAST(NULL AS bit) AS database_is_snapshot,CAST(NULL AS int) AS used_pages
 FROM @files first CROSS APPLY(SELECT SUM(CONVERT(bigint,size))*CONVERT(bigint,8192) AS total,
 CASE WHEN COUNT(used_pages)=COUNT(*) THEN SUM(CONVERT(bigint,used_pages))*CONVERT(bigint,8192) END AS used,
 MAX(CASE WHEN growth>0 AND(max_size=-1 OR size<max_size) THEN 1 ELSE 0 END) AS can_grow,
 CASE WHEN MAX(CASE WHEN growth>0 AND max_size=-1 THEN 1 ELSE 0 END)=1 THEN NULL ELSE SUM(CONVERT(bigint,CASE WHEN growth=0 OR max_size<size THEN size ELSE max_size END))*CONVERT(bigint,8192) END AS max_bytes
 FROM @files WHERE adds_up=1 AND data_space_id=first.data_space_id) added
 WHERE first.adds_up=1 AND NOT EXISTS(SELECT 1 FROM @files WHERE adds_up=1 AND data_space_id=first.data_space_id AND file_id<first.file_id)
 UNION ALL
 SELECT 1,@observed_at,{current_name},{current_id},file_id,name,NULL,NULL,NULL,NULL,CONVERT(varchar(36),file_guid),type,type_desc,state,state_desc,
 data_space_id,size,max_size,growth,is_percent_growth,is_read_only,filegroup_read_only,is_sparse,@database_is_snapshot,used_pages
 FROM @files OPTION(LOOP JOIN,MAXDOP 1)",
        catalog_predicate = crate::database_identity::catalog::predicate(""),
        current_name = crate::database_identity::catalog::CURRENT_DATABASE_NAME,
        current_id = crate::database_identity::catalog::CURRENT_DATABASE_ID,
    ))
}

pub const TEMP_SQL: &str =
    "DECLARE /* culprit */ @observed_at varchar(40)=CONVERT(varchar(40),SYSUTCDATETIME(),127)+'Z';
 SELECT /* culprit */ @observed_at AS observed_at,CAST(NULL AS nvarchar(128)) AS database_name,
 SUM(total_page_count)*CONVERT(bigint,8192) AS total,
 SUM(total_page_count-unallocated_extent_page_count)*CONVERT(bigint,8192) AS used,
 SUM(user_object_reserved_page_count)*CONVERT(bigint,8192) AS users,
 SUM(internal_object_reserved_page_count)*CONVERT(bigint,8192) AS internals,
 SUM(version_store_reserved_page_count)*CONVERT(bigint,8192) AS versions
 FROM tempdb.sys.dm_db_file_space_usage";

use crate::catalog::sql::{ALL_SEQUENCES, sequences_sql};

#[cfg(test)]
mod tests;
