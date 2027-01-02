//! A separately admitted shared target. The affected request stays in its application database; native DB2,
//! file and process facts qualify only the observed tempdb page. This profile remains cost-unqualified.
use super::{ActivityReader, MAX_PAGES, PageAddress};
use crate::activity::reads::sql::NO_SPOOLS;
use crate::local_source::{self, Detail, instance_batch};
use crate::numbers_in_a_text::NumbersInAText;
use crate::request_work::page_waits::{MSSQL_SHARED_TEMPDB_DATABASE_KIND, PageWaitResolution};
use crate::row::{NativeRow, boolean, integer, invalid_data, optional_text, text};
use crate::session::SqlServerSession;
use crate::sql_parameter::SqlParameter;
use culprit_model::time::canonical_time;
use culprit_model::{Error, ErrorCode, NativeIdentity, ObservationBounds, Result, SharedResourceIdentity};
use culprit_protocol::{CollectionStop, CollectionTarget, NativeReadContext, SourcePartition};
use std::collections::BTreeMap;

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;

const TEMPDB_DATABASE_ID: u32 = 2;

#[derive(Clone, PartialEq, Eq)]
struct Database {
    created: String,
    guid: String,
    recovery_fork: String,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Context {
    resource: SharedResourceIdentity,
    epoch: String,
    database: Option<Database>,
    files: BTreeMap<u32, super::file_epoch::ObservedFile>,
    permission: bool,
    unavailable: Option<PageWaitResolution>,
    observed_from: String,
    observed_until: String,
}

impl Context {
    pub async fn initial<R: SqlServerSession>(
        reader: &mut R,
        authority: &local_source::Context,
        expected: &SharedResourceIdentity,
        page_info_available: bool,
    ) -> Result<Self> {
        authority.require_server()?;
        // No Azure tempdb/instance identity is inferred from a database route, role or database_id=2.
        let instance = authority.instance.as_ref().ok_or_else(unsupported)?;
        if !authority.is_qualified()
            || !super::context::supports_page_info(
                authority.activity.edition,
                authority.activity.major,
                page_info_available,
            )
        {
            return Err(unsupported());
        }
        if instance.identity != *expected || authority.source_instance().as_ref() != Some(expected) {
            return Err(CollectionStop::SourceChanged.error());
        }
        let epoch = instance.capture_epoch()?;
        let mut context = Self {
            resource: instance.identity.clone(),
            epoch,
            database: None,
            files: BTreeMap::new(),
            permission: false,
            unavailable: None,
            observed_from: authority.activity.at.clone(),
            observed_until: authority.activity.at.clone(),
        };
        let sql = metadata_sql("@P1");
        let rows = match reader.query(&sql, vec![context.asked_files()?], context.most_rows()).await {
            Ok(rows) => rows,
            Err(error) => {
                let error = error.into_error();
                context.unavailable = Some(match error.code {
                    ErrorCode::PermissionDenied => PageWaitResolution::PermissionDenied,
                    ErrorCode::Unsupported => PageWaitResolution::Unsupported,
                    _ => return Err(error),
                });
                return Ok(context);
            }
        };
        context.take(&rows, authority)?;
        Ok(context)
    }

    /// The server and tempdb again, in one call. Nobody uses facts that weren't available, so they aren't asked for again.
    pub async fn recheck<R: SqlServerSession>(
        &self,
        reader: &mut ActivityReader<R>,
    ) -> Result<((local_source::Context, NativeRow), Self)> {
        let (host, port) = (&reader.host, reader.port);
        let (proof, rows) = if self.unavailable.is_some() {
            (instance_batch::recheck(&mut reader.io, host, port, Detail::PageLookup).await?, None)
        } else {
            let files = self.asked_files()?;
            let (proof, rows) =
                instance_batch::recheck_and_ask(&mut reader.io, host, port, &proof_sql(), files, self.most_rows())
                    .await?;
            (proof, Some(rows))
        };
        let authority = &proof.0;
        authority.require_server()?;
        let instance = authority.instance.as_ref().ok_or_else(|| CollectionStop::SourceChanged.error())?;
        if instance.identity != self.resource || instance.capture_epoch()? != self.epoch {
            return Err(CollectionStop::SourceChanged.error());
        }
        let mut checked = self.clone();
        match rows {
            Some(rows) => checked.take(&rows, authority)?,
            None => checked.observed_until = authority.activity.at.clone(),
        }
        Ok((proof, checked))
    }

    fn asked_files(&self) -> Result<SqlParameter> {
        FILES.parameter(self.files.keys().map(|&file| [i64::from(file)]))
    }

    fn most_rows(&self) -> usize {
        self.files.len().max(1)
    }

    fn take(&mut self, rows: &[NativeRow], authority: &local_source::Context) -> Result<()> {
        if rows.len() != self.most_rows() {
            return Err(invalid_data());
        }
        let first = rows.first().ok_or_else(invalid_data)?;
        let observed_at = canonical_time(&text(first, "observed_at")?)?;
        let earlier = [&self.observed_from, &self.observed_until, &authority.activity.at];
        if earlier.into_iter().any(|at| ObservationBounds::new(at, &observed_at).is_none()) {
            return Err(CollectionStop::SourceChanged.error());
        }
        let permission = boolean(first, "tempdb_page_permission")?;
        let decode_database = |row: &NativeRow| -> Result<Option<Database>> {
            if integer(row, "tempdb_database_id")? != i64::from(TEMPDB_DATABASE_ID)
                || text(row, "tempdb_name")? != "tempdb"
            {
                return Err(invalid_data());
            }
            let created = optional_text(row, "tempdb_created_without_offset")?
                .map(|time| crate::sql_time::native_time(&time))
                .transpose()?;
            let guid = optional_text(row, "tempdb_database_guid")?;
            let recovery_fork = optional_text(row, "tempdb_recovery_fork_guid")?;
            Ok(created.zip(guid).zip(recovery_fork).map(|((created, guid), recovery_fork)| Database {
                created,
                guid,
                recovery_fork,
            }))
        };
        let database = decode_database(first)?;
        let mut files = BTreeMap::new();
        for row in rows {
            if canonical_time(&text(row, "observed_at")?)? != observed_at
                || decode_database(row)? != database
                || boolean(row, "tempdb_page_permission")? != permission
            {
                return Err(CollectionStop::SourceChanged.error());
            }
            let selected = crate::row::optional_integer(row, "selected_file_id")?;
            if self.files.is_empty() {
                if selected.is_some() {
                    return Err(invalid_data());
                }
                continue;
            }
            let selected: u32 = crate::row::narrow(selected.ok_or_else(invalid_data)?)?;
            if !self.files.contains_key(&selected)
                || files.insert(selected, super::file_epoch::ObservedFile::decode(row)?).is_some()
            {
                return Err(invalid_data());
            }
        }
        self.database = database;
        self.files = files;
        self.permission = permission;
        self.unavailable = (!permission)
            .then_some(PageWaitResolution::PermissionDenied)
            .or_else(|| self.database.is_none().then_some(PageWaitResolution::UnverifiedSource));
        self.observed_until = observed_at;
        Ok(())
    }

    pub fn same_source(&self, other: &Self) -> bool {
        self.resource == other.resource
            && self.epoch == other.epoch
            && self.database == other.database
            && self.files == other.files
            && self.permission == other.permission
            && self.unavailable == other.unavailable
    }

    pub fn unavailable(&self) -> Option<PageWaitResolution> {
        self.unavailable
    }

    pub fn observed_until(&self) -> &str {
        &self.observed_until
    }

    pub fn target(&self) -> CollectionTarget {
        CollectionTarget::Shared(self.resource.clone())
    }

    pub fn partition(&self) -> SourcePartition {
        SourcePartition::InstanceLocal { member: Some(self.resource.clone()), epoch: Some(self.epoch.clone()) }
    }

    pub fn read_context(&self) -> Result<NativeReadContext> {
        if self.unavailable.is_some() {
            return Err(invalid_data());
        }
        let context = NativeReadContext {
            target: self.target(),
            partition: self.partition(),
            observed_from: self.observed_from.clone(),
            observed_until: self.observed_until.clone(),
            database_writable: None,
        };
        if context.has_qualified_local_owner() { Ok(context) } else { Err(invalid_data()) }
    }

    pub fn database_identity(&self) -> Result<NativeIdentity> {
        let database = self.database.as_ref().ok_or_else(invalid_data)?;
        let identity = NativeIdentity::new(TEMPDB_DATABASE_ID.to_string())
            .qualified("kind", MSSQL_SHARED_TEMPDB_DATABASE_KIND)
            .qualified("database_created_without_offset", &database.created)
            .qualified("database_guid", &database.guid)
            .qualified("recovery_fork_guid", &database.recovery_fork)
            .qualified("instance_epoch", &self.epoch);
        if identity.is_valid() { Ok(identity) } else { Err(invalid_data()) }
    }

    pub fn retain_file(&mut self, epoch: &super::file_epoch::FileEpoch) -> Result<()> {
        let file = epoch.observed_file();
        let file_id = epoch.file_id();
        if (!self.files.contains_key(&file_id) && self.files.len() == MAX_PAGES)
            || self.files.get(&file_id).is_some_and(|previous| previous != &file)
        {
            return Err(invalid_data());
        }
        self.files.insert(file_id, file);
        Ok(())
    }

    pub fn accepts(address: PageAddress) -> bool {
        address.database == TEMPDB_DATABASE_ID
    }
}

/// The files of the pages that the read found, in one text parameter.
const FILES: NumbersInAText<1> = NumbersInAText::new(MAX_PAGES, [("file_id", 5)]);

// Each looked up by itself, like the database of the connection. One statement with both took up to 700 ms to compile while the
// processors were busy.
const TEMPDB: &str = "DECLARE @tempdb_created datetime,@tempdb_guid uniqueidentifier,@tempdb_fork uniqueidentifier;
SELECT @tempdb_created=create_date FROM sys.databases WHERE database_id=2 AND name=N'tempdb' OPTION(MAXDOP 1);
SELECT @tempdb_guid=database_guid,@tempdb_fork=recovery_fork_guid FROM sys.database_recovery_status WHERE database_id=2 OPTION(MAXDOP 1);
";

/// The proof of the server and the same facts about tempdb behind it.
pub(crate) fn proof_sql() -> String {
    instance_batch::with_a_question(Detail::PageLookup, &facts("@P2"))
}

pub(crate) fn metadata_sql(files: &str) -> String {
    format!("DECLARE /* culprit */ @at datetime2=SYSUTCDATETIME();\n{}", facts(files))
}

fn facts(files: &str) -> String {
    // Exact known tempdb row and only files selected from observed mapped pages; no file/page enumeration.
    // SQL Server 2022 asks for VIEW SERVER PERFORMANCE STATE, whatever Microsoft's page says. That right includes the one
    // on tempdb that is checked here, and the activity context has already checked it on the server.
    // https://learn.microsoft.com/sql/relational-databases/system-dynamic-management-views/sys-dm-db-page-info-transact-sql
    format!(
        r#"{TEMPDB}SELECT /* culprit */ CONVERT(varchar(40),@at,126)+'Z' AS observed_at,
 CONVERT(int,DB_ID(N'tempdb')) AS tempdb_database_id,DB_NAME(2) AS tempdb_name,
 CONVERT(varchar(40),CAST(@tempdb_created AS datetime2),126) AS tempdb_created_without_offset,
 CONVERT(varchar(36),@tempdb_guid) AS tempdb_database_guid,
 CONVERT(varchar(36),@tempdb_fork) AS tempdb_recovery_fork_guid,
 CASE WHEN CAST(PARSENAME(CONVERT(varchar(128),SERVERPROPERTY('ProductVersion')),4) AS int)>=16
  THEN CASE WHEN HAS_PERMS_BY_NAME('tempdb','DATABASE','VIEW DATABASE PERFORMANCE STATE')=1 THEN 1 ELSE 0 END
  ELSE CASE WHEN HAS_PERMS_BY_NAME('tempdb','DATABASE','VIEW DATABASE STATE')=1 THEN 1 ELSE 0 END END AS tempdb_page_permission,
 selected.file_id AS selected_file_id,CONVERT(varchar(36),f.file_guid) AS file_guid,
 CONVERT(varchar(30),f.create_lsn) AS file_create_lsn,f.type AS file_type,f.state AS file_state
FROM (SELECT 1 AS found WHERE @tempdb_created IS NOT NULL AND DB_ID(N'tempdb')=2) d
OUTER APPLY(SELECT chosen.file_id FROM {files} chosen) selected
LEFT JOIN tempdb.sys.database_files f ON f.file_id=selected.file_id
{NO_SPOOLS}"#,
        files = FILES.relation(files),
    )
}

fn unsupported() -> Error {
    Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported"))
}

#[cfg(test)]
mod tests;
