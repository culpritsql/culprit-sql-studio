//! The native instance is independent of the member database used to reach it. Names identify the server's
//! own network namespace, not a global host UUID. Process/start ticks guard a capture; they are not resource IDs.
use crate::row::{integer, invalid_data, text};
use crate::session::{SqlServerSession, one};
use culprit_model::plan::digest;
use culprit_model::time::canonical_time;
use culprit_model::{Error, ErrorCode, NativeIdentity, Result, SharedResourceIdentity, SharedResourceKind};

pub use crate::platform::INSTANCE_RESOURCE_EDITIONS as SUPPORTED_EDITIONS;

pub fn supports_profile(edition: i64, major: u32) -> bool {
    crate::SqlServerVersion::from_native(edition, major).is_ok_and(crate::SqlServerVersion::is_local_instance)
}
pub(crate) const IDENTITY: &str = r#"SELECT /* culprit */
 CAST(SERVERPROPERTY('EngineEdition') AS int) AS edition,
 CAST(SERVERPROPERTY('ProductMajorVersion') AS nvarchar(16)) AS major,
 CAST(SERVERPROPERTY('ServerName') AS nvarchar(128)) AS server_name,
 CAST(SERVERPROPERTY('MachineName') AS nvarchar(128)) AS machine_name,
 CAST(SERVERPROPERTY('ProcessID') AS int) AS process_id,
 CONVERT(varchar(40),SYSUTCDATETIME(),127)+'Z' AS observed_at"#;
pub(crate) const EPOCH: &str = "SELECT /* culprit */ sqlserver_start_time_ms_ticks AS started_at_ticks,ms_ticks FROM sys.dm_os_sys_info OPTION(MAXDOP 1)";

#[cfg(any(test, feature = "native-test-support"))]
pub const AUTHORITY_CHECKS: [&str; 2] = [IDENTITY, EPOCH];

#[derive(Clone)]
pub struct Context {
    pub identity: SharedResourceIdentity,
    pub major: u32,
    edition: i64,
    process_id: u64,
    started_at_ticks: u64,
    /// For how long the process has run. It isn't a part of its identity, because every read of it finds another one.
    ran_for_ms: u64,
}
impl PartialEq for Context {
    fn eq(&self, other: &Self) -> bool {
        self.process() == other.process()
    }
}
impl Eq for Context {}

/// Unsupported products still expose their observed platform; they never acquire invented instance facts.
pub struct Observation {
    pub edition: i64,
    pub major: u32,
    pub observed_at: String,
    native: Option<(SharedResourceIdentity, u64)>,
}
impl Observation {
    pub fn supports_instance(&self) -> bool {
        self.native.is_some()
    }
    pub fn identity(&self) -> Option<&SharedResourceIdentity> {
        self.native.as_ref().map(|(identity, _)| identity)
    }
    pub fn same_process(&self, other: &Self) -> bool {
        self.edition == other.edition
            && self.major == other.major
            && self.native.as_ref().zip(other.native.as_ref()).is_some_and(|(before, after)| before == after)
    }
    pub async fn context<R: SqlServerSession>(&self, reader: &mut R) -> Result<Option<Context>> {
        if self.native.is_none() {
            return Ok(None);
        }
        self.context_from_epoch(&one(reader, EPOCH).await?)
    }

    pub fn context_from_epoch(&self, epoch: &crate::row::NativeRow) -> Result<Option<Context>> {
        let Some((identity, process_id)) = &self.native else { return Ok(None) };
        let started_at_ticks = crate::row::code::<u64>(epoch, "started_at_ticks")?;
        let now_ticks = crate::row::code::<u64>(epoch, "ms_ticks")?;
        if started_at_ticks > now_ticks {
            return Err(invalid_data());
        }
        Ok(Some(Context {
            identity: identity.clone(),
            major: self.major,
            edition: self.edition,
            process_id: *process_id,
            started_at_ticks,
            ran_for_ms: now_ticks - started_at_ticks,
        }))
    }
}
impl Context {
    pub fn supports_system_health(&self) -> bool {
        crate::SqlServerVersion::from_native(self.edition, self.major)
            .is_ok_and(crate::SqlServerVersion::supports_system_health)
    }

    pub fn engine_edition(&self) -> i64 {
        self.edition
    }

    fn process(&self) -> (&SharedResourceIdentity, i64, u32, u64, u64) {
        (&self.identity, self.edition, self.major, self.process_id, self.started_at_ticks)
    }

    pub(crate) fn ran_for_ms(&self) -> u64 {
        self.ran_for_ms
    }

    /// A local capture guard, not a resource ID or a global host/database identity.
    pub fn capture_epoch(&self) -> Result<String> {
        serde_json::to_vec(&self.process()).map(|bytes| digest(&bytes)).map_err(|_| invalid_data())
    }
}

fn unsupported_platform() -> Error {
    Error::new(ErrorCode::Unsupported, culprit_model::message!("collection.unsupported"))
}

pub async fn read<R: SqlServerSession>(reader: &mut R) -> Result<(Context, String)> {
    let observed = observe(reader).await?;
    let context = observed.context(reader).await?.ok_or_else(unsupported_platform)?;
    Ok((context, observed.observed_at))
}

pub async fn observe<R: SqlServerSession>(reader: &mut R) -> Result<Observation> {
    let row = one(reader, IDENTITY).await?;
    observation(&row)
}

pub fn observation(row: &crate::row::NativeRow) -> Result<Observation> {
    let edition = integer(row, "edition")?;
    let major = text(row, "major")?.parse::<u32>().map_err(|_| invalid_data())?;
    let observed_at = canonical_time(&text(row, "observed_at")?)?;
    let version = crate::SqlServerVersion::from_native(edition, major).map_err(|_| unsupported_platform())?;
    if !version.is_local_instance() {
        return Ok(Observation { edition, major, observed_at, native: None });
    }
    let identity = SharedResourceIdentity {
        engine: culprit_mssql_portable::ID,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new(text(row, "machine_name")?).qualified("kind", "sql-server-network-machine"),
        native: NativeIdentity::new(text(row, "server_name")?).qualified("kind", "sql-server-instance"),
    };
    let process_id = crate::row::code::<u64>(row, "process_id")?;
    if !identity.is_valid() || process_id == 0 {
        return Err(invalid_data());
    }
    Ok(Observation { edition, major, observed_at, native: Some((identity, process_id)) })
}

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;

#[cfg(test)]
mod tests;
