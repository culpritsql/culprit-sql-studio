//! MySQL server UUIDs and MariaDB server UIDs qualify different native instance identities.
use crate::{
    galera::MARIADB_SERVER_UID_NAMESPACE,
    invalid, names,
    reads::{Flavor, NativeEvidenceRow, has_mariadb_uid, row_flag, row_integer, row_text},
};
use culprit_model::{NativeIdentity, Result, SharedResourceIdentity, SharedResourceKind};

pub const PLATFORM_SQL: &str = "SELECT VERSION() AS version, @@performance_schema AS performance_schema,
            CONNECTION_ID() AS connection_id, CURRENT_USER() AS login,
            @@GLOBAL.server_id AS server_id, @@hostname AS server_name,
            DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ') AS observed_at";

/// The existing native identifier availability policy, shared by discovery and local ownership.
pub fn configuration_query(flavor: Flavor, version: &str) -> Option<&'static str> {
    match flavor {
        Flavor::Mysql => Some("SELECT @@GLOBAL.server_uuid AS server_uuid"),
        Flavor::Mariadb if has_mariadb_uid(version) => Some("SELECT @@GLOBAL.server_uid AS server_uid"),
        Flavor::Mariadb => None,
    }
}

pub fn member_field(flavor: Flavor) -> &'static str {
    match flavor {
        Flavor::Mysql => "server_uuid",
        Flavor::Mariadb => "server_uid",
    }
}

pub fn decode_member(flavor: Flavor, row: &impl NativeEvidenceRow) -> Result<SharedResourceIdentity> {
    resource(flavor, &row_text(row, member_field(flavor))?)
}

/// NULL on a MariaDB server without InnoDB. It doesn't have the setting, and naming it directly would fail the statement.
/// The first statement of a connection runs before anybody knows which product answers. MariaDB skips a comment with a
/// version from 50700 to 99999, and only MariaDB runs one that starts with `M!`.
/// https://mariadb.com/docs/server/reference/sql-statements/comment-syntax
pub const INNODB_READ_ONLY: &str = "COALESCE(NULL/*!50700 ,@@GLOBAL.innodb_read_only */\
/*M! ,(SELECT VARIABLE_VALUE='ON' FROM information_schema.GLOBAL_VARIABLES WHERE VARIABLE_NAME='INNODB_READ_ONLY') */)";

pub fn connection_context_sql() -> String {
    format!(
        "SELECT {database},
          @@GLOBAL.server_id AS server_id, @@hostname AS server_name, CONNECTION_ID() AS connection_id,
          VERSION() AS version, CURRENT_USER() AS login, @@performance_schema AS performance_schema,
          @@GLOBAL.read_only AS read_only, {INNODB_READ_ONLY} AS innodb_read_only,
          DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ') AS observed_at
         FROM {}",
        names::database(),
        database = names::COLUMNS
    )
}

/// Whether the server takes no writes. An Aurora reader says so only in `innodb_read_only`. Where that one is unknown,
/// `read_only` decides alone.
pub fn reads_only(row: &impl NativeEvidenceRow, server: &str, storage: &str) -> Result<bool> {
    let server = refuses_writes(row, server)?;
    let storage = if row.unsigned(storage)?.is_some() { row_flag(row, storage)? } else { false };
    Ok(server || storage)
}

/// Since MariaDB 12.0 `read_only` is a word, and there are more ways to turn it on than one.
/// https://mariadb.com/docs/server/server-management/variables-and-modes/server-system-variables#read_only
pub(crate) fn refuses_writes(row: &impl NativeEvidenceRow, field: &str) -> Result<bool> {
    match row.native_text(field) {
        Ok(Some(word)) if word.starts_with(|first: char| first.is_ascii_alphabetic()) => Ok(word != "OFF"),
        _ => row_flag(row, field),
    }
}

/// Fixed server startup time in whole Unix seconds from a single query where both `Uptime` and `UNIX_TIMESTAMP()`
/// read the same query-start second.
pub fn process_started_sql(flavor: Flavor) -> String {
    started_sql("", flavor)
}

/// The same, and which server the session is on.
pub fn started_member_sql(flavor: Flavor, member_expr: &str) -> String {
    started_sql(&format!("{member_expr} AS native_member, "), flavor)
}

fn started_sql(first: &str, flavor: Flavor) -> String {
    let counters = match flavor {
        Flavor::Mysql => "performance_schema.global_status",
        Flavor::Mariadb => "information_schema.GLOBAL_STATUS",
    };
    format!(
        "SELECT {first}UNIX_TIMESTAMP() AS observed_second,
            CAST(VARIABLE_VALUE AS UNSIGNED) AS uptime FROM {counters} WHERE VARIABLE_NAME='Uptime'"
    )
}

pub fn decode_process_started(row: &impl NativeEvidenceRow) -> Result<u64> {
    row_integer(row, "observed_second")?.checked_sub(row_integer(row, "uptime")?).ok_or_else(invalid)
}

pub struct DecodedPlatform {
    pub version: String,
    pub flavor: Flavor,
    pub performance_schema: bool,
    pub observed_at: String,
    pub connection_id: u64,
    pub login: String,
    pub server_id: u64,
    pub server_name: String,
}

pub fn decode_platform(row: &impl NativeEvidenceRow) -> Result<DecodedPlatform> {
    let version = row_text(row, "version")?;
    Ok(DecodedPlatform {
        flavor: Flavor::of_version(&version),
        version,
        performance_schema: row_flag(row, "performance_schema")?,
        observed_at: row_text(row, "observed_at")?,
        connection_id: row_integer(row, "connection_id")?,
        login: row_text(row, "login")?,
        server_id: row_integer(row, "server_id")?,
        server_name: row_text(row, "server_name")?,
    })
}

pub(crate) fn is_instance(identity: &SharedResourceIdentity) -> bool {
    identity.engine == crate::ID && identity.kind == SharedResourceKind::Instance && identity.is_valid()
}

/// Decode the native member independently of a process/read; callers must retain their own native bounds.
pub fn resource(flavor: Flavor, value: &str) -> Result<SharedResourceIdentity> {
    let resource = match flavor {
        Flavor::Mysql => {
            let uuid = value.to_ascii_lowercase();
            if !valid_uuid(&uuid) {
                return Err(invalid());
            }
            SharedResourceIdentity {
                engine: crate::ID,
                kind: SharedResourceKind::Instance,
                namespace: NativeIdentity::new("mysql-server").qualified("server_uuid", &uuid),
                native: NativeIdentity::new(uuid),
            }
        }
        Flavor::Mariadb => {
            if value.len() != 28
                || !value.ends_with('=')
                || !value[..27].bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/'))
            {
                return Err(invalid());
            }
            SharedResourceIdentity {
                engine: crate::ID,
                kind: SharedResourceKind::Instance,
                namespace: NativeIdentity::new(MARIADB_SERVER_UID_NAMESPACE),
                native: NativeIdentity::new(value),
            }
        }
    };
    if !resource.is_valid() {
        return Err(invalid());
    }
    Ok(resource)
}

pub(crate) fn valid_uuid(uuid: &str) -> bool {
    uuid.len() == 36
        && uuid.bytes().any(|value| value.is_ascii_hexdigit() && value != b'0')
        && uuid.bytes().enumerate().all(|(offset, value)| {
            if matches!(offset, 8 | 13 | 18 | 23) { value == b'-' } else { value.is_ascii_hexdigit() }
        })
}

pub fn identifies(flavor: Flavor, member: &SharedResourceIdentity) -> bool {
    resource(flavor, &member.native.id).is_ok_and(|identity| &identity == member)
}
