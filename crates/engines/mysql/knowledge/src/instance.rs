//! MySQL server UUIDs and MariaDB server UIDs qualify different native instance identities.
use crate::{
    catalog::RESOLVE_SCHEMA,
    galera::MARIADB_SERVER_UID_NAMESPACE,
    invalid,
    reads::{Flavor, NativeEvidenceRow, has_mariadb_uid, row_flag, row_integer, row_text},
};
use culprit_model::{NativeIdentity, Result, SharedResourceIdentity, SharedResourceKind};

pub const PLATFORM_SQL: &str = "SELECT VERSION() AS version, @@performance_schema AS performance_schema,
            CONNECTION_ID() AS connection_id, CURRENT_USER() AS login,
            @@GLOBAL.server_id AS server_id, @@hostname AS server_name,
            DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ') AS observed_at";

pub const UPTIME_SHOW_SQL: &str = "SHOW GLOBAL STATUS LIKE 'Uptime'";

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
        "SELECT ({RESOLVE_SCHEMA}) AS database_name,
          @@GLOBAL.server_id AS server_id, @@hostname AS server_name, CONNECTION_ID() AS connection_id,
          VERSION() AS version, CURRENT_USER() AS login, @@performance_schema AS performance_schema,
          @@GLOBAL.read_only AS read_only, {INNODB_READ_ONLY} AS innodb_read_only,
          DATE_FORMAT(UTC_TIMESTAMP(6), '%Y-%m-%dT%H:%i:%s.%fZ') AS observed_at"
    )
}

/// Whether the server takes no writes. An Aurora reader says so only in `innodb_read_only`. Where that one is unknown,
/// `read_only` decides alone.
pub fn reads_only(row: &impl NativeEvidenceRow, server: &str, storage: &str) -> Result<bool> {
    let server = row_flag(row, server)?;
    let storage = if row.unsigned(storage)?.is_some() { row_flag(row, storage)? } else { false };
    Ok(server || storage)
}

/// Whether the login sees every session of the server. Bind its `grantee`.
pub const PROCESS_WIDE: &str = "EXISTS(SELECT 1 FROM information_schema.USER_PRIVILEGES WHERE GRANTEE=? AND PRIVILEGE_TYPE='PROCESS') AS process_wide";

/// Bind `(grantee, grantee, database_name, grantee)`.
pub fn visibility_sql(member_expr: &str, include_clock: bool) -> String {
    let clock_projection = if include_clock { ", UNIX_TIMESTAMP() AS observed_second" } else { "" };
    format!(
        "SELECT
        (EXISTS(SELECT 1 FROM information_schema.USER_PRIVILEGES WHERE GRANTEE=? AND PRIVILEGE_TYPE='SELECT')
          OR EXISTS(SELECT 1 FROM information_schema.SCHEMA_PRIVILEGES WHERE GRANTEE=? AND TABLE_SCHEMA=? AND PRIVILEGE_TYPE='SELECT')) AS database_wide,
        {PROCESS_WIDE},
        {member_expr} AS native_member{clock_projection}"
    )
}

/// Fixed server startup time in whole Unix seconds from a single query where both `Uptime` and `UNIX_TIMESTAMP()`
/// read the same query-start second.
pub fn process_started_sql(flavor: Flavor) -> &'static str {
    match flavor {
        Flavor::Mysql => {
            "SELECT UNIX_TIMESTAMP() AS observed_second,
            CAST(VARIABLE_VALUE AS UNSIGNED) AS uptime FROM performance_schema.global_status WHERE VARIABLE_NAME='Uptime'"
        }
        Flavor::Mariadb => {
            "SELECT UNIX_TIMESTAMP() AS observed_second,
            CAST(VARIABLE_VALUE AS UNSIGNED) AS uptime FROM information_schema.GLOBAL_STATUS WHERE VARIABLE_NAME='Uptime'"
        }
    }
}

pub fn decode_process_started(row: &impl NativeEvidenceRow) -> Result<u64> {
    row_integer(row, "observed_second")?.checked_sub(row_integer(row, "uptime")?).ok_or_else(invalid)
}

pub fn decode_uptime_show(row: &impl NativeEvidenceRow) -> Result<u64> {
    if row_text(row, "variable_name")? != "Uptime" {
        return Err(invalid());
    }
    row_integer(row, "value")
}

pub fn grantee(login: &str) -> Result<String> {
    let (user, host) = login.rsplit_once('@').ok_or_else(invalid)?;
    Ok(format!(
        "{}@{}",
        culprit_mysql_portable::quote_string_literal(user)?,
        culprit_mysql_portable::quote_string_literal(host)?,
    ))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grantee_escapes_backslashes_and_quotes_in_user_and_host() {
        assert_eq!(grantee(r"app\@host\").unwrap(), r"'app\\'@'host\\'");
        assert_eq!(grantee(r"o'brien\@10.0.0.1\").unwrap(), r"'o''brien\\'@'10.0.0.1\\'");
    }

    #[test]
    fn grantee_rejects_nul_and_ctrl_z() {
        for bad in ["app\0@host", "app@host\0", "app\x1a@host", "app@host\x1a"] {
            let err = grantee(bad).expect_err(&format!("grantee must reject {bad:?}"));
            assert_eq!(err.code, culprit_model::ErrorCode::InvalidInput, "{bad:?}");
        }
    }
}
