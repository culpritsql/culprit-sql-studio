//! Establish the start of index usage counters on the original database.
use crate::{
    row::{boolean, text},
    session::{SqlServerSession, one},
};
use culprit_model::Result;

pub fn query() -> String {
    crate::database_identity::catalog::bind(&format!(
        "SELECT is_auto_close_on AS auto_close, CONVERT(varchar(19), DATEADD(minute, DATEDIFF(minute, GETDATE(), GETUTCDATE()), create_date), 126) + 'Z' AS created FROM sys.databases WHERE {}",
        crate::database_identity::catalog::predicate("")
    ))
}

/// AUTO_CLOSE discards usage on each open. Sample the owner's clock after reading its state.
pub async fn usage_counted_since(
    client: &mut impl SqlServerSession,
    started_at: Option<&str>,
    now: impl FnOnce() -> chrono::DateTime<chrono::Utc>,
) -> Result<Option<String>> {
    let row = one(client, &query()).await?;
    if boolean(&row, "auto_close")? {
        return Ok(Some(now().format("%Y-%m-%dT%H:%M:%SZ").to_string()));
    }
    created_since_server_start(started_at, text(&row, "created")?)
}

/// Returns `Some(created)` only when database creation is strictly newer than the measured server start.
fn created_since_server_start(started_at: Option<&str>, created: String) -> Result<Option<String>> {
    let created_at = chrono::DateTime::parse_from_rfc3339(&created).map_err(|_| crate::row::invalid_data())?;
    let started_at = started_at
        .and_then(|time| chrono::DateTime::parse_from_rfc3339(time).ok())
        .ok_or_else(crate::row::invalid_data)?;
    Ok((created_at.timestamp() > started_at.timestamp()).then_some(created))
}

#[cfg(test)]
mod tests {
    use super::created_since_server_start;
    #[test]
    fn created_since_server_start_only_reports_databases_created_after_server_boot() {
        let server_boot = Some("2026-03-10T12:00:00Z");
        // Created before server boot -> counters reset at server boot, so None.
        assert_eq!(created_since_server_start(server_boot, "2026-01-01T00:00:00Z".into()).unwrap(), None);
        // Created at the exact server boot second -> None.
        assert_eq!(created_since_server_start(server_boot, "2026-03-10T12:00:00Z".into()).unwrap(), None);
        // Restored/created after server boot -> returns database creation timestamp.
        assert_eq!(
            created_since_server_start(server_boot, "2026-03-12T08:30:00Z".into()).unwrap(),
            Some("2026-03-12T08:30:00Z".into()),
        );
        assert!(created_since_server_start(None, "2026-01-01T00:00:00Z".into()).is_err());
    }
}
