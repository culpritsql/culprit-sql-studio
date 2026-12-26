//! Whether SQL Server Audit records who changes rights and objects of this database.
//!
//! Azure SQL Database keeps that setting outside the database, so a login of the database can't ask for it.
use crate::{
    probe::Probe,
    row::{NativeRow, boolean},
    session::SqlServerSession,
    sources,
};
use culprit_model::{Coverage, Result, SourceState};

/// A specification whose audit is off records nothing. A login sees those of the database with a right on the database,
/// and those of the server only with a right on the server.
const SQL: &str = "SELECT /* culprit */ \
 CAST(CASE WHEN EXISTS(SELECT 1 FROM sys.database_audit_specifications AS s WHERE s.is_state_enabled=1\
  AND NOT EXISTS(SELECT 1 FROM sys.server_audits AS a WHERE a.audit_guid=s.audit_guid AND a.is_state_enabled=0))\
  OR EXISTS(SELECT 1 FROM sys.server_audit_specifications AS s WHERE s.is_state_enabled=1\
  AND NOT EXISTS(SELECT 1 FROM sys.server_audits AS a WHERE a.audit_guid=s.audit_guid AND a.is_state_enabled=0))\
  THEN 1 ELSE 0 END AS bit) AS is_kept,\
 CAST(CASE WHEN HAS_PERMS_BY_NAME(NULL,NULL,'VIEW ANY DEFINITION')=1\
  OR HAS_PERMS_BY_NAME(NULL,NULL,'VIEW ANY SECURITY DEFINITION')=1 THEN 1 ELSE 0 END AS bit) AS sees_all \
 OPTION(MAXDOP 1)";

pub(super) async fn read<R: SqlServerSession>(reader: &mut R, probe: &Probe, coverage: &mut Coverage) -> Option<bool> {
    let is_unseen = |coverage: &mut Coverage, why: culprit_model::i18n::Message| {
        coverage.recorded(&sources::AUDIT_TRAIL, SourceState::Unavailable, why);
        None
    };
    if probe.capabilities.edition.is_azure_database() {
        return is_unseen(coverage, culprit_model::message!("provider.mssql.audit_trail.outside"));
    }
    let seen = crate::session::one(reader, SQL).await.and_then(|row| seen(&row));
    if matches!(seen, Ok(Seen::Hidden)) {
        return is_unseen(coverage, culprit_model::message!("provider.mssql.audit_trail.hidden"));
    }
    coverage.read(&sources::AUDIT_TRAIL, seen).map(|seen| seen == Seen::Kept)
}

#[derive(Debug, PartialEq)]
enum Seen {
    Kept,
    Missing,
    /// This login sees none, and it wouldn't see one of the server.
    Hidden,
}

fn seen(row: &NativeRow) -> Result<Seen> {
    Ok(match (boolean(row, "is_kept")?, boolean(row, "sees_all")?) {
        (true, _) => Seen::Kept,
        (false, true) => Seen::Missing,
        (false, false) => Seen::Hidden,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::row::Val;

    #[test]
    fn only_a_login_that_sees_the_server_can_miss_an_audit() {
        let seen =
            |kept, all| seen(&NativeRow::of(&[("is_kept", Val::Bool(kept)), ("sees_all", Val::Bool(all))])).unwrap();
        assert_eq!((seen(true, true), seen(true, false)), (Seen::Kept, Seen::Kept));
        assert_eq!((seen(false, true), seen(false, false)), (Seen::Missing, Seen::Hidden));
    }
}
