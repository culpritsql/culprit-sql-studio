//! Driver execution for PostgreSQL server probing; SQL and decoding live in Knowledge.
use crate::read::{QueryRead, query_one};
use culprit_model::{Result, t};

pub use culprit_postgres_knowledge::probe::{Probe, StatementsAccess, ensure_postgres};

pub async fn probe(
    client: &mut impl QueryRead,
    spec_host: &str,
    owner: culprit_model::ResolvedEngine,
) -> Result<Probe> {
    let build = query_one(client, culprit_postgres_knowledge::probe::VERSION_SQL)
        .await?
        .ok_or_else(|| culprit_model::Error::internal(t!("provider.postgres.error.probe_no_version")))?;
    ensure_postgres(&build.string("build"))?;
    let row = query_one(client, &culprit_postgres_knowledge::probe::probe_sql())
        .await?
        .ok_or_else(|| culprit_model::Error::internal(t!("provider.postgres.error.probe_empty")))?;
    let mut decoded = culprit_postgres_knowledge::probe::decode_probe(&row, spec_host, owner);
    if let Some(schema) = decoded.pgss_schema {
        decoded.probe.statements =
            statements_access(client, &schema, decoded.probe.version_num, decoded.pgss_workers, owner.spec()).await;
    }
    Ok(decoded.probe)
}

async fn statements_access(
    client: &mut impl QueryRead,
    schema: &str,
    version_num: u32,
    parallel_workers: bool,
    profile: &culprit_model::Profile,
) -> StatementsAccess {
    let relation = match culprit_postgres_knowledge::probe::statements_relation(schema, profile) {
        Ok(relation) => relation,
        Err(error) => return StatementsAccess::Failed(error.message),
    };
    let info_relation = match culprit_postgres_knowledge::probe::statements_info_relation(schema, profile) {
        Ok(relation) => relation,
        Err(error) => return StatementsAccess::Failed(error.message),
    };
    if let Err(e) =
        client.query_with_state(&culprit_postgres_knowledge::probe::statements_access_sql(&relation), 1).await
    {
        return statement_access_failure(e);
    }
    let mut info = None;
    if let Some(sql) = culprit_postgres_knowledge::probe::statements_info_reset_sql(&info_relation, version_num)
        && let Ok(Some(row)) = query_one(client, &sql).await
    {
        info = row
            .text("reset")
            .and_then(|value| culprit_postgres_knowledge::statements::workload::validated_reset(&value).ok());
    }
    StatementsAccess::Usable { relation, info_relation, info, parallel_workers }
}

fn statement_access_failure(failure: crate::read::NativeReadFailure) -> StatementsAccess {
    culprit_postgres_knowledge::probe::classify_statement_access_failure(
        failure.sql_state.as_ref().map(|state| state.code()),
        failure.error.message,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owned_statement_access_uses_the_original_native_sqlstate() {
        let failure = crate::read::NativeReadFailure {
            error: culprit_model::Error::new(culprit_model::ErrorCode::QueryFailed, "native prerequisite"),
            sql_state: Some(tokio_postgres::error::SqlState::OBJECT_NOT_IN_PREREQUISITE_STATE),
        };
        assert!(
            matches!(statement_access_failure(failure), StatementsAccess::NotLoaded(message) if message == "native prerequisite")
        );
    }

    #[test]
    fn unknown_or_different_native_state_cannot_be_promoted_by_error_message_text() {
        for sql_state in [None, Some(tokio_postgres::error::SqlState::INSUFFICIENT_PRIVILEGE)] {
            let failure = crate::read::NativeReadFailure {
                error: culprit_model::Error::new(culprit_model::ErrorCode::QueryFailed, "native 55000 prerequisite"),
                sql_state,
            };
            assert!(
                matches!(statement_access_failure(failure), StatementsAccess::Failed(message) if message == "native 55000 prerequisite")
            );
        }
    }

    #[test]
    fn rejects_non_postgres_build_banner_in_connection_guard() {
        let other = ensure_postgres("PostgreSQL 15.2-YB-2.20.1.0-b0 on x86_64-pc-linux-gnu").unwrap_err();
        assert_eq!(other.code, culprit_model::ErrorCode::InvalidInput);
        assert!(other.hint.as_deref().unwrap().contains("--engine yugabyte"));
        assert!(ensure_postgres("PostgreSQL 16.4 on aarch64-unknown-linux-gnu").is_ok());
    }
}
