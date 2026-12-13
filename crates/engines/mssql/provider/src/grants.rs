//! Admission assigns each interactive observation an identity before the held reader runs.
use crate::read::NativeRead;
#[cfg(test)]
use crate::{
    cached_statements::{MAX_HASH_SELECTORS, bind_hashes},
    read::{Parameter, ReadError},
};
use culprit_model::Result;
use culprit_mssql_knowledge::plan_cache::grants::StatementGrantRead;
#[cfg(test)]
use culprit_mssql_knowledge::plan_cache::grants::StatementGrantStatistics;
pub(crate) use culprit_mssql_knowledge::plan_cache::reads::grants::*;
use culprit_protocol::{CollectionBudget, CollectionStop, SourceShutdown};

async fn capture_application<R: NativeRead>(
    reader: &mut R,
    hashes: &[String],
    host: &str,
    port: u16,
) -> Result<StatementGrantRead> {
    validate_hashes(hashes)?;
    let capture = culprit_admission::observation_identity()?;
    let before = crate::local_source::Context::read(reader, host, port).await?;
    let rows = application(reader, hashes).await?;
    let after = before.recheck(reader, host, port).await?;
    let context = before.completed(&after)?;
    StatementGrantRead::from_selected(capture, context, rows)
}

async fn collect_from<R: NativeRead>(
    reader: &mut R,
    hashes: &[String],
    host: &str,
    port: u16,
) -> Result<StatementGrantRead> {
    let result = capture_application(reader, hashes, host, port).await;
    if reader.close().await == SourceShutdown::Unconfirmed {
        return Err(CollectionStop::CancellationUnconfirmed.error());
    }
    result
}

pub(crate) async fn collect_application(
    provider: &crate::MssqlProvider,
    probe: &crate::probe::Probe,
    coverage: &mut culprit_model::Coverage,
    hashes: &[String],
) -> Option<StatementGrantRead> {
    if hashes.is_empty() {
        coverage.source_failed(
            &crate::sources::GRANTS,
            &culprit_model::Error::new(
                culprit_model::ErrorCode::QueryFailed,
                culprit_model::message!("provider.mssql.grants.no_selectors"),
            )
            .with_detail(culprit_model::ErrorDetail::CollectionStopped(CollectionStop::SourceUnavailable)),
        );
        return None;
    }
    let mut reader = crate::read::ReadSession::new(
        provider.pool.clone(),
        CollectionBudget {
            max_snapshot_rows: MAX_APPLICATION_ENTRIES as u32,
            page_bytes: 8 * 1024 * 1024,
            ..Default::default()
        },
    );
    let result = collect_from(&mut reader, hashes, &provider.endpoint_host, provider.endpoint_port).await;
    let result = result.map_err(|error| {
        if error.code == culprit_model::ErrorCode::PermissionDenied && error.hint.is_none() {
            error.with_hint(probe.grant_hint())
        } else {
            error
        }
    });
    match result {
        Ok(snapshot) => {
            let state = &snapshot.coverage;
            if state.state == culprit_model::SourceState::NotApplicable {
                coverage.not_applicable(
                    &crate::sources::GRANTS,
                    culprit_model::message!("provider.mssql.grants.not_applicable"),
                );
            } else {
                coverage.completed(&crate::sources::GRANTS, snapshot.observations.len());
            }
            if state.state == culprit_model::SourceState::Partial {
                coverage.partial(&crate::sources::GRANTS, culprit_model::message!("provider.mssql.grants.partial"));
            }
            Some(snapshot)
        }
        Err(error) => {
            coverage.source_failed(&crate::sources::GRANTS, &error);
            None
        }
    }
}
#[cfg(any(test, all(feature = "native-test-support", debug_assertions)))]
pub(crate) mod fixture;

#[cfg(test)]
pub(crate) mod tests;

#[cfg(test)]
mod native_tests;
