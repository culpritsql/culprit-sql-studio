//! Admission assigns each interactive observation an identity before the held reader runs.
use crate::session::SqlServerSession;

use crate::plan_cache::grants::StatementGrantRead;
use culprit_model::Result;

use crate::plan_cache::reads::grants::*;
use culprit_protocol::{CollectionBudget, CollectionStop};

async fn capture_application<R: SqlServerSession>(
    reader: &mut R,
    hashes: &[String],
    host: &str,
    port: u16,
    identity: impl FnOnce() -> Result<culprit_model::CaptureIdentity>,
) -> Result<StatementGrantRead> {
    validate_hashes(hashes)?;
    let capture = identity()?;
    let before = crate::local_source::Context::read(reader, host, port).await?;
    let selected = application(reader, hashes).await?;
    let after = before.recheck(reader, host, port).await?;
    let context = before.completed(&after)?;
    let (entries, unread_counts) = selected.map(|selected| (selected.entries, selected.unread_counts)).unzip();
    let mut read = StatementGrantRead::from_selected(capture, context, entries)?;
    read.coverage = read.coverage.with_unread_counts(unread_counts.unwrap_or_default());
    Ok(read)
}

pub async fn collect_from<R: SqlServerSession>(
    reader: &mut R,
    hashes: &[String],
    host: &str,
    port: u16,
    identity: impl FnOnce() -> Result<culprit_model::CaptureIdentity>,
) -> Result<StatementGrantRead> {
    let result = capture_application(reader, hashes, host, port, identity).await;
    crate::session::finish(reader, result).await
}

pub async fn collect_application(
    sessions: &impl crate::scan::ScanSessions,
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
    let mut reader = sessions.open(CollectionBudget {
        max_snapshot_rows: MAX_APPLICATION_ENTRIES as u32,
        ..crate::scan::application_budget()
    });
    let (host, port) = sessions.endpoint();
    let result = collect_from(&mut reader, hashes, host, port, || sessions.observation_identity()).await;
    let result = result.map_err(|error| crate::sources::permission_hint(error, || probe.grant_hint()));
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
                coverage.unread_counts(&crate::sources::GRANTS, &state.unread_counts);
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
