//! Three owned, idle connections establish session visibility, not transport counts or a cost qualification.
use super::super::*;
use crate::{
    conn::{MsClient, SessionKind},
    read::measurement::{MeasuredRead, shutdown_state},
    test_support::{
        OwnedSourceFixture,
        owned_case::{finish_case, until_cancelled},
        receipt_directory, save_cost_receipt,
    },
};
use culprit_model::{ActivityScopeBasis, NativeActivityIdentity, identity::SessionLifecycle};
use culprit_mssql_knowledge::activity::reads::held::telemetry::participants::MAX_POLL_QUERIES;
use culprit_protocol::activity::ActivityFrame as NativeActivityFrame;
use futures_util::FutureExt;
use serde_json::json;
use std::{panic::AssertUnwindSafe, path::Path, time::Duration};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

const OWNED_IDLE_SESSIONS: usize = 3;
const CASE_TIMEOUT: Duration = Duration::from_secs(60);
const SETUP_TIMEOUT: Duration = Duration::from_secs(5);
const IDENTIFY_OWNED_SESSION: &str = r#"SELECT /* culprit census fixture */
 CONVERT(varchar(16),s.session_id) AS session_id,
 CONVERT(varchar(40),CAST(s.login_time AS datetime2),126) AS session_generation,
 CONVERT(varchar(16),s.database_id) AS database_id,DB_NAME(s.database_id) AS database_name
 FROM sys.dm_exec_sessions s WHERE s.session_id=@@SPID"#;

#[tokio::test]
#[ignore = "requires the explicit nonce-owned loopback MSSQL fixture and fresh CULPRIT_NATIVE_COST_RECEIPT_DIR; select activity::native_tests::census explicitly; holds three idle clients; no DDL, DML or planted application work"]
async fn owned_selected_database_census_retains_idle_generations_without_sql_enrichment_and_closes_same_owner() {
    let directory = receipt_directory();
    let cancellation = CancellationToken::new();
    let started = Instant::now();
    let (expired, outcome) = finish_case(
        started + CASE_TIMEOUT,
        &cancellation,
        AssertUnwindSafe(run(&directory, &cancellation)).catch_unwind(),
    )
    .await;
    save_cost_receipt(&directory, "session-census-native-outcome", &json!({
        "case_deadline_exceeded":expired,"completed":!expired && matches!(&outcome,Ok(Ok(()))),
        "cancellation_requested":cancellation.is_cancelled(),
        "full_case_client_elapsed_ms":started.elapsed().as_secs_f64()*1000.0,
        "native_cpu_io_cost_qualified":false,"production_admission":"unqualified",
        "cleanup":"same source owner closes or fences; all owned idle clients are dropped before outcome; supervisor owns nonce database/container teardown",
        "unexercised":"MARS, pool reset/prelogin and active exact-template cancellation are not established by three idle Tiberius clients",
    })).expect("private census outcome receipt");
    match outcome {
        Ok(result) => result.expect("actual native idle session census"),
        Err(panic) => std::panic::resume_unwind(panic),
    }
    assert!(!expired, "a late settled result is not timely qualification");
}

async fn run(directory: &Path, cancellation: &CancellationToken) -> Result<()> {
    let fixture = OwnedSourceFixture::open("culprit-session-census").await?;
    let mut actors = Vec::with_capacity(OWNED_IDLE_SESSIONS);
    let mut identities = Vec::with_capacity(OWNED_IDLE_SESSIONS);
    for _ in 0..OWNED_IDLE_SESSIONS {
        if cancellation.is_cancelled() {
            return Err(CollectionStop::Cancelled.error());
        }
        actors.push(
            tokio::time::timeout(SETUP_TIMEOUT, fixture.pool.connect(SessionKind::User))
                .await
                .map_err(|_| CollectionStop::TimedOut.error())??,
        );
        let identity = identify(actors.last_mut().ok_or_else(invalid_data)?, &fixture.database).await?;
        identities.push(identity);
    }
    if identities.iter().map(|(session, _)| session).collect::<BTreeSet<_>>().len() != OWNED_IDLE_SESSIONS {
        return Err(invalid_data());
    }
    let budget = CollectionBudget {
        max_snapshot_rows: 256,
        max_queries: MAX_POLL_QUERIES,
        statement_timeout_ms: 1500,
        total_timeout_ms: 12_000,
        page_bytes: 8 * 1024 * 1024,
        ..Default::default()
    };
    let io = crate::test_support::measured_read(
        fixture.pool.clone(),
        fixture.port,
        fixture.password().expose_secret(),
        &fixture.database,
        budget.clone(),
    )
    .await?;
    let options = ReadOptions { budget, identity: IdentityDetail::Endpoint };
    let mut reader = ActivityReader::new(io, options, "127.0.0.1".into(), fixture.port);
    let outcome =
        AssertUnwindSafe(until_cancelled(cancellation, capture_idle(&mut reader, &identities))).catch_unwind().await;
    // The owning reader survives interrupted borrowed futures, errors and panic until this confirmed close.
    let shutdown = reader.close().await;
    actors.clear();
    let quiet = reader.fixture_session_mut().is_quiet().await;
    let saved = save_cost_receipt(
        directory,
        "session-census-native-source",
        &json!({
            "scope":reader.session().scope(),"accounting":reader.session().report(),"source_queries":reader.query_count(),
            "owned_idle_session_count":identities.len(),"owned_exact_native_generations":identities,
            "setup_identity_queries":OWNED_IDLE_SESSIONS,"setup_outside_source_measurement":true,
            "captured_context":outcome.as_ref().ok().and_then(|result|result.as_ref().ok()).map(|read|&read.context),
            "captured_snapshot":outcome.as_ref().ok().and_then(|result|result.as_ref().ok()).map(|read|&read.snapshot),
            "error":outcome.as_ref().ok().and_then(|result|result.as_ref().err()).map(|error|error.code),
            "error_detail":outcome.as_ref().ok().and_then(|result|result.as_ref().err()).and_then(|error|error.detail),
            "panicked":outcome.is_err(),"shutdown":shutdown_state(shutdown),
            "independently_observed_quiet":quiet.as_ref().ok(),"owned_clients_retired":actors.is_empty(),
            "production_admission":"unqualified","native_cpu_io_cost_qualified":false,
            "limitations":"actual owned endpoint compatibility only; no Azure/MI qualification, no no-grant or server-cost acceptance; returned row caps do not bound server enumeration; active exact-template cancellation unexercised",
        }),
    );
    if shutdown != SourceShutdown::Quiescent {
        return Err(CollectionStop::CancellationUnconfirmed.error());
    }
    let result = match outcome {
        Ok(result) => result,
        Err(panic) => std::panic::resume_unwind(panic),
    };
    let read = result?;
    // The immutable original remains usable after all three actors and the source owner have ended.
    if NativeActivityIndex::new(read.rows.iter()).is_err()
        || read.rows.iter().filter(|row| identities.iter().any(|(identity, _)| row.key.session == *identity)).count()
            != OWNED_IDLE_SESSIONS
    {
        return Err(invalid_data());
    }
    saved?;
    if !quiet? {
        return Err(CollectionStop::CancellationUnconfirmed.error());
    }
    let metrics = reader.session().source_metrics().ok_or_else(invalid_data)?;
    let metadata_template =
        digest(sql::chosen_sessions(IdentityDetail::Endpoint, reader.fixture_page_server_reads()).as_bytes());
    if !metrics.client.templates.iter().any(|template| {
        template.template_id == metadata_template
            && template.completed_tasks == 1
            && template.failures == 0
            && template.rows_decoded.get() >= OWNED_IDLE_SESSIONS as u64
    }) {
        return Err(invalid_data());
    }
    if metrics
        .client
        .templates
        .iter()
        .any(|template| template.template_id == digest(culprit_mssql_knowledge::statement_texts::query().as_bytes()))
    {
        return Err(invalid_data());
    }
    Ok(())
}

async fn identify(client: &mut MsClient, database: &str) -> Result<(NativeActivityIdentity, String)> {
    let row = tokio::time::timeout(SETUP_TIMEOUT, crate::conn::query_one(client, IDENTIFY_OWNED_SESSION))
        .await
        .map_err(|_| CollectionStop::TimedOut.error())?
        .map_err(crate::conn::map_error)?;
    if text(&row, "database_name")? != database {
        return Err(invalid_data());
    }
    let database_id = text(&row, "database_id")?;
    if !database_id.parse::<i16>().is_ok_and(|id| id > 0 && id.to_string() == database_id) {
        return Err(invalid_data());
    }
    Ok((
        NativeActivityIdentity {
            id: text(&row, "session_id")?,
            generation: crate::sql_time::native_time(&text(&row, "session_generation")?)?,
        },
        database_id,
    ))
}

async fn capture_idle(
    reader: &mut ActivityReader<MeasuredRead>,
    identities: &[(NativeActivityIdentity, String)],
) -> Result<NativeActivityFrame<MssqlActivityPoint>> {
    let pending =
        capture::PendingActivityFrame::begin(reader, capture::ActivityAuthorityPolicy::RetainPartialBaseline).await?;
    let completed = pending.finish(reader).await?;
    let rows = crate::activity::census::redacted_points(completed.frame.records);
    NativeActivityIndex::new(rows.iter())?;
    let read = NativeActivityFrame { context: completed.context, snapshot: completed.snapshot, rows };
    for (identity, database_id) in identities {
        let mut matching = read.rows.iter().filter(|row| &row.key.session == identity);
        let Some(row) = matching.next() else { return Err(invalid_data()) };
        let context = row.session_context.as_deref().ok_or_else(invalid_data)?;
        let Some(native) = context.native.as_deref() else { return Err(invalid_data()) };
        if native.session_database_id.as_deref() != Some(database_id.as_str())
            || native.session_database_name.as_deref()
                != read.context.target.database().map(|database| database.database.as_str())
            || native.request_database_id.is_some()
            || native.elapsed_ms.as_deref().is_none_or(|value| value.parse::<u32>().is_err())
            || row.statement_identity.is_some()
        {
            return Err(invalid_data());
        }
        if matching.next().is_some()
            || !row.idle
            || row.key.request.is_some()
            || row.request_counters.is_some()
            || row.open_transactions != Some(0)
            || row.scope != ActivityScopeBasis::SessionDatabase
            || context.lifecycle != SessionLifecycle::Idle
            || context.client_library.is_none()
            || row.wait.is_some()
        {
            return Err(invalid_data());
        }
    }
    Ok(read)
}
