//! Owned SQL Server 2022 `ASYNC_NETWORK_IO` native acceptance:
//! 1. Single-request sort stream paused after row 1 holds a positive execution memory grant AND a shared table lock,
//!    later blocking a collateral DDL waiter on `LCK_M_SCH_M`.
//! 2. The second `Activity` poll in which the request stands still -> `SourceRead(OutputGrantRetention)`
//!    (`MemorySource`), and the one in which somebody has waited for a second -> `FocusedBlocking`.
//! 3. Draining the stream unblocks the waiter -> ended `OutputGrantRetention` + ended `FocusedBlocking` + post-drain `Activity`.
//! 4. Canonical reopen after actor retirement -> Gold `DerivedDiagnosis` (active + resolved) for both mechanisms,
//!    without inferring HTTP calls, application loops, sustained duration, or network faults.

use super::*;
use crate::capture_fixtures::mssql_test_ext::MssqlAnswer;
use crate::registry::mssql_server_tests::{FixtureSource, capture_request};
use culprit_check_kit::incident_limit::WaitLimit;
use culprit_core::evidence::EvidenceCapture;
use culprit_core::evidence::NativeProjection;
use culprit_model::{NativeActivityIdentity, error::Result, identity::FocusedRequestMembership};
use culprit_model::{blocking::OutputBlockingStatus, limits::OperationGuard};
use culprit_mssql::source_read::output_grant::OutputGrantRetentionAnswer;
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_mssql_portable::reports::memory::OutputGrantRetentionStatus;
use culprit_mssql_provider::native_test_support::{self, OUTPUT_STREAM_ROWS, OutputRetentionFixture, SourceEndpoint};
use culprit_native_collector::collector::{
    analytical::test_support::native_capture::{Captured, OwnedCaptures},
    outbox::CompletedCaptureBudget,
    synthesis::{SynthesisCapture, SynthesisInput, SynthesisRequest},
};
use culprit_protocol::{CollectionStatus, CollectionSubject, DiagnosticLifecycle, collector_fleet::ActivityPolicy};
use serde_json::json;
use tokio_util::sync::CancellationToken;

#[tokio::test]
#[ignore = "requires nonce-owned loopback SQL Server with CULPRIT_MSSQL_SOURCE_TEST_PORT/PASSWORD and explicit CULPRIT_NATIVE_COST_RECEIPT_DIR"]
async fn owned_mssql_output_wait_retains_grant_and_lock_then_drains_and_resolves_through_canonical_gold() {
    native_test_support::run_output_retention_case(|mut fixture, cancellation| {
        Box::pin(async move { Box::pin(prove(&mut fixture, &cancellation)).await })
    })
    .await;
}

async fn prove(fixture: &mut OutputRetentionFixture<'_>, cancellation: &CancellationToken) -> Result<()> {
    let endpoint = fixture.endpoint()?;
    let mut captures = OwnedCaptures::new()?;
    eprintln!("owned mssql output retention phase: start actors");
    let output_id = Box::pin(fixture.start(cancellation)).await?;

    eprintln!("owned mssql output retention phase: capture two polls of a client that has stopped");
    let policy = ActivityPolicy { blocked_after_ms: 1000, running_after_ms: Some(1000) };
    let poll = CollectionSelection::plain_activity;
    let first = Box::pin(capture(&mut captures, &endpoint, poll(), cancellation)).await?;
    let before = observed(&first, None, &policy)?.checkpoint;
    assert!(output_episode(&before, &output_id).is_none(), "one poll can't show that a client has stopped");
    let apart = WaitLimit::CLIENT.stands_still.expect("a limit for a client that has stopped").apart_ms;
    tokio::time::sleep(std::time::Duration::from_millis(apart)).await;
    let basis = Box::pin(capture(&mut captures, &endpoint, poll(), cancellation)).await?;
    eprintln!("owned mssql output retention phase: select the episode of the client");
    let (output_ep, output_focus, output_exec) = client_wait(&basis, &before, &output_id, &policy)?;

    eprintln!("owned mssql output retention phase: block somebody & capture the poll that sees it");
    let waiter_id = Box::pin(fixture.block_somebody(&output_id, WaitLimit::WAIT.lasts_ms, cancellation)).await?;
    let blocked = Box::pin(capture(&mut captures, &endpoint, poll(), cancellation)).await?;
    let (lock_ep, lock_focus) = lock_wait(&blocked, &waiter_id, &policy)?;

    eprintln!("owned mssql output retention phase: capture OutputGrantRetention");
    let grant_sel =
        CollectionSelection::SourceRead { focus: Box::new(output_focus.clone()), execution: Box::new(output_exec) };
    let grant_cap = Box::pin(capture(&mut captures, &endpoint, grant_sel.clone(), cancellation)).await?;

    eprintln!("owned mssql output retention phase: capture FocusedBlocking");
    let block_sel = CollectionSelection::focused_blocking(Box::new(lock_focus));
    let block_cap = Box::pin(capture(&mut captures, &endpoint, block_sel.clone(), cancellation)).await?;

    // Intervention: drain the paused ASYNC_NETWORK_IO stream and verify the collateral DDL waiter completes.
    eprintln!("owned mssql output retention phase: drain stream & finish collateral waiter");
    let drained_rows = Box::pin(fixture.drain_and_finish(cancellation)).await?;
    assert_eq!(drained_rows, OUTPUT_STREAM_ROWS);

    eprintln!("owned mssql output retention phase: capture post-drain ended controls");
    let grant_ended = Box::pin(capture(&mut captures, &endpoint, grant_sel, cancellation)).await?;
    let block_ended = Box::pin(capture(&mut captures, &endpoint, block_sel, cancellation)).await?;
    let recovered =
        Box::pin(capture(&mut captures, &endpoint, CollectionSelection::plain_activity(), cancellation)).await?;

    eprintln!("owned mssql output retention phase: verify retained & reopen");
    let all = [&basis, &blocked, &grant_cap, &block_cap, &grant_ended, &block_ended, &recovered];
    for cap in all {
        Box::pin(captures.verify_retained(cap)).await?;
    }

    let reopened = Box::pin(reopen_all(&captures, &all.map(|cap| &**cap))).await?;
    let reopened_refs = reopened.captures().collect::<Vec<_>>();
    let [r_basis, r_blocked, r_grant, r_block, r_grant_ended, r_block_ended, r_recovered] = reopened_refs.as_slice()
    else {
        panic!()
    };

    eprintln!("owned mssql output retention phase: evaluate OutputGrantRetention active + ended + resolved Gold");
    // 1. Verify OutputGrantRetention positive, ended, and resolved Gold.
    let roster = culprit_portable_roster::builtin_roster();
    let basis_original = r_basis.verified_original()?;
    let (grant_answer, active) = evaluate_grant(&basis_original, r_grant, &output_focus, &output_id)?;
    assert_eq!(active, OutputGrantRetentionStatus::Observed);
    let (_, ended) = evaluate_grant(&basis_original, r_grant_ended, &output_focus, &output_id)?;
    assert_ne!(ended, OutputGrantRetentionStatus::Observed);

    let answered_output_ep = output_ep
        .enroll_source_read(output_focus.clone())?
        .transition_source_read(&output_focus, SourceReadStageState::Collecting)?
        .transition_source_read(
            &output_focus,
            SourceReadStageState::Answered {
                answer: Box::new(SourceReadAnswer::Mssql(MssqlAnswer::OutputGrantRetention(Box::new(grant_answer)))),
            },
        )?;
    let grant_hist = history(answered_output_ep.clone(), 996_100).await;
    let grant_gold = synthesize(&reopened, &[&grant_hist], &[r_basis, r_grant])?;
    grant_gold.validate()?;
    let [grant_inc] = grant_gold.incidents.as_slice() else { panic!() };
    assert_eq!(grant_inc.with(Role::Affected).len(), 1);
    assert!(grant_inc.blames_no_statement());
    assert!(!grant_inc.claimed().is_empty());

    let resolved_output_rev = resolve_episode(r_recovered, &answered_output_ep, &policy)?;
    let grant_res_hist = history_revision(resolved_output_rev, 996_101).await;
    let grant_res_gold = synthesize(&reopened, &[&grant_res_hist, &grant_hist], &[r_basis, r_grant, r_recovered])?;
    grant_res_gold.validate()?;
    assert!(grant_res_gold.incidents.iter().any(|i| i.entry.lifecycle == DiagnosticLifecycle::Resolved));

    // 2. Verify OutputBlocking positive, ended, and resolved Gold.
    let block_orig = r_block.verified_original()?;
    let block_refs = (0..block_orig.records().len()).map(|i| block_orig.reference(i)).collect::<Result<Vec<_>>>()?;
    let block_frame_rows = block_refs
        .iter()
        .zip(block_orig.records())
        .map(|(r, row)| {
            let TelemetryRecord::Activity(obs) = &row.row().record else { panic!() };
            ActivityFrameRow { observation: obs, reference: Some(r) }
        })
        .collect::<Vec<_>>();
    let block_report = culprit_core::analysis::focused_blocking::explain_in_roster(
        block_orig.source(),
        &block_frame_rows,
        true,
        &roster,
    )?;
    assert_eq!(block_report.output_retention.evidence.status, OutputBlockingStatus::Observed);

    let now = chrono::Utc::now().to_rfc3339();
    let answered_lock_rev = answered_lock_wait(&r_blocked.verified_original()?, &block_orig, lock_ep, &now);
    drop(block_orig);

    let ended_block_orig = r_block_ended.verified_original()?;
    let SourceObservation::Activity {
        header: Some(ActivityCaptureHeader::FocusedBlocking { result: ended_block_res }),
        ..
    } = &ended_block_orig.source().observation
    else {
        panic!()
    };
    assert_eq!(ended_block_res.membership, FocusedRequestMembership::NotObserved);

    let lock_hist = history_revision(answered_lock_rev.clone(), 996_110).await;
    let lock_gold = synthesize(&reopened, &[&lock_hist], &[r_blocked, r_block])?;
    lock_gold.validate()?;
    let [lock_inc] = lock_gold.incidents.as_slice() else { panic!() };
    assert_eq!(lock_inc.with(Role::Affected).len(), 1);
    assert_eq!(lock_inc.with(Role::HeadBlocker).len(), 1);
    assert!(lock_inc.blames_no_statement());

    let resolved_lock_rev = resolve_episode(r_recovered, &answered_lock_rev.episode, &policy)?;
    let lock_res_hist = history_revision(resolved_lock_rev, 996_111).await;
    let lock_res_gold = synthesize(&reopened, &[&lock_res_hist, &lock_hist], &[r_blocked, r_block, r_recovered])?;
    lock_res_gold.validate()?;
    assert!(lock_res_gold.incidents.iter().any(|i| i.entry.lifecycle == DiagnosticLifecycle::Resolved));

    native_test_support::save_output_retention_receipt(&json!({
        "drained_rows": drained_rows,
        "source_queries": [
            first.manifest.source_queries,
            basis.manifest.source_queries,
            blocked.manifest.source_queries,
            grant_cap.manifest.source_queries,
            block_cap.manifest.source_queries,
            grant_ended.manifest.source_queries,
            block_ended.manifest.source_queries,
            recovered.manifest.source_queries,
        ],
        "grant_gold_attribution": grant_inc.case.status,
        "blocking_gold_attribution": lock_inc.case.status,
        "http_or_network_fault_inferred": false,
        "native_cost_qualified": false,
    }))?;
    Ok(())
}

pub(super) fn synthesize(
    input: &SynthesisInput,
    histories: &[&EvidenceCapture],
    captures: &[&SynthesisCapture],
) -> Result<DerivedDiagnosis> {
    let hist_origs = histories.iter().map(|h| h.verified_original()).collect::<Result<Vec<_>>>()?;
    let cap_origs = captures.iter().map(|c| c.verified_original()).collect::<Result<Vec<_>>>()?;
    let mut originals: Vec<&NativeProjection<'_>> = Vec::new();
    originals.extend(hist_origs.iter());
    originals.extend(cap_origs.iter());
    ChecksSynthesizer::new_in(
        Arc::new(culprit_core::analysis::Pipeline::builtin()),
        "native-mssql-output-retention-1",
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )?
    .analyze_originals(&originals, input.recorded_at(), input.display(), vec![])
}

pub(super) async fn capture(
    captures: &mut OwnedCaptures,
    endpoint: &SourceEndpoint,
    selection: CollectionSelection,
    cancellation: &CancellationToken,
) -> Result<Box<Captured>> {
    capture_from(captures, FixtureSource::new(endpoint), selection, cancellation).await
}

pub(super) async fn capture_from(
    captures: &mut OwnedCaptures,
    factory: FixtureSource,
    selection: CollectionSelection,
    cancellation: &CancellationToken,
) -> Result<Box<Captured>> {
    let request = capture_request(CollectionSubject::Database, selection)?;
    let cap = Box::new(
        Box::pin(captures.capture("owned-mssql-output-retention", request, cancellation, move |_| factory.clone()))
            .await?,
    );
    assert_eq!(cap.manifest.status, CollectionStatus::Complete);
    let metrics = cap.manifest.read_metrics.as_ref().unwrap();
    assert!(metrics.is_valid() && !metrics.has_unconfirmed_work());
    assert_eq!((metrics.active_tasks, metrics.untracked_tasks), (0, 0));
    Ok(cap)
}

pub(super) async fn reopen_all(captures: &OwnedCaptures, originals: &[&Captured]) -> Result<SynthesisInput> {
    let budget = CompletedCaptureBudget::default();
    let operation = OperationGuard::new(budget.timeout)?;
    let request = SynthesisRequest {
        primary: originals[0].capture_ref()?,
        context: originals[1..].iter().map(|c| c.capture_ref()).collect::<Result<Vec<_>>>()?,
        budget,
    };
    captures.delivery().with_synthesis_inputs(request, operation.handle(), (), Ok).await
}

fn observed(
    basis: &Captured,
    before: Option<&DiagnosticCheckpoint>,
    policy: &ActivityPolicy,
) -> Result<DiagnosticObservationUpdate> {
    let refs = (0..basis.records.len()).map(|i| basis.reference(i)).collect::<Result<Vec<_>>>()?;
    let rows = basis
        .records
        .iter()
        .zip(&refs)
        .map(|(row, r)| {
            let TelemetryRecord::Activity(obs) = &row.record else { panic!() };
            DiagnosticActivityRow { reference: r, observation: obs }
        })
        .collect::<Vec<_>>();
    let at = chrono::Utc::now().to_rfc3339();
    observe_diagnostic_activity(basis.source()?, &basis.capture_ref()?, &rows, before, policy, &at)
}

/// The case of this waiting session, and what the collector asks about it.
pub(super) fn lock_wait(
    basis: &Captured,
    waiter: &NativeActivityIdentity,
    policy: &ActivityPolicy,
) -> Result<(DiagnosticEpisode, ActivityRequestFocus)> {
    let episode = observed(basis, None, policy)?
        .checkpoint
        .episodes
        .into_iter()
        .find(|ep| matches!(&ep.signal, DiagnosticSignal::LockWait { key, .. } if key.session == *waiter))
        .unwrap_or_else(|| panic!("no case of the waiter. The poll has {}", shown(basis, waiter)));
    let is_waiter = |row: &TelemetryRecord| matches!(row, TelemetryRecord::Activity(obs) if obs.key.session == *waiter);
    let at = basis.records.iter().position(|row| is_waiter(&row.record)).unwrap();
    let TelemetryRecord::Activity(observation) = &basis.records[at].record else { panic!() };
    let DiagnosticFocusPlan::Ready(planned) =
        episode.plan_focus(basis.source()?, observation, &basis.reference(at)?)?
    else {
        panic!()
    };
    let DiagnosticFocus::Blocking { focus, .. } = *planned else { panic!() };
    Ok((episode, *focus))
}

/// What a poll says of one session, for the message of a test that expected something else.
fn shown(poll: &Captured, session: &NativeActivityIdentity) -> String {
    let rows = poll.records.iter().filter_map(|row| match &row.record {
        TelemetryRecord::Activity(row) if row.key.session == *session => Some(row),
        _ => None,
    });
    let rows = rows.map(|row| (&row.scope, &row.state, row.elapsed_ms, &row.wait, &row.request_counters));
    let context = poll.activity_context().map(|context| (context.observed_from, context.observed_until));
    format!("{:?}, read in {context:?}", rows.collect::<Vec<_>>())
}

fn output_episode<'a>(
    checkpoint: &'a DiagnosticCheckpoint,
    output: &NativeActivityIdentity,
) -> Option<&'a DiagnosticEpisode> {
    let is_about = |signal: &DiagnosticSignal| matches!(signal, DiagnosticSignal::ClientResultOutput { key, .. } if key.session == *output);
    checkpoint.episodes.iter().find(|episode| is_about(&episode.signal))
}

/// The case of the request whose client has stopped, and what the collector asks about it.
fn client_wait(
    basis: &Captured,
    before: &DiagnosticCheckpoint,
    output: &NativeActivityIdentity,
    policy: &ActivityPolicy,
) -> Result<(DiagnosticEpisode, SourceReadFocus, SourceReadExecutionScope)> {
    let source = basis.source()?;
    let update = observed(basis, Some(before), policy)?;
    let still = |checkpoint: &DiagnosticCheckpoint| {
        checkpoint.watches.iter().map(|watch| format!("{:?}", watch.short.still)).collect::<Vec<_>>()
    };
    let episode = output_episode(&update.checkpoint, output).cloned().unwrap_or_else(|| {
        let (first, now) = (still(before), still(&update.checkpoint));
        panic!("no case of the client that has stopped. The poll has {}\nThe first remembered {first:?}\nThis one remembers {now:?}", shown(basis, output))
    });
    let is_output = |row: &TelemetryRecord| matches!(row, TelemetryRecord::Activity(obs) if obs.key.session == *output);
    let at = basis.records.iter().position(|row| is_output(&row.record)).unwrap();
    let question = SourceReadQuestion::Mssql(MssqlQuestion::OutputGrantRetention);
    let focus =
        SourceReadFocus::from_followup_input(question, &episode, source, &basis.reference(at)?, &basis.records[at])?
            .unwrap();
    let execution = SourceReadExecutionScope::from_context(focus.question, &source.source_read_context()?)?;
    Ok((episode, focus, execution))
}

fn evaluate_grant(
    basis: &NativeProjection<'_>,
    capture: &SynthesisCapture,
    focus: &SourceReadFocus,
    output_id: &NativeActivityIdentity,
) -> Result<(OutputGrantRetentionAnswer, OutputGrantRetentionStatus)> {
    let activity = basis
        .records()
        .iter()
        .find(|row| matches!(&row.row().record, TelemetryRecord::Activity(obs) if obs.key.session == *output_id))
        .expect("basis must contain the output session");
    let result = capture.verified_original()?;
    let refs = (0..result.records().len()).map(|i| result.reference(i)).collect::<Result<Vec<_>>>()?;
    let pairs = refs.iter().zip(result.records()).map(|(r, row)| (r, row.row())).collect::<Vec<_>>();
    let SourceReadAnswer::Mssql(MssqlAnswer::OutputGrantRetention(answer)) =
        focus.answer_from_originals(basis.source(), activity.row(), result.source(), result.original(), &pairs)?
    else {
        panic!("expected OutputGrantRetention")
    };
    let read = CapturedRows::<culprit_core::Observation>::reconstruct(&result)?;
    let report = super::output_grant::standalone(focus, &answer, read.as_read())?;
    Ok((*answer, report.status))
}

fn resolve_episode(
    recovered: &SynthesisCapture,
    episode: &DiagnosticEpisode,
    policy: &ActivityPolicy,
) -> Result<DiagnosticRevision> {
    let orig = recovered.verified_original()?;
    let refs = (0..orig.records().len()).map(|i| orig.reference(i)).collect::<Result<Vec<_>>>()?;
    let rows = orig
        .records()
        .iter()
        .zip(&refs)
        .map(|(row, r)| {
            let TelemetryRecord::Activity(obs) = &row.row().record else { panic!() };
            DiagnosticActivityRow { reference: r, observation: obs }
        })
        .collect::<Vec<_>>();
    let prev = DiagnosticCheckpoint {
        controller_version: DIAGNOSTIC_CONTROLLER_VERSION,
        target: episode.scope.target.clone(),
        input: episode.latest.capture_ref(),
        watches: after_quiet_minutes(episode).into(),
        ended: vec![],
        recorded: vec![],
        episodes: vec![episode.clone()],
    };
    let update = observe_diagnostic_activity(
        orig.source(),
        orig.original(),
        &rows,
        Some(&prev),
        policy,
        &chrono::Utc::now().to_rfc3339(),
    )?;
    Ok(update
        .revisions
        .into_iter()
        .find(|r| r.episode.id == episode.id && r.episode.lifecycle == DiagnosticLifecycle::Resolved)
        .unwrap())
}
