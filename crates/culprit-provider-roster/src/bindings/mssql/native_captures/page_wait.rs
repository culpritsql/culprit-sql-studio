//! Compare the original page-wait incident with a later read after its native actors settle.

use culprit_core::telemetry::NativeDataset;
use culprit_mssql::request_work::page_waits::{PageWaitRelation, PageWaitRequestState};
use culprit_mssql_portable::reports::focus::FocusSourceState;

use culprit_mssql::dataset::MssqlDataset;

use super::{Captured, OwnedCaptures, require_readable_capture, smaller_login::SmallerLogin};
use crate::mssql::{
    MssqlInvestigationSourceExt as _, MssqlObservationBodyExt as _, page_waits::PageWaitActivityEvidence, telemetry::*,
};
use culprit_model::{ActivityScopeBasis, plan::DefinitionPayload};
use culprit_model::{
    coverage::SourceOutcome,
    error::{Error, Result},
    wait_resources::WaitResourceKind,
};
use culprit_mssql::request_work::page_waits::report::PageWaitReport;
use culprit_mssql_provider::native_test_support::{
    PageFixture, WRITER_APPLICATIONS, WRITERS_PER_PATTERN, receipt_directory, run_page_case, save_cost_receipt,
};
use culprit_protocol::activity::{AskedChain, ChainMember, RequestWork};
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;

const MAX_BASELINES: usize = 8;
const BASELINE_INTERVAL: Duration = Duration::from_millis(10);
// Admin+seed session SET2, ownership1, DB setup1, seed4, sixteen actor SETs/commands32, DB cleanup1.
const FIXTURE_DISPATCH_CAP: u32 = 41;

#[tokio::test]
#[ignore = "requires disposable loopback SQL Server and CULPRIT_MSSQL_SOURCE_TEST_PORT / CULPRIT_MSSQL_SOURCE_TEST_PASSWORD"]
async fn a_retained_native_baseline_survives_work_ending_before_its_focused_lookup() {
    run_page_case(|fixture| Box::pin(prove(fixture))).await;
}

async fn prove(fixture: &mut PageFixture<'_>) -> Result<()> {
    let directory = receipt_directory();
    let mut captures = OwnedCaptures::new(fixture.provider()?)?;
    let login = SmallerLogin::in_its_database(fixture).await?;
    let cancellation = CancellationToken::new();
    let preparing = Instant::now();
    let work = fixture.start_page_writers().await?;
    let preparation_ms = preparing.elapsed().as_secs_f64() * 1000.0;
    let mut selected = None;
    let mut baseline_reads = 0;
    let mut baseline_total_allowance = 0;
    let mut baseline_captures = 0;
    for _ in 0..MAX_BASELINES {
        if fixture.workers_finished() {
            break;
        }
        let captured = captures.capture(CollectionSelection::plain_activity(), &cancellation).await?;
        require_readable_capture(&captured)?;
        baseline_captures += 1;
        baseline_reads += captured.manifest.source_queries;
        baseline_total_allowance += captured.manifest.request.budget.max_queries;
        if let Some((focus, waiters)) = select_original(&captured)? {
            captures.verify_retained(&captured).await?;
            save_cost_receipt(
                &directory,
                "ended-page-wait-original-before-retirement",
                &serde_json::json!({
                    "original_manifest":captured.manifest,"original_row":captured.records[focus.participant.parent.row_ordinal as usize],
                    "original_reference":focus.participant.parent,"original_focus":focus,
                    "named_peers":waiters.members.len(),"peers_left_out":waiters.left_out,
                    "native_latch_holder_proved":false,"page_aba_excluded":false,"native_cost_qualified":false,
                }),
            )?;
            let asked = CollectionSelection::focused_wait_snapshot(
                SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageWaitTargets)),
                focus.clone(),
            );
            let at_work = captures.capture(asked, &cancellation).await?;
            login.is_told("mssql.focused-page-wait", &mut captures, &at_work).await?;
            selected = Some((captured, focus, waiters));
            break;
        }
        tokio::time::sleep(BASELINE_INTERVAL).await;
    }
    let completed = fixture.finish_workload().await?;
    let work_ms = work.elapsed().as_secs_f64() * 1000.0;
    let (original, focus, waiters) = selected.ok_or_else(|| {
        Error::invalid("finite native work exposed no complete original page-latch Activity capture with named work")
    })?;
    let detail = captures
        .capture(
            CollectionSelection::focused_wait_snapshot(
                SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageWaitTargets)),
                focus.clone(),
            ),
            &cancellation,
        )
        .await?;
    require_readable_capture(&detail)?;
    let source = detail.source()?;
    let SourceObservation::Snapshot {
        snapshot,
        header: None,
        scope: Some(crate::mssql::EngineFact::Mssql(crate::mssql::MssqlFact::FocusedPageWaitScope { result })),
    } = &source.observation
    else {
        return Err(Error::invalid("native followup lost its original typed focus"));
    };
    let records = detail.records.iter().map(|row| &row.record).collect::<Vec<_>>();
    let page = require_ended_focus(&focus, result, &records)?;
    let enrichment_observed = enrichment_observed(
        detail.manifest.read_metrics.as_ref().ok_or_else(|| Error::invalid("native read metrics absent"))?,
    );
    if enrichment_observed == Some(true) {
        return Err(Error::invalid("ended focus read the SQL of another request"));
    }
    let report = original.with_activity_frame(|frame| {
        let [coverage] = snapshot.sources.as_slice() else {
            return Err(Error::invalid("native source coverage changed"));
        };
        crate::mssql::page_waits::explain(
            &[page],
            Some(&SourceOutcome {
                source: culprit_model::SourceId::parse(&coverage.source).expect("a valid source identifier"),
                state: coverage.state,
                reason: None,
            }),
            Some(PageWaitActivityEvidence::Focused { source, original: &focus.participant, frame }),
            culprit_model::engine_access::EngineAccess::admitted(owner()),
        )
    })?;
    require_original_incident(&focus, &report)?;
    let question = MssqlDiagnosticFocus::PageWait { focus: Box::new(focus.clone()), waiters: Some(waiters.clone()) };
    let selection = DiagnosticFocus::own(question)
        .activity_selection()
        .ok_or_else(|| Error::invalid("a question about a page has a selection"))?;
    let texts = captures.capture(selection, &cancellation).await?;
    require_readable_capture(&texts)?;
    let reply = texts.source()?.focused_page_wait().ok_or_else(|| Error::invalid("no answer about the page"))?;
    let known = require_texts_of_everybody(&focus, &waiters, reply)?;
    captures.verify_retained(&original).await?;
    captures.verify_retained(&detail).await?;
    captures.verify_retained(&texts).await?;
    save_cost_receipt(
        &directory,
        "ended-page-wait-original-after-retirement",
        &serde_json::json!({
            "proof":"native-original-outbox-incident-after-workers-end",
            "original_manifest":original.manifest,"original_reference":focus.participant.parent,
            "focused_manifest":detail.manifest,"report":report,
            "native_request_outcome":result.request,"current_page_rows":snapshot.records,
            "sql_enrichment_observed":enrichment_observed,"page_read_once":page.read_once,"header_lookup_eligible":result.permits_page_lookup(),
            "statements_known_after_their_end":known.statements,"batches_known_after_their_end":known.batches,
            "text_read_metrics":texts.manifest.read_metrics,
            "original_sealed_files_reverified":true,"actors_joined":completed.len(),
            "completed_fixture_inserts":completed.iter().map(|worker|worker.inserts).sum::<u64>(),
            "baseline_captures":baseline_captures,"baseline_capture_limit":MAX_BASELINES,
            "baseline_source_reader_queries":baseline_reads,"baseline_total_allowance_including_setup":baseline_total_allowance,
            "followup_source_reader_queries":detail.manifest.source_queries,
            "followup_total_allowance_including_setup":detail.manifest.request.budget.max_queries,
            "text_source_reader_queries":texts.manifest.source_queries,
            "text_total_allowance_including_setup":texts.manifest.request.budget.max_queries,
            "source_session_setup_allowance":baseline_captures+2,
            "fixture_dispatch_cap_including_all_session_setup_and_database_cleanup":FIXTURE_DISPATCH_CAP,
            "combined_dispatch_cap":baseline_total_allowance+detail.manifest.request.budget.max_queries
                +texts.manifest.request.budget.max_queries+FIXTURE_DISPATCH_CAP,
            "fixture_setup_client_ms":fixture.setup_elapsed_ms(),"workload_connection_preparation_client_ms":preparation_ms,
            "fixture_work_client_ms":work_ms,"writers":WRITERS_PER_PATTERN*WRITER_APPLICATIONS.len(),
            "fixture_work_limit_ms":4000,"fixture_data_limit_mb":64,
            "native_latch_holder_proved":false,"physical_io_cause_proved":false,"page_aba_excluded":false,
            "request_id_reuse_proved":false,"native_cost_qualified":false,"live_warehouse_proved":false,
        }),
    )?;
    Ok(())
}

/// Keep the entire chain that the incident would ask about. An unnamed request cannot prove recall after retirement.
fn named_waiters(original: &Captured, focus: &ActivityWaitFocus) -> Result<Option<AskedChain>> {
    original.with_activity_frame(|frame| {
        let key = &focus.participant.original.key;
        let page = culprit_protocol::blocking::Contended::Resource(focus.resource.clone());
        let waiters = culprit_checks::blocking::rest_of_the_chain(&frame.into(), key, Some(&page));
        let named = waiters.members.iter().all(|member| !matches!(member.work(), RequestWork::Unnamed));
        Ok(named.then_some(waiters))
    })
}

#[derive(Debug, Default, PartialEq, Eq)]
struct RecalledTexts {
    statements: usize,
    batches: usize,
}

/// The lead always names a statement. A peer can instead name a whole batch. Never accept one in place of the other.
fn require_texts_of_everybody(
    expected: &ActivityWaitFocus,
    asked: &AskedChain,
    result: &ActivityWaitFocusResult,
) -> Result<RecalledTexts> {
    require_retired_request(expected, result)?;
    let lead = ChainMember::of(&expected.participant.original);
    if lead.statement.is_none() || !expected.participant.accepts_chain(asked) || !result.answers(Some(asked)) {
        return Err(Error::invalid("the recalled work does not match the recorded page-wait question"));
    }
    let said = result.waiters.as_ref().ok_or_else(|| Error::invalid("nobody asked what the waiters ran"))?;
    if !said.missing.is_empty() {
        return Err(Error::invalid(format!("the recall query did not complete: {:?}", said.missing)));
    }
    let mut known = RecalledTexts::default();
    for (position, member) in std::iter::once(&lead).chain(&asked.members).enumerate() {
        let answer = said
            .answers
            .iter()
            .find(|answer| answer.key == member.key)
            .ok_or_else(|| Error::invalid(format!("no reply for page-wait participant {position}")))?;
        let text = match member.work() {
            RequestWork::Statement(_) => {
                known.statements += 1;
                &answer.statement
            }
            RequestWork::Code(batch) => {
                known.batches += 1;
                answer
                    .code
                    .as_ref()
                    .filter(|code| &code.identity == batch)
                    .and_then(|code| code.batch())
                    .ok_or_else(|| Error::invalid(format!("no matching batch for page-wait participant {position}")))?
            }
            RequestWork::Unnamed => return Err(Error::invalid("the poll did not name the waiter's work")),
        };
        match text {
            DefinitionPayload::Available { text, is_cut: false, .. } if !text.trim().is_empty() => {}
            DefinitionPayload::Available { .. } => {
                return Err(Error::invalid(format!("incomplete text for page-wait participant {position}")));
            }
            DefinitionPayload::Unavailable { reason } => {
                return Err(Error::invalid(format!("no text for page-wait participant {position}: {reason:?}")));
            }
        }
    }
    Ok(known)
}

fn select_original(capture: &Captured) -> Result<Option<(ActivityWaitFocus, AskedChain)>> {
    let native =
        capture.source()?.observation.activity().ok_or_else(|| Error::invalid("original Activity header absent"))?;
    let context = capture.activity_context()?;
    if !context.has_qualified_local_owner() || context.database_writable.is_none() || native.epoch.is_none() {
        return Err(Error::invalid("original native member/process/role unavailable"));
    }
    if !native.coverage.complete_scope {
        return Ok(None);
    }
    for (ordinal, row) in capture.records.iter().enumerate() {
        let TelemetryRecord::Activity(original) = &row.record else {
            return Err(Error::invalid("original Activity stream changed"));
        };
        if original.statement_identity.is_none()
            || original.scope != ActivityScopeBasis::RequestDatabase
            || !original
                .client
                .as_ref()
                .and_then(|client| client.application.as_deref())
                .is_some_and(|name| WRITER_APPLICATIONS.contains(&name))
        {
            continue;
        }
        let Some(resource) = original.wait.as_ref().and_then(|wait| {
            wait.identified_resources.iter().find(|resource| resource.kind == WaitResourceKind::MemoryPage)
        }) else {
            continue;
        };
        let focus = ActivityWaitFocus {
            resource: resource.clone(),
            participant: ActivityRequestFocus {
                partition: context.partition.clone(),
                database_writable: context.database_writable,
                parent: capture.reference(ordinal)?,
                target: context.target.clone(),
                source: capture.source()?.source.clone(),
                epoch: native.epoch.clone(),
                original_observed_at: native.at.clone(),
                statement_identity: original.statement_identity.clone(),
                original: original.as_ref().clone(),
            },
        };
        if !focus.is_valid() {
            return Err(Error::invalid("sealed original did not yield a valid native page focus"));
        }
        if let Some(waiters) = named_waiters(capture, &focus)? {
            return Ok(Some((focus, waiters)));
        }
    }
    Ok(None)
}

/// The one row that is left is the request of the poll. Its page was read once, or the row says why not.
fn require_ended_focus<'a>(
    expected: &ActivityWaitFocus,
    result: &ActivityWaitFocusResult,
    records: &[&'a TelemetryRecord],
) -> Result<&'a PageWaitObservation> {
    let page = match records {
        [TelemetryRecord::Operational(row)] => row.body.page_wait(),
        _ => None,
    };
    require_retired_request(expected, result)?;
    page.filter(|page| page.request == expected.participant.original && page.came_after_wait())
        .ok_or_else(|| Error::invalid("ended native work left no page, or the page of another request"))
}

fn require_retired_request(expected: &ActivityWaitFocus, result: &ActivityWaitFocusResult) -> Result<()> {
    if !result.is_valid()
        || result.focus != *expected
        || result.source != FocusSourceState::Matched
        || !matches!(result.request, PageWaitRequestState::Missing | PageWaitRequestState::Changed)
        || result.wait != PageWaitRelation::Unqualified
        || result.permits_page_lookup()
    {
        return Err(Error::invalid("ended native work was replaced or promoted to a current mapped page"));
    }
    Ok(())
}

/// Restricted/oversized accounting previews cannot prove zero enrichment. The typed source still must
/// refuse lookup and publish no current page; visible forbidden work remains a hard fixture failure.
fn enrichment_observed(metrics: &ReadWorkMetrics) -> Option<bool> {
    let mut complete = !metrics.templates.is_empty();
    for template in &metrics.templates {
        match &template.statement {
            DefinitionPayload::Available { text, .. } => {
                if text.contains("sys.dm_exec_sql_text(") {
                    return Some(true);
                }
            }
            DefinitionPayload::Unavailable { .. } => complete = false,
        }
    }
    complete.then_some(false)
}
fn require_original_incident(focus: &ActivityWaitFocus, report: &PageWaitReport) -> Result<()> {
    let roster = culprit_portable_roster::builtin_roster();
    let Some(incident) = &report.recorded_incident else {
        return Err(Error::invalid("sealed original incident was lost after retirement"));
    };
    let expected_sql = focus
        .participant
        .original
        .statement
        .clone_redacted_for_grammar(roster.require(&focus.participant.target.engine()).unwrap().grammar());
    if incident.original != focus.participant.parent
        || incident.request != focus.participant.original.key
        || incident.resource != focus.resource
        || incident.observed_at != focus.participant.original_observed_at
        || incident.sql != expected_sql
        || report.entries.iter().any(|entry| entry.request_key != focus.participant.original.key)
    {
        return Err(Error::invalid("retired incident borrowed a later request, SQL or page target"));
    }
    Ok(())
}

fn owner() -> culprit_model::Engine {
    culprit_portable_roster::builtin_roster().require(&culprit_portable_roster::engine_ids::MSSQL).unwrap()
}

mod tests;
