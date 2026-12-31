//! Capture the exact native page writer requests and reject ended or foreign targets.

use culprit_core::telemetry::EngineFocus;
use culprit_core::telemetry::NativeDataset;
use culprit_mssql::request_work::page_waits::{
    PageWaitRequestState,
    writers::{PageWriteOperation, PageWriterTargetState},
};
use culprit_mssql_portable::reports::page_writers::PageWriterRelation;

use culprit_mssql_portable::reports::page_waits::PageWaitTargetKind;

use culprit_mssql::dataset::MssqlDataset;

use super::{Captured, OwnedCaptures, require_readable_capture, smaller_login::SmallerLogin};
use crate::mssql::assertions::page_writer::focused_role_matches;
use crate::mssql::telemetry::*;
use culprit_model::time::ObservationBounds;
use culprit_model::{
    error::{Error, Result},
    wait_resources::WaitResourceKind,
};
use culprit_mssql::catalog::index_operations::MssqlIndexCounter;
use culprit_mssql_provider::native_test_support::{CompletionCounts, PageFixture, WriterRole, run_page_case};
use culprit_protocol::NativeRecordIdentity;
use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant},
};
use tokio_util::sync::CancellationToken;

fn invalid(reason: &str) -> Error {
    Error::invalid(reason)
}

/// The writers wait for their page only now and then, and three reads in a row have to meet the same wait. A busy machine
/// needs many attempts for that: usually 6 seconds' worth, once 58. The first one that meets it ends the search, so more
/// time doesn't weaken the proof.
const QUALIFICATION_DEADLINE: Duration = Duration::from_secs(120);
/// The last attempt and the last wave of writers may still run when the search is over.
const LAST_ATTEMPT: Duration = Duration::from_secs(15);
const NO_WAITER_BACKOFF: Duration = Duration::from_millis(25);

fn accumulate_counts(total_actors: &mut usize, total: &mut CompletionCounts, actors: usize, wave: CompletionCounts) {
    *total_actors += actors;
    total.hot_updates += wave.hot_updates;
    total.other_updates += wave.other_updates;
    total.other_lock_timeouts += wave.other_lock_timeouts;
    total.other_attempts += wave.other_attempts;
}

#[tokio::test]
#[ignore = "requires disposable loopback SQL Server and CULPRIT_MSSQL_SOURCE_TEST_PORT / CULPRIT_MSSQL_SOURCE_TEST_PASSWORD"]
async fn local_native_writer_plans_keep_targeted_writes_separate_from_readers_and_other_resources() {
    run_page_case(|fixture| Box::pin(accept_native_writers(fixture))).await;
}

async fn accept_native_writers(fixture: &mut PageFixture<'_>) -> Result<()> {
    fixture.prepare_writer_pages().await?;
    fixture.start_other_target_gate().await?;
    fixture.begin_index_measurement(QUALIFICATION_DEADLINE + LAST_ATTEMPT).await?;
    let mut captures = OwnedCaptures::new(fixture.provider()?)?;
    let login = SmallerLogin::in_its_database(fixture).await?;
    let mut started = fixture.start_writer_workload().await?;
    let deadline = started + QUALIFICATION_DEADLINE;
    let cancellation = CancellationToken::new();
    let mut outcomes = BTreeMap::<String, u32>::new();
    let mut positive = None;
    let mut total_actors = 0usize;
    let mut total_counts =
        CompletionCounts { hot_updates: 0, other_updates: 0, other_lock_timeouts: 0, other_attempts: 0 };
    let mut wave_running = true;
    let mut attempt = 0usize;
    report_phase(started, "actors-started", attempt, &outcomes);
    while Instant::now() < deadline {
        if fixture.writer_workload_finished() {
            let (actors, wave_counts) = fixture.finish_writer_workload().await?;
            accumulate_counts(&mut total_actors, &mut total_counts, actors, wave_counts);
            wave_running = false;
            report_phase(started, "actors-wave-finished", attempt, &outcomes);
            if Instant::now() >= deadline {
                break;
            }
            started = fixture.start_writer_workload().await?;
            wave_running = true;
            report_phase(started, "actors-wave-restarted", attempt, &outcomes);
        }
        attempt += 1;
        let original = captures.capture(CollectionSelection::plain_activity(), &cancellation).await;
        report_phase(started, "original-activity-returned", attempt, &outcomes);
        let original = original?;
        require_readable_capture(&original)?;
        let Some(waiter) = original_waiter(&original)? else {
            *outcomes.entry("no-original-coordinator-memory-page-wait".into()).or_default() += 1;
            report_phase(started, "original-wait-unavailable", attempt, &outcomes);
            tokio::time::sleep(NO_WAITER_BACKOFF).await;
            continue;
        };
        let page_capture = captures
            .capture(
                CollectionSelection::focused_wait_snapshot(
                    SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageWaitTargets)),
                    waiter.clone(),
                ),
                &cancellation,
            )
            .await;
        report_phase(started, "focused-page-returned", attempt, &outcomes);
        let page_capture = page_capture?;
        require_readable_capture(&page_capture)?;
        if page(&page_capture)?.is_none() {
            continue;
        }
        let reference = page_capture.reference(0)?;
        let plan = original.with_activity_frame(|frame| {
            plan_from_later_row(page_capture.source()?, &page_capture.records[0].record, &reference, frame)
        })?;
        let DiagnosticFocusPlan::Ready(planned) = plan else {
            *outcomes.entry("original-page-cannot-authorize-writer-question".into()).or_default() += 1;
            report_phase(started, "writer-question-unavailable", attempt, &outcomes);
            continue;
        };
        let DiagnosticFocus::Engine(EngineFocus::Mssql(
            crate::mssql::telemetry::MssqlDiagnosticFocus::PageWaitWriters { focus },
        )) = *planned
        else {
            return Err(invalid("native writer planner returned another question"));
        };
        original.with_activity_frame(|frame| {
            if !focus.matches_activity_frame(frame) {
                return Err(invalid("native writer focus lost its original authenticated roster"));
            }
            Ok(())
        })?;
        let captured =
            captures.capture(crate::mssql::selections::page_wait_writers_selection(focus.clone()), &cancellation).await;
        report_phase(started, "writer-source-returned", attempt, &outcomes);
        let captured = captured?;
        require_readable_capture(&captured)?;
        let current = writers(&captured, &focus)?;
        let qualified = qualifies_roles(&original, &focus, current, &mut outcomes);
        report_phase(started, "roles-checked", attempt, &outcomes);
        if qualified? {
            require_reuse_refusals(&original, &page_capture, &focus)?;
            login.is_told("mssql.focused-page-wait-writers", &mut captures, &captured).await?;
            positive = Some((original, page_capture, captured, focus));
            break;
        }
    }
    // The lock only keeps this independent control's original UPDATE alive across native capture. Release
    // it before disk verification or actor joins. Only this typed control records native 1222; every
    // ordinary actor error and every unexpected control error still fails through the retained owner.
    let released = fixture.release_holder_gate().await;
    report_phase(started, "wrong-target-gate-rollback-returned", attempt, &outcomes);
    released?;
    if let Some((original, pages, captured, _)) = &positive {
        for retained in [original, pages, captured] {
            captures.verify_retained(retained).await?;
        }
    }
    if wave_running {
        let completed = fixture.finish_writer_workload().await;
        report_phase(started, "actors-completion-returned", attempt, &outcomes);
        let (actors, wave_counts) = completed?;
        accumulate_counts(&mut total_actors, &mut total_counts, actors, wave_counts);
    }
    let (actors, counts) = (total_actors, total_counts);
    let window = fixture.finish_index_measurement().await?;
    if window.delta("page_fixture_hot", MssqlIndexCounter::LeafUpdates)? != counts.hot_updates
        || window.delta("page_fixture_split", MssqlIndexCounter::LeafUpdates)? != counts.other_updates
        || ["page_fixture_hot", "page_fixture_split", "page_fixture_select"]
            .into_iter()
            .any(|name| window.delta(name, MssqlIndexCounter::LeafInserts).ok() != Some(0))
    {
        return Err(invalid("native writer completion does not match the exact owned update/index populations"));
    }
    eprintln!(
        "{}",
        serde_json::json!({
            "phase":"owned-native-writer-acceptance","qualified_native_writer_source":positive.is_some(),
            "outcomes":outcomes,"completed_hot_update_rows":counts.hot_updates,"completed_other_update_rows":counts.other_updates,
            "other_target_native_lock_timeouts":counts.other_lock_timeouts,"other_target_attempts":counts.other_attempts,
            "actors":actors,"counter_native_queries":window.queries(),
            "counter_read_work":culprit_core::telemetry::ReadWorkMetrics::from(window.metrics()).summary(None)?,
            "direct_holder_proven":false,"query_causal_share_proven":false,"native_cost_qualified":false,
        })
    );
    let (original, pages, captured, focus) = positive.ok_or_else(|| invalid("bounded native writer producer did not qualify both writers and its independent reader/resource controls; no positive proof"))?;
    if original.activity_context()?.partition != window.context().partition
        || original.activity_context()?.target != window.context().target
    {
        return Err(invalid("native writer and counter source owners differ"));
    }
    let bounds = ObservationBounds::new(&window.context().observed_from, &window.context().observed_until)
        .ok_or_else(|| invalid("native writer counter window has invalid bounds"))?;
    let original_page = page(&pages)?.ok_or_else(|| invalid("native original mapped page was absent"))?;
    for retained in [&original, &pages, &captured] {
        let source = retained.source()?;
        let context = if source.observation.activity().is_some() {
            retained.activity_context()?
        } else {
            source.snapshot_read_context()?
        };
        let same_role = match &source.observation {
            SourceObservation::Snapshot {
                header: None,
                scope:
                    Some(culprit_core::facts::EngineFact::Mssql(crate::mssql::MssqlFact::FocusedPageWaitScope {
                        result,
                        ..
                    })),
                ..
            } => focused_role_matches(result, &focus.waiter, original_page, window.context().database_writable),
            _ => context.database_writable == window.context().database_writable,
        };
        if context.target != window.context().target
            || context.partition != window.context().partition
            || !same_role
            || !bounds.contains(&context.observed_from)
            || !bounds.contains(&context.observed_until)
        {
            return Err(invalid("native writer evidence escaped its original source/role/counter interval"));
        }
    }
    // This real ended-request control preserves originals and cannot borrow a new request or current page.
    let ended =
        captures.capture(crate::mssql::selections::page_wait_writers_selection(focus.clone()), &cancellation).await?;
    require_readable_capture(&ended)?;
    let result = writers(&ended, &focus)?;
    if result.target_state == PageWriterTargetState::CurrentMapped
        || result.page.is_some()
        || result.candidates.iter().any(|row| row.binding.is_some() || row.relation != PageWriterRelation::Unavailable)
    {
        return Err(invalid("ended native writer actors acquired a current target or write binding"));
    }
    for retained in [&original, &pages, &captured, &ended] {
        captures.verify_retained(retained).await?;
    }
    Ok(())
}

fn report_phase(started: Instant, step: &str, attempt: usize, outcomes: &BTreeMap<String, u32>) {
    // This bounded host-clock diagnostic is fixture timing only, never native evidence or a rate.
    eprintln!(
        "{}",
        serde_json::json!({
            "phase":"owned-native-writer-lifecycle","step":step,"capture_attempt":attempt,
            "workload_elapsed_ms":started.elapsed().as_secs_f64()*1000.0,"role_outcomes":outcomes,
        })
    );
}

fn original_waiter(captured: &Captured) -> Result<Option<ActivityWaitFocus>> {
    let source = captured.source()?;
    let native = source.observation.activity().ok_or_else(|| invalid("native original Activity descriptor absent"))?;
    let context = captured.activity_context()?;
    if !context.has_qualified_local_owner() {
        return Err(invalid("native original Activity has no local owner"));
    }
    captured.with_activity_frame(|frame| {
        for (ordinal, row) in captured.records.iter().enumerate() {
            let TelemetryRecord::Activity(row) = &row.record else {
                return Err(invalid("native Activity changed stream"));
            };
            let role = row
                .client
                .as_ref()
                .and_then(|client| client.application.as_deref())
                .and_then(WriterRole::from_application);
            if !role.is_some_and(WriterRole::is_target_writer)
                || row.command.as_deref() != Some("UPDATE")
                || !frame.has_session_generation_authority(&row.key.session)
            {
                continue;
            }
            if row.statement_identity.is_none() {
                continue;
            }
            let Some(resource) = row.wait.as_ref().and_then(|wait| {
                wait.identified_resources.iter().find(|resource| resource.kind == WaitResourceKind::MemoryPage)
            }) else {
                continue;
            };
            let focus = ActivityWaitFocus {
                participant: ActivityRequestFocus {
                    partition: context.partition.clone(),
                    database_writable: context.database_writable,
                    parent: captured.reference(ordinal)?,
                    target: context.target.clone(),
                    source: source.source.clone(),
                    epoch: Some(native.epoch.clone().ok_or_else(|| invalid("native original process epoch absent"))?),
                    original_observed_at: native.at.clone(),
                    statement_identity: row.statement_identity.clone(),
                    original: row.as_ref().clone(),
                },
                resource: resource.clone(),
            };
            if !focus.is_valid() {
                return Err(invalid("native coordinator wait did not yield an authenticated focus"));
            }
            return Ok(Some(focus));
        }
        Ok(None)
    })
}

fn page(captured: &Captured) -> Result<Option<&PageWaitObservation>> {
    let Some(row) = captured.records.first() else { return Ok(None) };
    let TelemetryRecord::Operational(row) = &row.record else {
        return Err(invalid("native focused page changed stream"));
    };
    let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
        crate::mssql::MssqlFact::PageWait(page),
    )) = &row.body
    else {
        return Err(invalid("native focused page changed fact"));
    };
    if captured.records.len() != 1 || page.task_wait.is_some() {
        return Err(invalid("native writer requires one genuine coordinator page"));
    }
    Ok(Some(page))
}

fn writers<'a>(captured: &'a Captured, focus: &PageWaitWriterFocus) -> Result<&'a PageWaitWriterObservation> {
    let context = captured.source()?.snapshot_read_context()?;
    let [row] = captured.records.as_slice() else {
        return Err(invalid("native writer source did not return one aggregate"));
    };
    let TelemetryRecord::Operational(row) = &row.record else {
        return Err(invalid("native writer source changed stream"));
    };
    let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
        crate::mssql::MssqlFact::PageWaitWriters(current),
    )) = &row.body
    else {
        return Err(invalid("native writer source changed fact"));
    };
    if !focus.accepts_observation(&context, current) {
        return Err(invalid("native writer observation escaped its original focus and clock bounds"));
    }
    Ok(current)
}

fn qualifies_roles(
    original: &Captured,
    focus: &PageWaitWriterFocus,
    current: &PageWaitWriterObservation,
    outcomes: &mut BTreeMap<String, u32>,
) -> Result<bool> {
    *outcomes.entry(format!("target:{:?}", current.target_state)).or_default() += 1;
    if current.target_state != PageWriterTargetState::CurrentMapped {
        return Ok(false);
    }
    if focus.target.kind != PageWaitTargetKind::IndexLeaf
        || focus.target.object.as_ref().is_none_or(|object| {
            object.schema != "dbo"
                || object.name != "page_fixture_hot"
                || object.index_name.as_deref() != Some("PK_page_fixture_hot")
        })
    {
        return Err(invalid("native writer target is not its actual owned rowstore index leaf"));
    }
    let mut observed = BTreeSet::new();
    original.with_activity_frame(|frame| {
        for (selected, candidate) in focus.candidates.iter().zip(&current.candidates) {
            let row =
                frame.row(&selected.key).ok_or_else(|| invalid("native candidate lost its actual original row"))?;
            let Some(role) = row
                .observation
                .client
                .as_ref()
                .and_then(|client| client.application.as_deref())
                .and_then(WriterRole::from_application)
            else {
                continue;
            };
            let command = if role.is_target_writer() || role == WriterRole::OtherTarget { "UPDATE" } else { "SELECT" };
            if row.observation.command.as_deref() != Some(command) {
                continue;
            }
            *outcomes.entry(format!("{role:?}:{:?}", candidate.relation)).or_default() += 1;
            if candidate.request_state != PageWaitRequestState::SameStatement {
                continue;
            }
            let expected = if role.is_target_writer() {
                PageWriterRelation::TargetObjectWrite
            } else if role == WriterRole::OtherTarget {
                PageWriterRelation::OtherTarget
            } else {
                PageWriterRelation::ReadOnlyPlan
            };
            if matches!(candidate.relation, PageWriterRelation::Unavailable | PageWriterRelation::Unsupported) {
                continue;
            }
            if candidate.relation != expected {
                return Err(invalid("native writer/read-only/other-resource verdict contradicted its original actor"));
            }
            if candidate
                .request
                .as_ref()
                .and_then(|row| row.client.as_ref())
                .and_then(|client| client.application.as_deref())
                != Some(role.application())
            {
                return Err(invalid("native candidate SQL received another original actor's application context"));
            }
            if role.is_target_writer()
                && candidate.binding.as_ref().is_none_or(|proof| {
                    proof.accesses.is_empty()
                        || proof.accesses.iter().any(|access| access.operation != PageWriteOperation::Update)
                })
            {
                return Err(invalid("native target writer did not retain its actual UPDATE operator proof"));
            }
            if !role.is_target_writer() && candidate.binding.is_some() {
                return Err(invalid("native reader or other-resource writer acquired a target write binding"));
            }
            observed.insert(role);
        }
        Ok(())
    })?;
    Ok([
        WriterRole::Marker,
        WriterRole::Payload,
        WriterRole::TargetReader,
        WriterRole::UnrelatedReader,
        WriterRole::OtherTarget,
    ]
    .into_iter()
    .all(|role| observed.contains(&role)))
}

fn require_reuse_refusals(original: &Captured, pages: &Captured, focus: &PageWaitWriterFocus) -> Result<()> {
    // The waiter comes first. A changed waiter is refused before the frame is asked, so change another request.
    let waiter = &focus.waiter.participant.original.key;
    let other = focus
        .candidates
        .iter()
        .position(|candidate| candidate.key != *waiter)
        .ok_or_else(|| invalid("native writer roster holds no request beside its waiter"))?;
    original.with_activity_frame(|frame| {
        let mut reused = focus.clone();
        let candidate = &mut reused.candidates[other];
        candidate
            .key
            .request
            .as_mut()
            .ok_or_else(|| invalid("native original candidate has no request"))?
            .generation
            .push_str("-reused");
        candidate.parent.native_key = NativeRecordIdentity::Activity(candidate.key.clone());
        if !reused.is_valid() || reused.matches_activity_frame(frame) {
            return Err(invalid("a coherent recycled request claim bypassed the original frame receipt"));
        }
        let mut changed = focus.clone();
        changed.candidates[other].statement_identity.id.push_str("-changed");
        if !changed.is_valid() || changed.matches_activity_frame(frame) {
            return Err(invalid("a changed statement borrowed its earlier original request"));
        }
        Ok(())
    })?;
    // The wait names its own page, so a question about another one isn't valid to begin with.
    let mut changed = focus.clone();
    changed.address.page_id += 1;
    changed.target.header.page_id += 1;
    if changed.is_valid()
        || changed.matches_page(
            pages.source()?,
            page(pages)?.ok_or_else(|| invalid("native original page missing"))?,
            &pages.reference(0)?,
        )
    {
        return Err(invalid("another valid page address borrowed an original mapped-page receipt"));
    }
    Ok(())
}
