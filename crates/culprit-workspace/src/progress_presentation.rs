//! Native progress is validated and worded after the provider's read owner finishes.
#[cfg(test)]
use culprit_core::engine_ids;
use culprit_core::{
    EngineAccess, EngineRefusal, Error, OwnerVisitor, OwnerWalkError, Profile, QueryProgress, ResolvedEngine, Result,
    Roster, Session, engines::PlanView, t, telemetry::ActivityFrameEvidence,
};
use std::collections::BTreeMap;

#[cfg(test)]
fn qualify_live(sessions: &mut [Session], frame: Option<&ActivityFrameEvidence<'_>>) {
    if let Some(frame) = frame {
        let engine = culprit_portable_roster::builtin_roster().resolve(&frame.source().target.engine()).unwrap();
        qualify_live_in(sessions, Some(frame), engine);
    } else {
        for session in sessions {
            session.progress_eligible = None;
        }
    }
}

/// Current acquired Activity metadata may refuse inspection; missing metadata supplies no new qualification.
/// Providers cannot inject this presentation decision, and displayed IDs never replace an exact native row.
pub(super) fn qualify_live_in(
    sessions: &mut [Session],
    frame: Option<&ActivityFrameEvidence<'_>>,
    engine: ResolvedEngine,
) {
    let profile = engine.spec();
    let displayed = sessions.iter().fold(BTreeMap::new(), |mut counts, row| {
        *counts.entry(row.id.clone()).or_insert(0usize) += 1;
        counts
    });
    for session in sessions {
        session.progress_eligible = frame.map(|frame| {
            session.activity_key.as_ref().and_then(|key| frame.row(key)).is_some_and(|row| {
                let row = row.observation;
                let native_session = &row.key.session;
                frame.has_session_generation_authority(native_session)
                    && !row.idle
                    && row.key.request.is_some()
                    && profile.live_session_id(&native_session.id, &native_session.generation) == session.id
                    && frame.session_rows(native_session).count() == 1
                    && displayed.get(&session.id) == Some(&1)
            })
        });
        if session.action_target.as_ref().is_some_and(|target| {
            frame.is_some_and(|frame| frame.session_generation_is_disqualified(&target.activity.session))
        }) {
            session.action_target = None;
        }
    }
}

#[cfg(test)]
fn present(progress: QueryProgress) -> Result<QueryProgress> {
    let roster = culprit_portable_roster::builtin_roster();
    let engine = roster.require(&progress.engine)?;
    let session = progress.session.clone();
    present_in(progress, &session, engine, &roster)
}

pub(super) fn present_in(
    mut progress: QueryProgress,
    session: &str,
    engine: ResolvedEngine,
    roster: &Roster,
) -> Result<QueryProgress> {
    if progress.session != session {
        return Err(invalid());
    }
    // The reply, wire envelope and portable plan each consume one level of the owner walk.
    if progress.plan.as_ref().is_some_and(|plan| plan.depth() > usize::from(culprit_core::MAX_OWNER_DEPTH - 3)) {
        return Err(culprit_core::plan::too_deep());
    }
    validate_session_point(&progress)?;
    // Discard provider-supplied projections and walk the whole live reply, including a plan we may omit.
    progress.current_work_report = None;
    progress.page_server_reads_report = None;
    OwnerVisitor::walk(&progress, &mut |_| true).map_err(walk_error)?;

    let owner = EngineAccess::admitted(engine);
    owner.require_owner(&progress.engine)?;
    OwnerVisitor::walk(&(&progress.current_work, &progress.session_context), &mut |id| *id == engine.id())
        .map_err(walk_error)?;
    let plan_policy = admitted_plan_policy(&progress, roster)?;
    if plan_policy.is_none() {
        progress.plan = None;
    }
    if progress.session_context.is_some() {
        progress.request_key = None;
    }
    explain_current_work(&mut progress, engine.spec())?;
    explain_page_server_reads(&mut progress)?;
    if progress.running != Some(true) {
        progress.request_key = None;
        progress.plan = None;
        progress.nodes.clear();
    }
    if let (Some(plan), Some(policy)) = (&mut progress.plan, plan_policy) {
        let view = PlanView::open(plan, policy)?;
        #[cfg(test)]
        PLAN_PRESENTATIONS.with(|count| count.set(count.get() + 1));
        let projected = culprit_plans::view::present_progress_plan_in(
            culprit_core::analysis::plan_presentation::PlanInput::from_view(view).portable(),
        );
        plan.edit_portable(|plan| {
            plan.view = Some(projected);
            Ok(())
        })?;
    }
    Ok(progress)
}

#[cfg(test)]
thread_local! {
    pub(crate) static PLAN_PRESENTATIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn admitted_plan_policy(
    progress: &QueryProgress,
    roster: &Roster,
) -> Result<Option<culprit_core::engines::PlanPolicy>> {
    let Some(plan) = &progress.plan else { return Ok(None) };
    require_plan_owner(plan)?;
    let Ok(engine) = roster.resolve(&plan.engine) else { return Ok(None) };
    roster.admit_value(plan)?;
    Ok(Some(engine.plan_policy()))
}

pub(super) fn require_plan_owner(plan: &culprit_core::Plan) -> Result<()> {
    OwnerVisitor::walk(plan, &mut |id| *id == plan.engine).map_err(walk_error)
}

fn walk_error(error: OwnerWalkError) -> Error {
    match error {
        OwnerWalkError::DepthLimit => EngineRefusal::DepthLimit.into(),
        OwnerWalkError::Refused | OwnerWalkError::InvalidContext | OwnerWalkError::ClaimLimit => {
            EngineRefusal::InvalidSource.into()
        }
    }
}

fn explain_page_server_reads(progress: &mut QueryProgress) -> Result<()> {
    if progress.running != Some(true) || progress.session_context.is_some() {
        progress.page_server_reads = None;
        return Ok(());
    }
    progress.page_server_reads_report = progress
        .page_server_reads
        .as_deref()
        .map(culprit_core::analysis::page_server_reads::explain_request)
        .transpose()?
        .map(Box::new);
    Ok(())
}

fn validate_session_point(progress: &QueryProgress) -> Result<()> {
    let Some(point) = &progress.session_context else { return Ok(()) };
    if !point.is_valid()
        || point.session != progress.session
        || progress.current_work.is_some()
        || progress.plan.is_some()
        || !progress.nodes.is_empty()
        || progress.percent.is_some()
    {
        return Err(invalid());
    }
    Ok(())
}

fn explain_current_work(progress: &mut QueryProgress, profile: &Profile) -> Result<()> {
    let Some(captured) = &progress.current_work else { return Ok(()) };
    let report = culprit_core::analysis::current_request_work::explain(captured, true)?;
    if report.entries.iter().any(|point| {
        let session = &point.actor.session;
        profile.live_session_id(&session.id, &session.generation) != progress.session
    }) {
        return Err(invalid());
    }
    progress.request_key = if progress.running == Some(true) {
        report.entries.first().and_then(|point| captured.context.request_key(&point.actor, &point.statement_identity))
    } else {
        None
    };
    progress.current_work_report = Some(Box::new(report));
    Ok(())
}

fn invalid() -> Error {
    Error::invalid(t!("collection.invalid_source"))
}

#[cfg(test)]
mod eligibility_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_core::{DatabaseIdentity, NodeProgress, NodeState, SessionProgressContext, telemetry::*};

    #[test]
    fn native_request_count_is_reexplained_exactly_and_provider_derived_text_is_never_authority() {
        let mut input = QueryProgress::unobserved("42", engine_ids::MSSQL, "2020-01-01T12:00:01Z".into());
        input.running = Some(true);
        input.page_server_reads = Some("9007199254740993".into());
        let mut stale = culprit_core::analysis::page_server_reads::explain_request("0").unwrap();
        stale.summary = "STALE-PROVIDER-DERIVED-CANARY".into();
        input.page_server_reads_report = Some(Box::new(stale));
        let output = present(input.clone()).unwrap();
        assert_eq!(output.page_server_reads.as_deref(), Some("9007199254740993"));
        let report = output.page_server_reads_report.unwrap();
        assert_eq!(
            report.metrics[0].text.as_deref(),
            Some(culprit_core::format::digits("9007199254740993".into()).as_str())
        );
        assert!(!report.summary.contains("STALE-PROVIDER"));
        input.page_server_reads = None;
        assert!(present(input.clone()).unwrap().page_server_reads_report.is_none());
        input.page_server_reads = Some("9223372036854775808".into());
        assert!(present(input).is_err());
    }

    #[test]
    fn unavailable_idle_and_independent_session_points_cannot_supply_request_page_counts() {
        for running in [None, Some(false)] {
            let mut input = QueryProgress::unobserved("42", engine_ids::MSSQL, "2020-01-01T12:00:01Z".into());
            input.running = running;
            input.page_server_reads = Some("0".into());
            let output = present(input).unwrap();
            assert!(output.page_server_reads.is_none() && output.page_server_reads_report.is_none());
        }
        let mut input = QueryProgress::unobserved("42", engine_ids::MYSQL, "2020-01-01T12:00:01Z".into());
        input.running = Some(true);
        input.session_context = Some(Box::new(session_point()));
        input.page_server_reads = Some("9371".into());
        let output = present(input).unwrap();
        assert!(output.page_server_reads.is_none() && output.page_server_reads_report.is_none());
    }

    fn session_point() -> SessionProgressContext {
        SessionProgressContext {
            source: "information_schema.PROCESSLIST".into(),
            context: NativeReadContext {
                target: DatabaseIdentity::server(engine_ids::MYSQL, "db", "owned.invalid", 3306, None).into(),
                partition: SourcePartition::InstanceLocal { member: None, epoch: None },
                observed_from: "2020-01-01T12:00:00Z".into(),
                observed_until: "2020-01-01T12:00:01Z".into(),
                database_writable: None,
            },
            observed_at: "2020-01-01T12:00:00.5Z".into(),
            session: "42".into(),
            database: "db".into(),
        }
    }

    fn stale_node() -> NodeProgress {
        NodeProgress {
            node_id: 0,
            state: NodeState::Running,
            rows: Some(1.0),
            est_rows: Some(10.0),
            elapsed_ms: None,
            cpu_ms: None,
            logical_reads: None,
        }
    }

    #[test]
    fn unavailable_progress_remains_unknown_and_cannot_retain_a_previous_request_cache_or_nodes() {
        let mut input = QueryProgress::unobserved("42", engine_ids::MYSQL, "2020-01-01T12:00:01Z".into());
        input.request_key = Some("previous-native-request".into());
        input.nodes.push(stale_node());
        let output = present(input).unwrap();
        assert_eq!(output.running, None);
        assert_eq!(output.request_key, None);
        assert!(output.nodes.is_empty() && output.plan.is_none());
    }

    #[test]
    fn independent_session_data_never_inherits_request_authority_or_whole_statement_progress() {
        let mut input = QueryProgress::unobserved("42", engine_ids::MYSQL, "2020-01-01T12:00:01Z".into());
        input.running = Some(true);
        input.session_context = Some(Box::new(session_point()));
        input.request_key = Some("borrowed-request-key".into());
        assert_eq!(present(input.clone()).unwrap().request_key, None);
        input.nodes.push(stale_node());
        assert!(present(input.clone()).is_err());
        input.nodes.clear();
        input.percent = Some(0.5);
        assert!(present(input.clone()).is_err());
        input.percent = None;
        input.session_context.as_mut().unwrap().database = "another-db".into();
        assert!(present(input).is_err());
    }

    #[test]
    fn independent_native_session_cannot_be_presented_as_a_different_session() {
        let mut input = QueryProgress::unobserved("43", engine_ids::MYSQL, "2020-01-01T12:00:01Z".into());
        input.running = Some(true);
        input.session_context = Some(Box::new(session_point()));
        assert!(present(input).is_err());
    }

    #[test]
    fn native_current_work_cannot_supply_another_displayed_sessions_report_or_cache() {
        let (source, records) =
            crate::capture_fixtures::current_request_work::current_request_work_evidence_cases().remove(0);
        let (profile, snapshot, result) = source.observation.current_request_work_result().unwrap();
        let [TelemetryRecord::Operational(obs)] = records.as_slice() else { panic!() };
        let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mysql(
            culprit_core::facts::MysqlFact::CurrentRequestWork(point),
        )) = &obs.body
        else {
            panic!()
        };
        let native_session = &point.actor.session;
        let roster = culprit_portable_roster::builtin_subset(&[engine_ids::MYSQL]).unwrap();
        let owner = roster.require(&source.target.engine()).unwrap();
        let session = owner.spec().live_session_id(&native_session.id, &native_session.generation);
        let mut input = QueryProgress::unobserved(&session, engine_ids::MYSQL, snapshot.observed_until.clone());
        input.running = Some(true);
        input.current_work = Some(Box::new(CurrentRequestWorkSnapshot {
            profile,
            source: source.source.clone(),
            context: result.read_context(&source, snapshot),
            coverage: snapshot.sources[0].clone(),
            result: result.clone(),
            observations: vec![obs.clone()],
        }));
        let output = present(input.clone()).unwrap();
        assert!(output.current_work_report.is_some() && output.request_key.is_some());
        input.session = format!("{session}0");
        assert!(present(input).is_err());
    }
}
