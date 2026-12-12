//! Historical and cloud context for a connection: query comparisons, marks, schema events and throttling.
//! Connection lookup/provider resolution and saved-report analysis are separate injected dependencies.

use crate::{
    EventLog, EventsRequest, changes, cloud,
    connection::{Connections, SavedRoute},
    history, marks,
    reporting::Reports,
    reports, trends,
};
use culprit_core::{EngineAccess, Error, ErrorCode, OwnerVisitor, ResolvedEngine, Result, t};

pub(crate) struct Events<'a> {
    pub connections: Connections<'a>,
    pub reports: Reports<'a>,
}

#[derive(Default)]
struct ComparisonContext {
    counters: Option<trends::Counters>,
    log: Option<String>,
    windowed: Option<bool>,
    since: Option<f64>,
    taken_at: Option<String>,
}

impl Events<'_> {
    /// What changed between two periods: each query's runs and time per run before and after, judged with the same
    /// rules everywhere. Query Store answers from its own intervals (any period it still keeps); sources that only keep
    /// running totals answer from Culprit's saved scans, so periods snap to the scans nearest to what was asked.
    pub(crate) async fn changes(&self, name: &str, request: &changes::ChangeRequest) -> Result<culprit_core::Changes> {
        request.validate()?;
        let route = self.connections.saved_route(name)?;
        self.changes_on(&route, request).await
    }

    pub(crate) async fn changes_on(
        &self,
        route: &SavedRoute,
        request: &changes::ChangeRequest,
    ) -> Result<culprit_core::Changes> {
        request.validate()?;
        self.connections.require_current_route(route)?;
        let name = route.name.as_str();
        let engine = self.reports.roster.require(&route.stored.engine)?;
        let directory = self.reports.paths.reports_dir(&route.stored.id);
        let selected_route = route.clone();
        let requested_population = request.workload_population.clone();
        let context = self
            .reports
            .background(move |reports| {
                let latest = reports.report_on(&selected_route, None, None, requested_population.as_ref())?;
                let workload = latest.as_ref().and_then(|r| r.snapshot.workload.as_ref());
                Ok(ComparisonContext {
                    counters: latest.as_ref().and_then(trends::Counters::of),
                    log: workload.and_then(|w| w.log.clone()),
                    windowed: workload.map(|w| w.is_windowed()),
                    since: workload.and_then(|w| w.window_start.as_deref()).and_then(culprit_core::changes::epoch),
                    taken_at: latest.map(|r| r.snapshot.taken_at),
                })
            })
            .await?;
        #[cfg(test)]
        crate::connection::route_change_test::after_snapshot();
        self.connections.require_current_route(route)?;
        let options = changes::options(request);
        let now = chrono::Utc::now().timestamp() as f64;
        // A log Culprit read is one period, and nothing counts between scans of it.
        if let Some(log) = context.log {
            return Err(Error::new(ErrorCode::Unsupported, t!("engine.events.no_history", engine = engine.label()))
                .with_hint(t!("engine.events.no_history_hint", log = &log)));
        }
        // A database with no statement history of its own (SQLite) has no two periods to compare.
        if !engine.spec().abilities().periods {
            return Err(culprit_core::EngineAccess::admitted(engine).refused(culprit_core::Ability::Periods));
        }
        let windowed = context.windowed.unwrap_or(engine.spec().evidence_presentation().workload_windowed_by_default);
        if windowed {
            let (baseline, recent) = changes::resolve(request, (context.since.unwrap_or(now - 86_400.0), now))?;
            let observed = self.connections.observed_provider_at_route_in(route, self.reports.roster).await?;
            let provider = observed.provider();
            let compared = crate::operation::within(culprit_core::limits::OBSERVE_TIMEOUT, async {
                if let Some(data) = self.connections.forget_rejected_on(
                    name,
                    Some(route),
                    provider.period_stats(&baseline, &recent, request.workload_population.as_ref()).await,
                )? {
                    if request
                        .workload_population
                        .as_ref()
                        .is_some_and(|population| data.population.as_ref() != Some(population))
                        || data.population.as_ref().is_some_and(|population| !population.is_valid())
                    {
                        return Err(culprit_core::telemetry::CollectionStop::SourceChanged.error());
                    }
                    let compare_name = name.to_owned();
                    let compare_options = options.clone();
                    let mut out = crate::run_blocking(move || {
                        Ok(culprit_core::changes::compare_in(&compare_name, engine, data, &compare_options))
                    })
                    .await?;
                    let authorize = || self.connections.require_current_route(route);
                    changes::describe_switches(&mut out, provider, 5, engine, self.reports.roster, &authorize).await?;
                    authorize()?;
                    // Query Store periods run up to now; what the database dated since the last scan isn't saved yet.
                    let last_scan = context.taken_at.clone().unwrap_or_else(|| recent.start.clone());
                    let live = match self.connections.forget_rejected_on(
                        name,
                        Some(route),
                        provider.recorded_changes_in(&last_scan, EngineAccess::admitted(engine)).await,
                    ) {
                        Ok(events) => events,
                        Err(error) if crate::source_operation::native_shutdown_uncertain(&error) => return Err(error),
                        Err(error) => {
                            out.notes.push(t!("engine.events.database_events_unavailable", error = &error.message));
                            Vec::new()
                        }
                    };
                    return Ok(Some((out, live)));
                }
                Ok(None)
            })
            .await;
            let compared = observed.finish(compared).await?;
            if let Some((mut out, live)) = compared {
                self.add_context(route, &mut out, request.cloud, live, engine).await?;
                self.connections.require_current_route(route)?;
                return Ok(out);
            }
        }
        // Running totals only: the difference between two scans is what ran in between.
        let latest_counters = context.counters;
        let at = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let report_name = name.to_owned();
        let compare_request = request.clone();
        let history_dir = directory.clone();
        let mut out = self
            .reports
            .background(move |reports| {
                let history: Vec<trends::Counters> = reports::counters_history(&history_dir, &at, reports.roster)
                    .into_iter()
                    .filter(|c| match &latest_counters {
                        Some(latest) => latest.same_series(c),
                        None => c
                            .measurement
                            .as_ref()
                            .is_some_and(|measurement| measurement.population == compare_request.workload_population),
                    })
                    .collect();
                let times: Vec<f64> =
                    history.iter().filter_map(|c| culprit_core::changes::epoch(&c.taken_at)).collect();
                let first = times.iter().copied().fold(f64::INFINITY, f64::min);
                let last = times.iter().copied().fold(f64::NEG_INFINITY, f64::max);
                let (first, last) =
                    if first.is_finite() && last > first { (first, last) } else { (now - 86_400.0, now) };
                let defaults = compare_request.is_default().then(|| changes::default_scan_periods(&history)).flatten();
                let (baseline, recent) = match defaults {
                    Some(periods) => periods,
                    None => changes::resolve(&compare_request, (first, last))?,
                };
                let data = changes::from_scans(&history, &baseline, &recent);
                Ok(culprit_core::changes::compare_in(&report_name, engine, data, &options))
            })
            .await?;
        self.add_context(route, &mut out, request.cloud, Vec::new(), engine).await?;
        self.connections.require_current_route(route)?;
        Ok(out)
    }

    /// Line the comparison up with what changed around it: marks, schema and settings changes, restarts, throttling.
    async fn add_context(
        &self,
        route: &SavedRoute,
        out: &mut culprit_core::Changes,
        cloud: Option<bool>,
        live: Vec<culprit_core::ChangeEvent>,
        engine: ResolvedEngine,
    ) -> Result<()> {
        require_job_event_owners(&live, EngineAccess::admitted(engine))?;
        let (Some(start), Some(end)) =
            (culprit_core::changes::epoch(&out.baseline.start), culprit_core::changes::epoch(&out.recent.end))
        else {
            return Ok(());
        };
        let mut notes = Vec::new();
        let mut events = self.events_in(route, engine, (start, end), cloud, &mut notes).await?;
        events.extend(live);
        out.notes.extend(notes);
        culprit_core::events::correlate_in(out, events, engine)
    }

    /// Marks, what Culprit's scans noticed and, for cloud databases, throttling episodes between `start` and `end`.
    async fn events_in(
        &self,
        route: &SavedRoute,
        engine: ResolvedEngine,
        (start, end): (f64, f64),
        cloud: Option<bool>,
        notes: &mut Vec<String>,
    ) -> Result<Vec<culprit_core::ChangeEvent>> {
        self.connections.require_current_route(route)?;
        let directory = self.reports.paths.reports_dir(&route.stored.id);
        let saved_dir = directory.clone();
        let roster = self.reports.roster.clone();
        let mut events = match crate::run_blocking(move || {
            let mut events: Vec<culprit_core::ChangeEvent> =
                marks::list(&saved_dir).iter().map(marks::Mark::event).collect();
            events.extend(history::events(&saved_dir, start, end, &roster)?);
            Ok(events)
        })
        .await
        {
            Ok(events) => events,
            Err(error) => {
                notes.push(t!("engine.events.saved_events_unavailable", error = &error.message));
                Vec::new()
            }
        };
        self.connections.require_current_route(route)?;
        let cloud_connection = (cloud != Some(false))
            .then(|| cloud::metadata(engine, &route.name, &route.stored.host, route.stored.database.as_deref()));
        if let Some(connection) = cloud_connection.filter(|connection| self.connections.cloud.recognizes(connection)) {
            match cloud::signals(
                self.connections.cloud,
                (&directory, &self.connections.durable_routes(), route),
                &connection,
                start,
                end,
                false,
            )
            .await
            {
                Ok(signals) => events.extend(culprit_core::cloud::signal_events(&signals)),
                Err(e) => notes.push(match e.hint {
                    Some(hint) => t!(
                        "engine.events.cloud_unavailable_hint",
                        error = e.message.trim_end_matches('.'),
                        hint = &hint
                    ),
                    None => t!("engine.events.cloud_unavailable", error = e.message.trim_end_matches('.')),
                }),
            }
        }
        Ok(culprit_core::events::in_range(events, start, end))
    }

    /// What changed around a connection over a period, oldest first: marks, schema, index and settings changes,
    /// restarts, upgrades and, for cloud databases, throttling. Reads saved scans and the cloud CLI; never the database.
    pub(crate) async fn events(&self, name: &str, request: &EventsRequest) -> Result<EventLog> {
        let range = request.range()?;
        let route = self.connections.saved_route(name)?;
        self.events_in_range(&route, request, range).await
    }

    pub(crate) async fn events_on(&self, route: &SavedRoute, request: &EventsRequest) -> Result<EventLog> {
        self.events_in_range(route, request, request.range()?).await
    }

    async fn events_in_range(
        &self,
        route: &SavedRoute,
        request: &EventsRequest,
        (start, end): (f64, f64),
    ) -> Result<EventLog> {
        self.connections.require_current_route(route)?;
        let engine = self.reports.roster.require(&route.stored.engine)?;
        let mut notes = Vec::new();
        let events = self.events_in(route, engine, (start, end), request.cloud, &mut notes).await?;
        self.connections.require_current_route(route)?;
        Ok(EventLog {
            connection: route.name.clone(),
            start: changes::iso(start),
            end: changes::iso(end),
            events,
            notes,
        })
    }

    /// Put a moment on a connection's timeline so charts and What changed line queries up with it.
    pub(crate) fn mark(&self, name: &str, text: &str, at: Option<&str>, by: &str) -> Result<marks::Mark> {
        let route = self.connections.saved_route(name)?;
        self.edit_marks(&route, |directory| marks::add(directory, text, at, by))
    }

    pub(crate) fn marks(&self, name: &str) -> Result<Vec<marks::Mark>> {
        let route = self.connections.saved_route(name)?;
        self.edit_marks(&route, |directory| Ok(marks::list(directory)))
    }

    pub(crate) fn unmark(&self, name: &str, id: &str) -> Result<marks::Mark> {
        let route = self.connections.saved_route(name)?;
        self.edit_marks(&route, |directory| marks::remove(directory, id))
    }

    fn edit_marks<T>(&self, route: &SavedRoute, edit: impl FnOnce(&std::path::Path) -> Result<T>) -> Result<T> {
        let _lock = crate::private_fs::lock(&self.reports.paths.connections_file())
            .map_err(|error| Error::internal(error.to_string()))?;
        self.connections.current_route_row_locked(route)?.ok_or_else(culprit_core::SessionActionTarget::changed)?;
        edit(&self.reports.paths.reports_dir(&route.stored.id))
    }

    /// What the cloud measured for a connection's server through the person's own cloud sign-in.
    pub(crate) async fn cloud(&self, name: &str, request: &EventsRequest) -> Result<culprit_core::CloudSignals> {
        let range = request.range()?;
        let route = self.connections.saved_route(name)?;
        self.cloud_in_range(&route, request, range).await
    }

    pub(crate) async fn cloud_on(
        &self,
        route: &SavedRoute,
        request: &EventsRequest,
    ) -> Result<culprit_core::CloudSignals> {
        self.cloud_in_range(route, request, request.range()?).await
    }

    async fn cloud_in_range(
        &self,
        route: &SavedRoute,
        request: &EventsRequest,
        (start, end): (f64, f64),
    ) -> Result<culprit_core::CloudSignals> {
        self.connections.require_current_route(route)?;
        let engine = self.reports.roster.require(&route.stored.engine)?;
        let connection = cloud::metadata(engine, &route.name, &route.stored.host, route.stored.database.as_deref());
        let signals = cloud::signals(
            self.connections.cloud,
            (&self.reports.paths.reports_dir(&route.stored.id), &self.connections.durable_routes(), route),
            &connection,
            start,
            end,
            request.refresh,
        )
        .await;
        self.connections.require_current_route(route)?;
        signals
    }
}

fn require_job_event_owners(events: &[culprit_core::ChangeEvent], owner: EngineAccess) -> Result<()> {
    OwnerVisitor::walk(events, &mut |id| *id == owner.id()).map_err(|_| Error::invalid(t!("collection.invalid_source")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_core::changes::{CompareOptions, Period, PeriodData};
    use culprit_core::{
        ChangeEvent, EventKind, EventSource, JobAcquisitionReference, JobExecutionEvent, JobExecutionIdentity,
        JobExecutionReference, JobExecutionStatus, telemetry::digest,
    };

    #[tokio::test]
    async fn invalid_event_range_is_refused_before_selecting_engine_policy() {
        let home = tempfile::tempdir().unwrap();
        let roster = culprit_portable_roster::builtin_subset(&[culprit_core::engine_ids::SQLITE]).unwrap();
        let narrow = crate::Workspace::open_in(home.path(), std::sync::Arc::new(roster));
        let full =
            crate::Workspace::open_in(home.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
        full.add_connection_in(crate::NewConnection {
            name: "orders".into(),
            input: "postgres://reader@fixture.example.test/orders".into(),
            ..Default::default()
        })
        .unwrap();
        let request = EventsRequest { start: Some("not a time".into()), ..Default::default() };
        let expected = request.range().unwrap_err();
        for workspace in [narrow, full] {
            let error = workspace.events("orders", &request).await.unwrap_err();
            assert_eq!(serde_json::to_value(error).unwrap(), serde_json::to_value(&expected).unwrap());
        }
    }

    #[tokio::test]
    async fn malformed_owner_timeline_requests_refuse_before_a_missing_or_stale_route() {
        let home = tempfile::tempdir().unwrap();
        let workspace =
            crate::Workspace::open_in(home.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
        let request = EventsRequest { start: Some("not a time".into()), ..Default::default() };
        let expected = serde_json::to_value(request.range().unwrap_err()).unwrap();
        let assert_structure = |result| assert_eq!(serde_json::to_value(result).unwrap(), expected);
        assert_structure(workspace.events("absent", &request).await.unwrap_err());
        assert_structure(workspace.cloud("absent", &request).await.unwrap_err());

        workspace
            .add_connection_in(crate::NewConnection {
                name: "orders".into(),
                input: "postgres://reader@fixture.example.test/orders".into(),
                ..Default::default()
            })
            .unwrap();
        let route = workspace.connection_service().saved_route("orders").unwrap();
        let granted = workspace.agent_read("orders").unwrap();
        workspace.set_agent_access("orders", crate::AgentAccess::Off).unwrap();
        assert_structure(workspace.event_service().cloud_on(&route, &request).await.unwrap_err());
        assert_eq!(granted.events(&request).await.unwrap_err().code, ErrorCode::NotFound);
        assert_eq!(granted.cloud_metrics(&request).await.unwrap_err().code, ErrorCode::NotFound);
    }

    #[tokio::test]
    async fn stale_timeline_grant_cannot_read_the_replacements_marks() {
        let home = tempfile::tempdir().unwrap();
        let workspace =
            crate::Workspace::open_in(home.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
        let new =
            |input: &str| crate::NewConnection { name: "orders".into(), input: input.into(), ..Default::default() };
        workspace.add_connection_in(new("postgres://reader@original.example.test/orders")).unwrap();
        let read = workspace.agent_read("orders").unwrap();
        workspace.replace_connection_in(new("postgres://reader@replacement.example.test/orders")).unwrap();
        let request = EventsRequest { cloud: Some(false), ..Default::default() };
        workspace.mark("orders", "replacement", None, "test").unwrap();
        assert_ne!(workspace.connection_id("orders").unwrap(), read.local_capture_route().id);
        let result = read.events(&request).await;
        assert_eq!(result.unwrap_err().code, ErrorCode::NotFound);
    }

    #[tokio::test]
    async fn timeline_refuses_a_replacement_before_it_publishes_fallback_history() {
        let home = tempfile::tempdir().unwrap();
        let workspace =
            crate::Workspace::open_in(home.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
        workspace
            .add_connection_in(crate::NewConnection {
                name: "orders".into(),
                input: "postgres://reader@fixture.invalid/orders".into(),
                ..Default::default()
            })
            .unwrap();
        let store = crate::store::Store::new(workspace.paths());
        let mut replacement = store.get("orders").unwrap();
        replacement.id = crate::store::new_connection_id().unwrap();
        replacement.host = "replacement.example.test".into();
        crate::connection::route_change_test::change_once(move || {
            store.insert_or_replace("orders", replacement, true).unwrap();
        });
        let error = workspace
            .changes("orders", &changes::ChangeRequest { cloud: Some(false), ..Default::default() })
            .await
            .unwrap_err();
        assert_eq!(error.message, culprit_core::SessionActionTarget::changed().message);
    }

    #[tokio::test]
    async fn a_foreign_native_job_event_is_refused_before_correlation() {
        let home = tempfile::tempdir().unwrap();
        let workspace =
            crate::Workspace::open_in(home.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
        let info = workspace
            .add_connection_in(crate::NewConnection {
                name: "orders".into(),
                input: "postgres://reader@fixture.invalid/orders".into(),
                ..Default::default()
            })
            .unwrap();
        let engine = workspace.roster().require(&culprit_core::engine_ids::POSTGRES).unwrap();
        let times = ["2026-01-01T10:00:00Z", "2026-01-01T10:01:00Z", "2026-01-01T10:02:00Z", "2026-01-01T10:03:00Z"];
        let data = PeriodData {
            baseline: Period { start: times[0].into(), end: times[1].into() },
            recent: Period { start: times[1].into(), end: times[3].into() },
            ..Default::default()
        };
        let mut output = culprit_core::changes::compare_in(&info.name, engine, data, &CompareOptions::default());
        let job = |native| {
            let reference = JobExecutionReference {
                acquisition: JobAcquisitionReference {
                    target_id: digest(b"fixture target"),
                    member_id: None,
                    process_generation: None,
                    namespace: digest(b"fixture namespace"),
                    observed_from: times[0].into(),
                    observed_until: times[3].into(),
                },
                source: "fixture-jobs".into(),
                observation_key: digest(b"fixture job"),
                native,
            };
            let mut event = ChangeEvent::new(
                EventKind::JobExecution,
                EventSource::Database,
                &reference.key().unwrap(),
                times[1],
                "Fixture job",
            );
            event.until = Some(times[2].into());
            event.job_execution = Some(JobExecutionEvent { reference, status: JobExecutionStatus::InProgress });
            assert!(event.job_execution_is_valid());
            event
        };
        let foreign = job(JobExecutionIdentity::MssqlAgentActive {
            job_id: "orders".into(),
            agent_session_id: "1".into(),
            started_without_offset: "2026-01-01T10:01:00".into(),
        });
        let events = workspace.event_service();
        let route = workspace.connection_service().saved_route(&info.name).unwrap();
        let error = events.add_context(&route, &mut output, Some(false), vec![foreign], engine).await.unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidInput);
        assert_eq!(error.message, t!("collection.invalid_source"));
        assert!(output.events.is_empty());

        let own = job(JobExecutionIdentity::TimescaleHistory {
            job_id: "orders".into(),
            run_id: "1".into(),
            started_at: times[1].into(),
        });
        events.add_context(&route, &mut output, Some(false), vec![own.clone()], engine).await.unwrap();
        assert_eq!(output.events, vec![own]);
    }
}
