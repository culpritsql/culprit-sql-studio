//! Historical and cloud context for a connection: query comparisons, marks, schema events and throttling.
//! Connection lookup/provider resolution and saved-report analysis are separate injected dependencies.

use crate::{
    EventLog, EventsRequest, changes, cloud,
    connection::{Connections, SavedRoute, SelectedConnection},
    history, marks,
    reporting::Reports,
    reports,
    types::EventRange,
};
use culprit_checks::history::{periods, trends::Counters};
use culprit_cloud::MetricsRequest;
use culprit_core::analysis::history::counters;
use culprit_model::{
    Engine, OwnerVisitor,
    engine_access::EngineAccess,
    error::{Error, ErrorCode, Result},
    i18n::ReportText,
    t,
};

pub struct Timeline<'a> {
    pub(crate) connections: Connections<'a>,
    pub(crate) reports: Reports<'a>,
}

#[derive(Default)]
struct ComparisonContext {
    counters: Option<Counters>,
    log: Option<String>,
    windowed: Option<bool>,
    since: Option<f64>,
    taken_at: Option<String>,
}

fn requested_metrics(request: &EventsRequest, (start, end): (f64, f64)) -> MetricsRequest {
    MetricsRequest { start, end, rolling: request.start.is_none() && request.end.is_none(), refresh: request.refresh }
}

impl Timeline<'_> {
    /// What changed between two periods: each query's runs and time per run before and after, judged with the same
    /// rules everywhere. Query Store answers from its own intervals (any period it still keeps); sources that only keep
    /// running totals answer from Culprit's saved scans, so periods snap to the scans nearest to what was asked.
    pub async fn changes(
        &self,
        connection: &SelectedConnection<'_>,
        request: &changes::ChangeRequest,
    ) -> Result<culprit_core::Changes> {
        request.validate()?;
        self.changes_on(&connection.route()?, request).await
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
                    counters: latest.as_ref().and_then(|report| counters(&report.snapshot)),
                    log: workload.and_then(|w| w.log.clone()),
                    windowed: workload.map(|w| w.is_windowed()),
                    since: workload.and_then(|w| w.window_start.as_deref()).and_then(culprit_model::changes::epoch),
                    taken_at: latest.map(|r| r.snapshot.taken_at),
                })
            })
            .await?;
        #[cfg(test)]
        crate::connection::route_change_test::after_snapshot();
        self.connections.require_current_route(route)?;
        let options = periods::options(request);
        let now = chrono::Utc::now().timestamp() as f64;
        // A log Culprit read is one period, and nothing counts between scans of it.
        if let Some(log) = context.log {
            return Err(Error::new(ErrorCode::Unsupported, t!("engine.events.no_history", engine = engine.label()))
                .with_hint(t!("engine.events.no_history_hint", log = &log)));
        }
        // A database with no statement history of its own (SQLite) has no two periods to compare.
        if !engine.spec().abilities().periods {
            return Err(
                culprit_model::engine_access::EngineAccess::admitted(engine).refused(culprit_model::Ability::Periods)
            );
        }
        let windowed =
            context.windowed.unwrap_or_else(|| engine.spec().evidence_presentation().windowed_history.is_some());
        if windowed {
            let (baseline, recent) = changes::resolve(request, (context.since.unwrap_or(now - 86_400.0), now))?;
            let observed = self.connections.observed_provider_at_route_in(route, self.reports.roster).await?;
            let provider = observed.provider();
            let compared = crate::operation::within(culprit_model::limits::OBSERVE_TIMEOUT, async {
                if let Some(data) = self.connections.forget_rejected(
                    route,
                    provider.period_stats(&baseline, &recent, request.workload_population.as_ref()).await,
                )? {
                    if request
                        .workload_population
                        .as_ref()
                        .is_some_and(|population| data.population.as_ref() != Some(population))
                        || data.population.as_ref().is_some_and(|population| !population.is_valid())
                    {
                        return Err(culprit_model::error_detail::CollectionStop::SourceChanged.error());
                    }
                    let compare_name = name.to_owned();
                    let compare_options = options.clone();
                    let mut out = self
                        .reports
                        .blocking
                        .run(move || Ok(changes::compare_in(&compare_name, engine, data, &compare_options)))
                        .await?;
                    let authorize = || self.connections.require_current_route(route);
                    changes::describe_switches(
                        &self.reports.blocking,
                        &mut out,
                        provider,
                        5,
                        engine,
                        self.reports.roster,
                        &authorize,
                    )
                    .await?;
                    authorize()?;
                    // Query Store periods run up to now; what the database dated since the last scan isn't saved yet.
                    let last_scan = context.taken_at.clone().unwrap_or_else(|| recent.start.clone());
                    let live = match self.connections.forget_rejected(
                        route,
                        provider.recorded_changes_in(&last_scan, EngineAccess::admitted(engine)).await,
                    ) {
                        Ok(events) => events,
                        Err(error) if culprit_read::shutdown_unknown(&error) => return Err(error),
                        Err(error) => {
                            out.notes.push(
                                culprit_model::message!(
                                    "engine.events.database_events_unavailable",
                                    error = error.summary_message()
                                )
                                .into(),
                            );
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
                self.add_context(route, &mut out, request, live, engine).await?;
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
                let history = reports::SavedHistory::new(&history_dir, reports.roster);
                let counters = history.counters_history(&at);
                let data = periods::compare_scans(counters, latest_counters.as_ref(), &compare_request, now)?;
                let mut comparison = changes::compare_in(&report_name, engine, data, &options);
                if let Some(message) = history.counts().diagnostic() {
                    comparison.notes.push(message.into());
                }
                Ok(comparison)
            })
            .await?;
        self.add_context(route, &mut out, request, Vec::new(), engine).await?;
        self.connections.require_current_route(route)?;
        Ok(out)
    }

    /// Line the comparison up with what changed around it: marks, schema and settings changes, restarts, throttling.
    async fn add_context(
        &self,
        route: &SavedRoute,
        out: &mut culprit_core::Changes,
        request: &changes::ChangeRequest,
        live: Vec<culprit_core::ChangeEvent>,
        engine: Engine,
    ) -> Result<()> {
        require_job_event_owners(&live, EngineAccess::admitted(engine))?;
        let (Some(start), Some(end)) =
            (culprit_model::changes::epoch(&out.baseline.start), culprit_model::changes::epoch(&out.recent.end))
        else {
            return Ok(());
        };
        let mut notes = Vec::new();
        let metrics = MetricsRequest { start, end, rolling: request.is_default(), refresh: false };
        let mut events = self.event_candidates(route, engine, metrics, request.cloud, &mut notes).await?;
        events.extend(live);
        out.notes.extend(notes);
        culprit_model::events::correlate_in(out, events, engine)
    }

    /// Marks, what Culprit's scans noticed and, for cloud databases, throttling episodes between `start` and `end`.
    async fn event_candidates(
        &self,
        route: &SavedRoute,
        engine: Engine,
        metrics: MetricsRequest,
        cloud: Option<bool>,
        notes: &mut Vec<ReportText>,
    ) -> Result<Vec<culprit_core::ChangeEvent>> {
        let MetricsRequest { start, end, .. } = metrics;
        self.connections.require_current_route(route)?;
        let directory = self.reports.paths.reports_dir(&route.stored.id);
        let saved_dir = directory.clone();
        let roster = self.reports.roster.clone();
        let (marks, scans) = self
            .reports
            .blocking
            .run(move || Ok((marks::list(&saved_dir), history::read_candidates(&saved_dir, start, end, None, &roster))))
            .await?;
        // Each of them is still worth showing when the other can't be read.
        let mut events: Vec<culprit_core::ChangeEvent> = match marks {
            Ok(marks) => marks.iter().map(marks::Mark::event).collect(),
            Err(error) => {
                notes.push(error.message_source().into());
                Vec::new()
            }
        };
        match scans {
            Ok(scans) => {
                events.extend(scans.history.events);
                notes.extend(scans.missing.notes());
            }
            Err(error) => notes.push(
                culprit_model::message!("engine.events.saved_events_unavailable", error = error.summary_message())
                    .into(),
            ),
        }
        self.connections.require_current_route(route)?;
        let cloud_connection = (cloud != Some(false))
            .then(|| cloud::metadata(engine, &route.name, &route.stored.host, route.stored.database.as_deref()));
        if let Some(connection) = cloud_connection.filter(|connection| self.connections.cloud.recognizes(connection)) {
            match cloud::signals(
                self.connections.cloud,
                (&directory, &self.connections.durable_routes(), route),
                &connection,
                metrics,
            )
            .await
            {
                Ok(signals) => {
                    events.extend(culprit_model::cloud::signal_events(&signals));
                    // Without them, a limit that nobody could judge looks like one that wasn't reached.
                    notes.extend(signals.notes.into_iter().map(ReportText::from));
                }
                Err(error) => notes.push(cloud::unavailable(&error).into()),
            }
        }
        Ok(events)
    }

    /// What changed around a connection over a period, oldest first: marks, schema, index and settings changes,
    /// restarts, upgrades and, for cloud databases, throttling. Reads saved scans and the cloud CLI; never the database.
    pub async fn events(&self, connection: &SelectedConnection<'_>, request: &EventsRequest) -> Result<EventLog> {
        let range = request.event_range()?;
        self.events_in_range(&connection.route()?, request, range).await
    }

    pub(crate) async fn events_on(&self, route: &SavedRoute, request: &EventsRequest) -> Result<EventLog> {
        self.events_in_range(route, request, request.event_range()?).await
    }

    async fn events_in_range(
        &self,
        route: &SavedRoute,
        request: &EventsRequest,
        range: EventRange,
    ) -> Result<EventLog> {
        self.connections.require_current_route(route)?;
        let engine = self.reports.roster.require(&route.stored.engine)?;
        let mut notes = Vec::new();
        let metrics = requested_metrics(request, range.search_bounds());
        let candidates = self.event_candidates(route, engine, metrics, request.cloud, &mut notes).await?;
        self.connections.require_current_route(route)?;
        let events = culprit_model::events::in_utc_range(candidates, range.start, range.end);
        Ok(EventLog {
            connection: route.name.clone(),
            start: range.start.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true),
            end: range.end.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true),
            events,
            notes,
        })
    }

    /// Put a moment on a connection's timeline so charts and What changed line queries up with it.
    pub fn mark(
        &self,
        connection: &SelectedConnection<'_>,
        text: &str,
        at: Option<&str>,
        by: &str,
    ) -> Result<marks::Mark> {
        let route = connection.route()?;
        self.edit_marks(&route, |directory| marks::add(directory, text, at, by))
    }

    pub fn marks(&self, name: &str) -> Result<Vec<marks::Mark>> {
        let route = self.connections.saved_route(name)?;
        self.edit_marks(&route, marks::list)
    }

    pub fn unmark(&self, connection: &SelectedConnection<'_>, id: &str) -> Result<marks::Mark> {
        let route = connection.route()?;
        self.edit_marks(&route, |directory| marks::remove(directory, id))
    }

    fn edit_marks<T>(&self, route: &SavedRoute, edit: impl FnOnce(&std::path::Path) -> Result<T>) -> Result<T> {
        let connections_file = self.reports.paths.connections_file();
        let _lock = crate::private_fs::lock(&connections_file)
            .map_err(|error| crate::private_fs::io_error(&connections_file, error))?;
        self.connections.current_route_row_locked(route)?.ok_or_else(culprit_protocol::SessionActionTarget::changed)?;
        edit(&self.reports.paths.reports_dir(&route.stored.id))
    }

    /// What the cloud measured for a connection's server through the person's own cloud sign-in.
    pub async fn cloud(
        &self,
        connection: &SelectedConnection<'_>,
        request: &EventsRequest,
    ) -> Result<culprit_model::cloud::CloudSignals> {
        let range = request.range()?;
        self.cloud_in_range(&connection.route()?, request, range).await
    }

    pub(crate) async fn cloud_on(
        &self,
        route: &SavedRoute,
        request: &EventsRequest,
    ) -> Result<culprit_model::cloud::CloudSignals> {
        self.cloud_in_range(route, request, request.range()?).await
    }

    async fn cloud_in_range(
        &self,
        route: &SavedRoute,
        request: &EventsRequest,
        (start, end): (f64, f64),
    ) -> Result<culprit_model::cloud::CloudSignals> {
        self.connections.require_current_route(route)?;
        let engine = self.reports.roster.require(&route.stored.engine)?;
        let connection = cloud::metadata(engine, &route.name, &route.stored.host, route.stored.database.as_deref());
        let signals = cloud::signals(
            self.connections.cloud,
            (&self.reports.paths.reports_dir(&route.stored.id), &self.connections.durable_routes(), route),
            &connection,
            requested_metrics(request, (start, end)),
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
    use culprit_model::{error::ErrorCode, t};

    use super::*;
    use culprit_core::{ChangeEvent, JobExecutionEvent, JobExecutionIdentity, JobExecutionReference};
    use culprit_model::changes::{CompareOptions, Period, PeriodData};
    use culprit_model::{
        JobExecutionStatus,
        events::{EventKind, EventSource},
        plan::digest,
        reports::jobs::JobAcquisitionReference,
    };

    #[tokio::test]
    async fn fractional_event_window_displays_the_bounds_used_to_select_marks() {
        let home = tempfile::tempdir().unwrap();
        let workspace =
            crate::Workspace::open_in(home.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
        workspace
            .connections()
            .add(crate::NewConnection {
                name: "orders".into(),
                input: "postgres://reader@fixture.example.test/orders".into(),
                ..Default::default()
            })
            .unwrap();
        let timeline = workspace.timeline();
        let connections = workspace.connections();
        let orders = connections.select("orders").unwrap();
        let deploy = timeline.mark(&orders, "deploy", Some("2026-03-04T13:00:00.900+01:00"), "ci").unwrap();
        timeline.mark(&orders, "build", Some("2026-03-04T12:00:00.499Z"), "ci").unwrap();
        let next = "2026-03-04T12:00:00.900000001Z";
        let after = "2026-03-04T12:00:00.900000002Z";
        timeline.mark(&orders, "verify", Some(next), "ci").unwrap();
        timeline.mark(&orders, "done", Some(after), "ci").unwrap();
        let request = EventsRequest {
            start: Some("2026-03-04T14:00:00.500+02:00".into()),
            end: Some("2026-03-04T12:00:00.900Z".into()),
            cloud: Some(false),
            ..Default::default()
        };
        let log = timeline.events(&workspace.connections().select("orders").unwrap(), &request).await.unwrap();
        assert_eq!(log.start, "2026-03-04T12:00:00.500Z");
        assert_eq!(log.end, "2026-03-04T12:00:00.900Z");
        assert_eq!(log.events.len(), 1);
        assert_eq!(log.events[0].at, log.end);
        assert_eq!(log.events[0].mark_id.as_ref(), Some(&deploy.id));

        let narrow = EventsRequest { start: Some(next.into()), end: Some(after.into()), ..request };
        let log = timeline.events(&workspace.connections().select("orders").unwrap(), &narrow).await.unwrap();
        assert_eq!(log.start, next);
        assert_eq!(log.end, after);
        assert_eq!(log.events.iter().map(|event| event.at.as_str()).collect::<Vec<_>>(), [next, after]);
    }

    #[tokio::test]
    async fn damaged_marks_and_damaged_reports_are_named_and_hide_nothing_else() {
        let home = tempfile::tempdir().unwrap();
        let workspace =
            crate::Workspace::open_in(home.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
        workspace
            .connections()
            .add(crate::NewConnection {
                name: "orders".into(),
                input: "postgres://reader@fixture.example.test/orders".into(),
                ..Default::default()
            })
            .unwrap();
        let (timeline, connections) = (workspace.timeline(), workspace.connections());
        let orders = connections.select("orders").unwrap();
        timeline.mark(&orders, "deploy", Some("2026-03-04T12:00:00Z"), "ci").unwrap();
        let request = EventsRequest {
            start: Some("2026-03-04T11:00:00Z".into()),
            end: Some("2026-03-04T13:00:00Z".into()),
            cloud: Some(false),
            ..Default::default()
        };
        let directory = workspace.reports().directory("orders").unwrap();
        let report = directory.join("20260304T123000.000Z.json");
        std::fs::write(&report, "{").unwrap();
        let log = timeline.events(&orders, &request).await.unwrap();
        assert_eq!(log.events.len(), 1, "the mark stays");
        let said = |log: &EventLog| log.notes.iter().map(|note| note.to_string()).collect::<Vec<_>>();
        assert_eq!(
            said(&log),
            [format!(
                "The changes that 1 saved scan noticed are missing here, because its report can't be read: {}.",
                report.display()
            )]
        );

        // The scan's own events are next to the damaged report, and now it's the marks that can't be read.
        let mut scan: culprit_core::SnapshotDraft =
            serde_json::from_str(include_str!("../../../fixtures/postgres-demo.json")).unwrap();
        (scan.id, scan.taken_at) = ("20260304T123000.000Z".into(), "2026-03-04T12:30:00Z".into());
        let changed = ChangeEvent::new(EventKind::Code, EventSource::Database, "f", &scan.taken_at, "changed");
        history::keep_scan(&directory, &scan, None, std::slice::from_ref(&changed));
        let marks = directory.join("marks.json");
        std::fs::write(&marks, "[{").unwrap();
        let log = timeline.events(&orders, &request).await.unwrap();
        assert_eq!(log.events, [changed]);
        let error = timeline.marks("orders").unwrap_err();
        assert_eq!(said(&log), std::slice::from_ref(&error.message));
        assert!(error.message.contains(&marks.display().to_string()), "{}", error.message);
    }

    #[tokio::test]
    async fn invalid_event_range_is_refused_before_selecting_engine_policy() {
        let home = tempfile::tempdir().unwrap();
        let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap();
        let narrow = crate::Workspace::open_in(home.path(), std::sync::Arc::new(roster));
        let full =
            crate::Workspace::open_in(home.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
        full.connections()
            .add(crate::NewConnection {
                name: "orders".into(),
                input: "postgres://reader@fixture.example.test/orders".into(),
                ..Default::default()
            })
            .unwrap();
        let request = EventsRequest { start: Some("not a time".into()), ..Default::default() };
        let expected = request.range().unwrap_err();
        for workspace in [narrow, full] {
            let error = workspace
                .timeline()
                .events(&workspace.connections().select("orders").unwrap(), &request)
                .await
                .unwrap_err();
            assert_eq!(serde_json::to_value(error).unwrap(), serde_json::to_value(&expected).unwrap());
        }
    }

    #[tokio::test]
    async fn malformed_owner_timeline_requests_refuse_before_a_stale_route() {
        let home = tempfile::tempdir().unwrap();
        let workspace =
            crate::Workspace::open_in(home.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
        let request = EventsRequest { start: Some("not a time".into()), ..Default::default() };
        let expected = serde_json::to_value(request.range().unwrap_err()).unwrap();
        let assert_structure = |result| assert_eq!(serde_json::to_value(result).unwrap(), expected);
        workspace
            .connections()
            .add(crate::NewConnection {
                name: "orders".into(),
                input: "postgres://reader@fixture.example.test/orders".into(),
                ..Default::default()
            })
            .unwrap();
        let route = workspace.connections().saved_route("orders").unwrap();
        let granted = workspace.agent_read("orders").unwrap();
        workspace.set_agent_access("orders", crate::AgentAccess::Off).unwrap();
        assert_structure(workspace.timeline().cloud_on(&route, &request).await.unwrap_err());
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
        workspace.connections().add(new("postgres://reader@original.example.test/orders")).unwrap();
        let read = workspace.agent_read("orders").unwrap();
        workspace.connections().replace(new("postgres://reader@replacement.example.test/orders")).unwrap();
        let request = EventsRequest { cloud: Some(false), ..Default::default() };
        workspace
            .timeline()
            .mark(&workspace.connections().select("orders").unwrap(), "replacement", None, "test")
            .unwrap();
        assert_ne!(workspace.connections().id("orders").unwrap(), read.local_capture_route().id);
        let result = read.events(&request).await;
        assert_eq!(result.unwrap_err().code, ErrorCode::NotFound);
    }

    #[tokio::test]
    async fn timeline_refuses_a_replacement_before_it_publishes_fallback_history() {
        let home = tempfile::tempdir().unwrap();
        let workspace =
            crate::Workspace::open_in(home.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
        workspace
            .connections()
            .add(crate::NewConnection {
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
            .timeline()
            .changes(
                &workspace.connections().select("orders").unwrap(),
                &changes::ChangeRequest { cloud: Some(false), ..Default::default() },
            )
            .await
            .unwrap_err();
        assert_eq!(error.message, culprit_protocol::SessionActionTarget::changed().message);
    }

    #[tokio::test]
    async fn a_foreign_native_job_event_is_refused_before_correlation() {
        let home = tempfile::tempdir().unwrap();
        let workspace =
            crate::Workspace::open_in(home.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
        let info = workspace
            .connections()
            .add(crate::NewConnection {
                name: "orders".into(),
                input: "postgres://reader@fixture.invalid/orders".into(),
                ..Default::default()
            })
            .unwrap();
        let engine = workspace.roster().require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap();
        let times = ["2026-01-01T10:00:00Z", "2026-01-01T10:01:00Z", "2026-01-01T10:02:00Z", "2026-01-01T10:03:00Z"];
        let data = PeriodData {
            baseline: Period { start: times[0].into(), end: times[1].into() },
            recent: Period { start: times[1].into(), end: times[3].into() },
            ..Default::default()
        };
        let mut output = changes::compare_in(&info.name, engine, data, &CompareOptions::default());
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
        let foreign = job(JobExecutionIdentity::Mssql(culprit_mssql::agent_jobs::recorded::AgentRunIdentity::Active(
            culprit_mssql::agent_jobs::recorded::AgentActiveIdentity {
                job_id: "orders".into(),
                agent_session_id: "1".into(),
                started_without_offset: "2026-01-01T10:01:00".into(),
            },
        )));
        let events = workspace.timeline();
        let route = workspace.connections().saved_route(&info.name).unwrap();
        let request = changes::ChangeRequest { cloud: Some(false), ..Default::default() };
        let error = events.add_context(&route, &mut output, &request, vec![foreign], engine).await.unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidInput);
        assert_eq!(error.message, t!("collection.invalid_source"));
        assert!(output.events.is_empty());

        let own = job(JobExecutionIdentity::Postgres(
            culprit_postgres_knowledge::timescale::jobs::recorded::TimescaleRunIdentity::History(
                culprit_postgres_knowledge::timescale::jobs::recorded::TimescaleHistoryIdentity {
                    job_id: "orders".into(),
                    run_id: "1".into(),
                    started_at: times[1].into(),
                },
            ),
        ));
        events.add_context(&route, &mut output, &request, vec![own.clone()], engine).await.unwrap();
        assert_eq!(output.events, vec![own]);
    }

    #[cfg(unix)]
    #[test]
    fn marks_lock_failure_uses_sanitized_private_fs_io_error() {
        use culprit_model::error::FailureClass;
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("CANARY_PRIVATE_HOME");
        crate::private_fs::create_dir(&home).unwrap();
        let workspace =
            crate::Workspace::open_in(&home, std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
        workspace
            .connections()
            .add(crate::NewConnection {
                name: "orders".into(),
                input: "postgres://reader@fixture.invalid/orders".into(),
                ..Default::default()
            })
            .unwrap();
        let lock_path = home.join("connections.toml.lock");
        std::fs::write(&lock_path, b"").unwrap();
        std::fs::set_permissions(&lock_path, std::fs::Permissions::from_mode(0o644)).unwrap();

        let err = workspace.timeline().marks("orders").unwrap_err();
        assert_eq!(err.code, ErrorCode::Internal);
        assert!(
            matches!(err.diagnostic().and_then(|d| d.class), Some(FailureClass::Io { .. })),
            "lock failure must classify as FailureClass::Io via private_fs::io_error"
        );
        assert!(!err.message.contains("CANARY_PRIVATE_HOME"));
        assert!(!serde_json::to_string(&err).unwrap().contains("CANARY_PRIVATE_HOME"));
    }
}
