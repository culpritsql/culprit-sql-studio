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
        let connection = self.connections.select(name)?;
        self.marks_for(&connection)
    }

    pub fn marks_for(&self, connection: &SelectedConnection<'_>) -> Result<Vec<marks::Mark>> {
        let route = connection.route()?;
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
mod tests;
