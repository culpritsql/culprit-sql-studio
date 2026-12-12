//! One scan's collection, history enrichment and persistence. This service needs a report directory and checks,
//! never connection configuration or secrets. Workspace resolves the provider and handles rejected credentials.

#[cfg(test)]
use culprit_core::engine_ids;
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Instant,
};

use culprit_core::{
    Check, CollectorNote, ErrorCode, PopulationAcquisition, PopulationSnapshots, Provider, Report, Result,
    RuntimePopulationCatalog, SnapshotDraft as Snapshot, SnapshotOptIn, SnapshotOptions,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{analysis, history, query_log, reports, trends};

#[cfg(feature = "collector")]
mod completed_capture;
#[cfg(feature = "collector")]
pub use completed_capture::{CompletedCaptureAnalysis, CompletedCaptureScanInput};

#[cfg(feature = "collector")]
mod captured;
#[cfg(feature = "collector")]
pub(crate) use captured::CapturedScanEvidence;
#[cfg(not(feature = "collector"))]
pub(crate) type CapturedScanEvidence = std::convert::Infallible;

pub(crate) struct QueryLog<'a> {
    pub path: &'a Path,
    pub discovered: bool,
}

pub(crate) struct Scan<'a> {
    dir: PathBuf,
    checks: &'a [Arc<dyn Check>],
    roster: &'a Arc<culprit_core::Roster>,
    engine: culprit_core::ResolvedEngine,
    started: Instant,
    taken_at: chrono::DateTime<chrono::Utc>,
}

/// Independent reports from one bounded acquisition. Catalog membership is not a combined runtime denominator.
#[derive(Serialize, Deserialize, TS, Clone, Debug)]
pub struct PopulationReports {
    /// Completed reports are allocated by the analysis worker and stay owned on the heap across async boundaries.
    pub requested: Box<Report>,
    #[allow(clippy::vec_box, reason = "moving completed reports between nested async frames must stay pointer-sized")]
    pub populations: Vec<Box<Report>>,
    pub catalog: Option<RuntimePopulationCatalog>,
}

struct SharedEvidence {
    deadlocks: Option<culprit_core::DeadlockReport>,
    notes: Vec<CollectorNote>,
    recorded: Vec<culprit_core::ChangeEvent>,
    collection: culprit_core::CollectionProvenance,
}

impl<'a> Scan<'a> {
    /// Start the clock before authentication, as the public scan operation always has.
    pub fn begin(
        dir: PathBuf,
        checks: &'a [Arc<dyn Check>],
        roster: &'a Arc<culprit_core::Roster>,
        engine: culprit_core::ResolvedEngine,
    ) -> Self {
        Self { dir, checks, roster, engine, started: Instant::now(), taken_at: chrono::Utc::now() }
    }

    /// Finish native enrichment and return only facts. Analysis and persistence receive no provider.
    pub async fn collect_inputs(
        self,
        provider: &dyn Provider,
        acquisition: PopulationAcquisition,
        name: &str,
        options: &SnapshotOptions,
        log: Option<QueryLog<'_>>,
        authorize: &(dyn Fn() -> Result<()> + Sync),
    ) -> Result<CollectedPopulationScan> {
        let snapshots = acquisition.compose(self.engine, self.roster, options)?;
        let PopulationSnapshots { mut requested, populations, catalog } = snapshots;
        let snapshot = &mut requested;
        record_unreported_optional_sources_in(snapshot, options, self.engine);
        // An application log has no native execution-group identity. It can supply the default view, while an
        // explicit native selection must retain its own unavailable evidence instead of borrowing log timings.
        if let Some(log) = log.filter(|_| options.workload_population.is_none() || snapshot.workload.is_some()) {
            query_log::attach(provider, snapshot, log.path, options, log.discovered, self.engine, authorize).await?;
        }
        self.stamp(snapshot, name)?;
        let dir = self.dir.clone();
        // What the database dated itself since the previous scan (schema, settings), for the change timeline.
        let summary_dir = dir.clone();
        let selectors = std::iter::once(&requested)
            .chain(populations.iter())
            .map(|snapshot| snapshot.options.as_ref().and_then(|options| options.workload_population.clone()))
            .collect::<Vec<_>>();
        let previous = crate::run_blocking(move || {
            selectors
                .iter()
                .map(|population| reports::latest_selected_summary(&summary_dir, None, population.as_ref()))
                .collect::<Result<Vec<_>>>()
        })
        .await?;
        let since = previous
            .iter()
            .map(|previous| previous.as_ref().map(|summary| summary.taken_at.clone()))
            .collect::<Option<Vec<_>>>()
            .and_then(|times| times.into_iter().min())
            .unwrap_or_else(|| (self.taken_at - chrono::Duration::days(trends::HISTORY_DAYS as i64)).to_rfc3339());
        // Deadlocks over the scan's window, a day at least: graphs where the engine keeps them, Postgres's counter.
        // Neither fails the scan.
        let deadlock_hours = (f64::from(options.window_in_minutes()) / 60.0).clamp(24.0, 24.0 * 30.0);
        authorize()?;
        let (deadlocks, recorded) = tokio::join!(
            crate::operation::within(
                culprit_core::limits::OBSERVE_TIMEOUT,
                provider.deadlocks_in(deadlock_hours, culprit_core::EngineAccess::admitted(self.engine))
            ),
            crate::operation::within(
                culprit_core::limits::OBSERVE_TIMEOUT,
                provider.recorded_changes_in(&since, culprit_core::EngineAccess::admitted(self.engine))
            )
        );
        let mut auxiliary_notes = Vec::new();
        let deadlocks = match deadlocks {
            Ok(found) => Some(found),
            Err(e) if e.code == ErrorCode::Unsupported => None,
            Err(e) if crate::source_operation::native_shutdown_uncertain(&e) => {
                return Err(e);
            }
            Err(e) => {
                auxiliary_notes.push(CollectorNote {
                    collector: "deadlocks".into(),
                    message: culprit_core::LocalizedText::raw(e.message),
                    table: None,
                });
                None
            }
        };
        crate::ensure_source_quiet(provider)?;
        let recorded = match recorded {
            Ok(found) => found,
            Err(e) if e.code == ErrorCode::Unsupported => Vec::new(),
            Err(e) if crate::source_operation::native_shutdown_uncertain(&e) => {
                return Err(e);
            }
            Err(e) => {
                auxiliary_notes.push(CollectorNote {
                    collector: "changes".into(),
                    message: culprit_core::LocalizedText::raw(e.message),
                    table: None,
                });
                Vec::new()
            }
        };
        let evidence = SharedEvidence {
            deadlocks,
            notes: auxiliary_notes,
            recorded,
            collection: culprit_core::CollectionProvenance {
                collector: provider.collector_version(),
                started_at: requested.taken_at.clone(),
                completed_at: Some(chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)),
            },
        };
        let mut previous = previous.into_iter();
        let requested = self.prepare(requested, name, options, &evidence, previous.next().flatten())?;
        let populations = populations
            .into_iter()
            .zip(previous)
            .map(|(snapshot, previous)| {
                let selected = snapshot
                    .options
                    .clone()
                    .ok_or_else(|| culprit_core::telemetry::CollectionStop::InvalidPage.error())?;
                self.prepare(snapshot, name, &selected, &evidence, previous)
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(CollectedPopulationScan { requested, populations, catalog })
    }

    fn stamp(&self, snapshot: &mut Snapshot, name: &str) -> Result<()> {
        let id = self.taken_at.format("%Y%m%dT%H%M%S%.3fZ").to_string();
        snapshot.id = match snapshot.options.as_ref().and_then(|options| options.workload_population.as_ref()) {
            Some(population) => format!("{id}-population-{}", reports::population_key(population)?),
            None => id,
        };
        snapshot.taken_at = self.taken_at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        snapshot.connection = name.to_owned();
        snapshot.duration_ms = self.started.elapsed().as_secs_f64() * 1000.0;
        Ok(())
    }

    fn prepare(
        &self,
        mut snapshot: Snapshot,
        name: &str,
        options: &SnapshotOptions,
        evidence: &SharedEvidence,
        previous: Option<reports::ReportSummary>,
    ) -> Result<CollectedScan> {
        self.stamp(&mut snapshot, name)?;
        record_unreported_optional_sources_in(&mut snapshot, options, self.engine);
        if let Some(deadlocks) = &evidence.deadlocks {
            snapshot.deadlocks = Some(deadlocks.clone());
        }
        snapshot.notes.extend_from_slice(&evidence.notes);
        Ok(CollectedScan {
            dir: self.dir.clone(),
            checks: self.checks.to_vec(),
            roster: self.roster.clone(),
            engine: self.engine,
            snapshot,
            recorded: evidence.recorded.clone(),
            previous,
            collection: evidence.collection.clone(),
        })
    }
}

/// The native owner has completed before any of these independent inputs can be analyzed or persisted.
pub(crate) struct CollectedPopulationScan {
    requested: CollectedScan,
    populations: Vec<CollectedScan>,
    catalog: Option<RuntimePopulationCatalog>,
}

impl CollectedPopulationScan {
    pub(crate) fn attach_provider_acquisition(
        &mut self,
        summary: culprit_core::ProviderAcquisitionSummary,
    ) -> Result<()> {
        if !summary.is_valid() {
            return Err(culprit_core::telemetry::DeliveryProblem::Integrity.error());
        }
        self.requested.snapshot.set_provider_acquisition(Some(Box::new(
            culprit_core::RecordedProviderAcquisition::Available { summary: Box::new(summary.clone()) },
        )));
        for population in &mut self.populations {
            population.snapshot.set_provider_acquisition(Some(Box::new(
                culprit_core::RecordedProviderAcquisition::Available { summary: Box::new(summary.clone()) },
            )));
        }
        Ok(())
    }
    /// The caller must settle the scan's native owner before attaching independently captured evidence.
    #[cfg(feature = "collector")]
    pub(crate) fn attach_captured(&mut self, evidence: CapturedScanEvidence) -> Result<()> {
        evidence.attach(&mut self.requested.snapshot)
    }

    pub(crate) fn attach_cloud_posture(&mut self, result: Result<culprit_core::PostureSnapshot>) {
        apply_cloud_posture(&mut self.requested.snapshot, &result);
        for population in &mut self.populations {
            apply_cloud_posture(&mut population.snapshot, &result);
        }
    }

    pub async fn finish(
        self,
        routes: crate::connection::RouteStore,
        route: crate::connection::SavedRoute,
        config: PathBuf,
        secrets: Arc<dyn crate::secrets::SecretStore>,
    ) -> Result<PopulationReports> {
        crate::RequestOperation::expect_reports(1 + self.populations.len());
        crate::run_blocking(move || {
            let ingress =
                crate::redaction_ingress::RedactionIngress::for_connection(&config, secrets.as_ref(), &route.stored)?;
            let requested = self.requested.prepare(&ingress)?;
            let mut populations = Vec::with_capacity(self.populations.len());
            for population in self.populations {
                let prepared = population.prepare(&ingress);
                let failed = prepared.is_err();
                populations.push(prepared);
                if failed {
                    break;
                }
            }
            let _lock = routes.lock_current(&route)?;
            let requested = requested.publish(&route.stored)?;
            // A later population's preparation can fail after earlier reports are ready.
            let populations = populations
                .into_iter()
                .map(|prepared| prepared.and_then(|prepared| prepared.publish(&route.stored)))
                .collect::<Result<Vec<_>>>()?;
            Ok(PopulationReports { requested, populations, catalog: self.catalog })
        })
        .await
    }
}

/// A provider may omit an optional reader. An explicit request must still explain the missing qualification,
/// without guessing support or replacing native evidence and coverage supplied by an embedding provider.
fn record_unreported_optional_sources_in(
    snapshot: &mut Snapshot,
    options: &SnapshotOptions,
    engine: culprit_core::ResolvedEngine,
) {
    use culprit_core::{SourceOutcome, SourceState};
    for opt_in in SnapshotOptIn::requested(options) {
        if opt_in.is_assessed_in(snapshot, engine) {
            continue;
        }
        let source = opt_in.fallback_source();
        let reason = culprit_core::message!("provider.optional_source.unreported");
        snapshot.notes.push(CollectorNote::recorded(source, reason.clone()));
        let source = culprit_model::SourceId::parse(source).expect("optional source ID is registered");
        snapshot.sources.push(SourceOutcome {
            source,
            state: SourceState::Unavailable,
            reason: Some(culprit_core::LocalizedText::new(reason)),
        });
    }
}

fn apply_cloud_posture(snapshot: &mut Snapshot, result: &Result<culprit_core::PostureSnapshot>) {
    use culprit_core::{LocalizedText, POSTURE_SOURCE, SourceOutcome, SourceState, t};
    match result {
        Ok(cloud_posture) => {
            if cloud_posture.has_any_observation() {
                snapshot.posture_or_insert_default().merge(cloud_posture.clone());
                if let Some(existing) = snapshot.sources.iter_mut().find(|s| s.source == POSTURE_SOURCE) {
                    existing.state = SourceState::Collected;
                    existing.reason = None;
                } else {
                    snapshot.sources.push(SourceOutcome {
                        source: culprit_core::coverage::SourceId::parse(POSTURE_SOURCE)
                            .expect("a valid source identifier"),
                        state: SourceState::Collected,
                        reason: None,
                    });
                }
            }
        }
        Err(e) if e.code == ErrorCode::Unsupported => {}
        Err(e) => {
            let note = match &e.hint {
                Some(hint) => {
                    t!("engine.events.cloud_unavailable_hint", error = e.message.trim_end_matches('.'), hint = hint)
                }
                None => t!("engine.events.cloud_unavailable", error = e.message.trim_end_matches('.')),
            };
            snapshot.notes.push(CollectorNote {
                collector: POSTURE_SOURCE.into(),
                message: LocalizedText::raw(note.clone()),
                table: None,
            });
            if let Some(existing) = snapshot.posture_mut()
                && existing.has_any_observation()
            {
                if !existing.coverage_notes.contains(&note) {
                    existing.coverage_notes.push(note);
                }
            } else if !snapshot.sources.iter().any(|s| s.source == POSTURE_SOURCE) {
                snapshot.sources.push(SourceOutcome {
                    source: culprit_core::coverage::SourceId::parse(POSTURE_SOURCE).expect("a valid source identifier"),
                    state: SourceState::Unavailable,
                    reason: Some(LocalizedText::raw(note)),
                });
            }
        }
    }
}

/// All native work has ended. Analysis and persistence cannot reopen a provider.
pub(crate) struct CollectedScan {
    dir: PathBuf,
    checks: Vec<Arc<dyn Check>>,
    roster: Arc<culprit_core::Roster>,
    engine: culprit_core::ResolvedEngine,
    snapshot: Snapshot,
    recorded: Vec<culprit_core::ChangeEvent>,
    previous: Option<reports::ReportSummary>,
    collection: culprit_core::CollectionProvenance,
}
impl CollectedScan {
    fn prepare(self, ingress: &crate::redaction_ingress::RedactionIngress) -> Result<PreparedScan> {
        let Self { dir, checks, roster, engine, mut snapshot, recorded, previous, collection } = self;
        culprit_core::ResolvedSnapshot::open(&snapshot, &roster, engine)?;
        // The settled original and its receipts keep the bytes authenticated by the reader.
        let collected = snapshot.clone();
        crate::redaction_ingress::stamp_snapshot_with(&mut snapshot, ingress);
        let checked = culprit_core::Snapshot::try_from(snapshot)?;
        let mut snapshot = checked.into_draft()?;
        let recorded_evidence = recorded.clone();
        let previous = previous
            .filter(|p| p.id != snapshot.id)
            .and_then(|p| reports::load_snapshot_for_history(&reports::report_path(&dir, &p.id).ok()?, &roster).ok());
        // A replica's usage counters are its own reads: set them aside before anything compares or judges them.
        history::set_aside_replica_usage_in(&mut snapshot, engine);
        let same_database = previous.as_ref().filter(|p| history::same_database(p, &snapshot));
        trends::WorkloadPreparation::Scan { previous: same_database }
            .apply(&mut snapshot, |at| reports::counters_history(&dir, at, &roster));
        // This scan's changes come before the checks: an index the scans saw appear this week isn't unused yet, nor
        // one whose usage counters started over.
        let changes = culprit_core::analysis::history_diff::diff_in(
            previous.as_ref(),
            &snapshot,
            recorded,
            culprit_core::EngineAccess::admitted(engine),
        );
        let mut age_inputs = history::date_new_indexes_admitted(&dir, &mut snapshot, &changes, engine, &roster)?;
        // Lock escalations, index contention and operational counters are counted since startup with no time for each:
        // compare against the earliest compatible scan covering the selected window.
        reports::apply_counter_baselines_in(&dir, &mut snapshot, previous.as_ref(), engine, &roster);
        reports::apply_compilation_baseline(&dir, &mut snapshot, previous.as_ref(), &roster);
        // pg_stat_statements' evictions are counted since its last reset: the oldest of Culprit's scans a day or more
        // back tells the rate they go at now, else the previous scan's count tells new ones.
        snapshot.evictions_before = reports::evictions_baseline(&dir, &snapshot, &roster).or_else(|| {
            previous
                .as_ref()
                .filter(|p| history::same_database(p, &snapshot))
                .and_then(|p| culprit_core::CountBaseline::from_setting(p, &snapshot, trends::EVICTIONS_SETTING))
        });
        // How big each table was a day or more ago tells how fast it grows.
        snapshot.sizes_before = history::growth_baseline(&dir, &snapshot, &roster);
        // Refresh stamps after history baselines and age references are attached so every baseline carries
        // tokens from the same saved connection key.
        crate::redaction_ingress::stamp_snapshot_with(&mut snapshot, ingress);
        for reference in &mut age_inputs {
            crate::redaction_ingress::stamp_baseline_with(reference, ingress);
        }
        let input = analysis::Input::collected(snapshot, collected, collection, recorded_evidence, age_inputs);
        let mut report = Box::new(analysis::admitted(input, &checks, &roster, engine)?);
        crate::redaction_ingress::stamp_finding_ids(&mut report, ingress);
        Ok(PreparedScan { dir, report, previous, changes })
    }
}

struct PreparedScan {
    dir: PathBuf,
    report: Box<Report>,
    previous: Option<Snapshot>,
    changes: Vec<culprit_core::ChangeEvent>,
}

impl PreparedScan {
    fn publish(self, row: &crate::store::StoredConnection) -> Result<Box<Report>> {
        reports::save_owned(&self.dir, &self.report, row)?;
        history::keep_scan(&self.dir, &self.report.snapshot, self.previous.as_ref(), &self.changes);
        Ok(self.report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use culprit_core::{EngineId, EngineRefusal, ResolvedSnapshot};

    fn recorded(engine: EngineId) -> Snapshot {
        let wire = match engine.as_str() {
            "postgres" => include_str!("../../../fixtures/postgres-demo.json"),
            "yugabyte" => include_str!("../../../fixtures/yugabyte-demo.json"),
            "mssql" => include_str!("../../../fixtures/mssql-demo.json"),
            "mysql" => include_str!("../../../fixtures/mysql-demo.json"),
            "clickhouse" => include_str!("../../../fixtures/clickhouse-demo.json"),
            _ => unreachable!("the fixture matrix asks about a server"),
        };
        serde_json::from_str(wire).unwrap()
    }

    #[test]
    fn relabelled_scan_backstop_inputs_do_not_pass_admission() {
        for engine in [engine_ids::CLICKHOUSE, engine_ids::YUGABYTE, engine_ids::MSSQL, engine_ids::MYSQL] {
            let mut snapshot = recorded(engine_ids::POSTGRES);
            snapshot.server.engine = engine.clone();
            let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine)).unwrap();
            assert_eq!(ResolvedSnapshot::resolve(&snapshot, &roster).err(), Some(EngineRefusal::InvalidSource));
        }
    }

    #[tokio::test]
    async fn a_later_population_preparation_error_keeps_the_committed_report_prefix() {
        use culprit_core::{AuthKind, ComponentVersion, DatabaseIdentity};
        let home = tempfile::tempdir().unwrap();
        let roster = Arc::new(culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap());
        let workspace = crate::Workspace::create_in(
            home.path().join("workspace"),
            roster.clone(),
            Arc::new(crate::secrets::Memory::default()),
        )
        .unwrap();
        workspace
            .add_connection_in(crate::NewConnection {
                name: "orders".into(),
                input: "postgres://reader@fixture.example.test/orders".into(),
                auth: Some(AuthKind::NONE),
                ..Default::default()
            })
            .unwrap();
        let route = workspace.connection_service().saved_route("orders").unwrap();
        let dir = workspace.paths().reports_dir(&route.stored.id);
        let prepare = |snapshot: Snapshot| CollectedScan {
            dir: dir.clone(),
            checks: Vec::new(),
            roster: roster.clone(),
            engine: roster.require(&engine_ids::POSTGRES).unwrap(),
            recorded: Vec::new(),
            previous: None,
            collection: culprit_core::CollectionProvenance {
                collector: ComponentVersion::unknown("fixture"),
                started_at: snapshot.taken_at.clone(),
                completed_at: None,
            },
            snapshot,
        };
        let mut requested = recorded(engine_ids::POSTGRES);
        requested.id = "20261110T080000Z".into();
        let mut rejected = requested.clone();
        rejected.id = "20261110T080001Z".into();
        rejected.identity =
            Some(DatabaseIdentity::server(engine_ids::MYSQL, "orders", "fixture.example.test", 3306, None));
        let scan = CollectedPopulationScan {
            requested: prepare(requested),
            populations: vec![prepare(rejected)],
            catalog: None,
        };

        assert!(
            scan.finish(
                workspace.connection_service().durable_routes(),
                route,
                workspace.paths.config.clone(),
                workspace.secrets.clone(),
            )
            .await
            .is_err()
        );
        assert_eq!(reports::report_ids(&dir), ["20261110T080000Z"]);
    }

    #[test]
    fn clickhouse_backstop_accounts_for_all_opt_ins_with_empty_result_and_no_collector_exercised() {
        let engine = engine_ids::CLICKHOUSE;
        for &opt_in in SnapshotOptIn::ALL {
            assert!(
                culprit_core::native_spec(crate::fixture_admission::fixture_engine(&engine))
                    .snapshot_opt_in_sources(opt_in)
                    .is_empty()
            );
        }
        assert_empty_collector_backstop(engine);
    }

    #[test]
    fn yugabyte_backstop_accounts_for_all_opt_ins_with_empty_result_and_no_collector_exercised() {
        use culprit_core::source_id::{CURRENT_REQUEST_MEMORY, SHARED_RESOURCE_DETAILS};
        let engine = engine_ids::YUGABYTE;
        for &opt_in in SnapshotOptIn::ALL {
            let expected: &[&str] = match opt_in {
                SnapshotOptIn::SharedResources => &[SHARED_RESOURCE_DETAILS],
                SnapshotOptIn::RequestMemory => &[CURRENT_REQUEST_MEMORY],
                _ => &[],
            };
            assert_eq!(
                culprit_core::native_spec(crate::fixture_admission::fixture_engine(&engine))
                    .snapshot_opt_in_sources(opt_in),
                expected
            );
        }
        assert_empty_collector_backstop(engine);
    }

    fn assert_empty_collector_backstop(engine: culprit_core::EngineId) {
        let mut snapshot = recorded(engine.clone());
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine)).unwrap();
        let owner = roster.require(&engine).unwrap();
        ResolvedSnapshot::open(&snapshot, &roster, owner).unwrap();
        snapshot.sources.clear();
        snapshot.notes.clear();
        snapshot.pressure = None;
        snapshot.observations.clear();
        let options = SnapshotOptions {
            collect_shared_resources: true,
            collect_request_memory: true,
            collect_session_memory: true,
            collect_page_wait_targets: true,
            collect_task_space: true,
            collect_memory_failures: true,
            collect_native_failures: true,
            ..Default::default()
        };
        record_unreported_optional_sources_in(&mut snapshot, &options, owner);

        let reason = culprit_core::LocalizedText::new(culprit_core::message!("provider.optional_source.unreported"));
        assert_eq!(snapshot.sources.len(), SnapshotOptIn::ALL.len());
        assert_eq!(snapshot.notes.len(), SnapshotOptIn::ALL.len());
        for &opt_in in SnapshotOptIn::ALL {
            let source = opt_in.fallback_source();
            let outcomes = snapshot.sources.iter().filter(|outcome| outcome.source == source).collect::<Vec<_>>();
            assert_eq!(outcomes.len(), 1);
            assert_eq!(outcomes[0].state, culprit_core::SourceState::Unavailable);
            assert_eq!(outcomes[0].reason.as_ref(), Some(&reason));
            assert_eq!(
                snapshot.notes.iter().filter(|note| note.collector == source && note.message == reason).count(),
                1
            );
        }
    }

    #[test]
    fn clickhouse_records_unreported_shared_resources_once() {
        let mut snapshot = recorded(engine_ids::CLICKHOUSE);
        let roster = culprit_portable_roster::builtin_subset(&[engine_ids::CLICKHOUSE]).unwrap();
        let owner = roster.require(&engine_ids::CLICKHOUSE).unwrap();
        let options = SnapshotOptions { collect_shared_resources: true, ..Default::default() };
        let original_sources = snapshot.sources.len();
        let original_notes = snapshot.notes.len();
        for _ in 0..2 {
            record_unreported_optional_sources_in(&mut snapshot, &options, owner);
            assert_eq!(snapshot.sources.len(), original_sources + 1);
            assert_eq!(snapshot.notes.len(), original_notes + 1);
            let source = &snapshot.sources[original_sources];
            assert_eq!(source.source, culprit_core::source_id::SHARED_RESOURCE_DETAILS);
            assert_eq!(source.state, culprit_core::SourceState::Unavailable);
            let reason = culprit_core::message!("provider.optional_source.unreported");
            assert_eq!(source.reason, Some(culprit_core::LocalizedText::new(reason.clone())));
            let note = &snapshot.notes[original_notes];
            assert_eq!(note.collector, source.source.as_str());
            assert_eq!(note.message, culprit_core::LocalizedText::new(reason));
        }
    }

    #[test]
    fn an_ignored_diagnostic_opt_in_reports_unknown_coverage_without_inventing_an_empty_read() {
        let mut snapshot = recorded(engine_ids::POSTGRES);
        let roster = culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap();
        let owner = roster.require(&engine_ids::POSTGRES).unwrap();
        let original = snapshot.sources.clone();
        record_unreported_optional_sources_in(&mut snapshot, &SnapshotOptions::default(), owner);
        assert_eq!(snapshot.sources, original, "default scans acquire no new diagnostic source");
        let options = SnapshotOptions {
            collect_request_memory: true,
            collect_session_memory: true,
            collect_page_wait_targets: true,
            collect_task_space: true,
            collect_memory_failures: true,
            collect_native_failures: true,
            ..Default::default()
        };
        record_unreported_optional_sources_in(&mut snapshot, &options, owner);
        let expected = snapshot.sources.clone();
        for source in [
            culprit_core::source_id::CURRENT_REQUEST_MEMORY,
            culprit_core::source_id::SESSION_MEMORY,
            culprit_core::source_id::PAGE_WAIT_TARGETS,
            culprit_core::source_id::TASK_SPACE,
            culprit_core::source_id::MEMORY_FAILURES,
            culprit_core::source_id::NATIVE_FAILURES,
        ] {
            let outcome = snapshot.sources.iter().find(|outcome| outcome.source == source).unwrap();
            assert_eq!(outcome.state, culprit_core::SourceState::Unavailable);
            assert!(outcome.reason.as_ref().and_then(culprit_core::LocalizedText::source).unwrap().is_translatable());
            assert!(
                snapshot.notes.iter().any(|note| note.collector == source && note.message.source().is_some()),
                "human CLI output must also disclose the unqualified source"
            );
        }
        let note_count = snapshot.notes.len();
        record_unreported_optional_sources_in(&mut snapshot, &options, owner);
        assert_eq!(snapshot.sources, expected, "qualification is recorded only once");
        assert_eq!(snapshot.notes.len(), note_count, "repeated qualification must not duplicate notes");
    }

    #[test]
    fn job_native_failure_assessments_do_not_invent_a_log_gap_or_hide_an_explicit_log_source_failure() {
        use culprit_core::{
            SourceOutcome, SourceState,
            telemetry::{TIMESCALE_JOB_RUNS_SOURCE, TIMESCALE_JOBS_SOURCE},
        };
        let options = SnapshotOptions { collect_native_failures: true, ..Default::default() };
        for state in
            [SourceState::Collected, SourceState::Partial, SourceState::Unavailable, SourceState::NotApplicable]
        {
            let mut snapshot = recorded(engine_ids::POSTGRES);
            let roster = culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap();
            let owner = roster.require(&engine_ids::POSTGRES).unwrap();
            for source in [TIMESCALE_JOBS_SOURCE, TIMESCALE_JOB_RUNS_SOURCE] {
                snapshot.sources.push(SourceOutcome {
                    source: culprit_core::coverage::SourceId::parse(source).expect("a valid source identifier"),
                    state,
                    reason: Some(culprit_core::LocalizedText::raw("provider job assessment")),
                });
            }
            let original = snapshot.sources.clone();
            record_unreported_optional_sources_in(&mut snapshot, &options, owner);
            assert_eq!(snapshot.sources, original, "an assessed category cannot gain an unreported log placeholder");
            let explicit = SourceOutcome {
                source: culprit_core::coverage::SourceId::parse(culprit_core::source_id::NATIVE_FAILURES)
                    .expect("a valid source identifier"),
                state: SourceState::Unavailable,
                reason: Some(culprit_core::LocalizedText::raw("explicit retained-log source failure")),
            };
            snapshot.sources.push(explicit.clone());
            record_unreported_optional_sources_in(&mut snapshot, &options, owner);
            assert_eq!(
                snapshot
                    .sources
                    .iter()
                    .filter(|source| source.source == culprit_core::source_id::NATIVE_FAILURES)
                    .collect::<Vec<_>>(),
                vec![&explicit]
            );
        }
    }

    #[test]
    fn a_single_native_outcome_accounts_for_the_opt_in_without_its_sibling_sources() {
        use culprit_core::{
            SnapshotOptIn, SourceOutcome, SourceState,
            source_id::{MEMORY_CLERKS, SCHEDULERS, SHARED_MEMORY_ALLOCATIONS},
            telemetry::{
                INSTANCE_RESOURCES_SOURCE, MYSQL_SCHEDULED_EVENTS_SOURCE, TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE,
            },
        };
        let cases = [
            (engine_ids::POSTGRES, SnapshotOptIn::SharedResources, SHARED_MEMORY_ALLOCATIONS),
            (engine_ids::MSSQL, SnapshotOptIn::SharedResources, MEMORY_CLERKS),
            (engine_ids::MSSQL, SnapshotOptIn::SharedResources, SCHEDULERS),
            (engine_ids::MSSQL, SnapshotOptIn::SharedResources, INSTANCE_RESOURCES_SOURCE),
            (engine_ids::POSTGRES, SnapshotOptIn::NativeFailures, TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE),
            (engine_ids::MYSQL, SnapshotOptIn::NativeFailures, MYSQL_SCHEDULED_EVENTS_SOURCE),
        ];
        for (engine, opt_in, source) in cases {
            let mut snapshot = recorded(engine.clone());
            let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine)).unwrap();
            let owner = roster.require(&engine).unwrap();
            snapshot.observations.clear();
            snapshot.pressure = None;
            snapshot.sources = vec![SourceOutcome {
                source: culprit_core::coverage::SourceId::parse(source).expect("a valid source identifier"),
                state: SourceState::Unavailable,
                reason: Some(culprit_core::LocalizedText::raw("provider-owned qualification")),
            }];
            let original_sources = snapshot.sources.clone();
            let original_notes = snapshot.notes.len();
            let options = SnapshotOptions {
                collect_shared_resources: opt_in == SnapshotOptIn::SharedResources,
                collect_native_failures: opt_in == SnapshotOptIn::NativeFailures,
                ..Default::default()
            };
            record_unreported_optional_sources_in(&mut snapshot, &options, owner);
            assert_eq!(snapshot.sources, original_sources, "{engine:?} {source}");
            assert_eq!(snapshot.notes.len(), original_notes);
        }
    }

    #[test]
    fn optional_diagnostic_qualification_preserves_provider_outcomes_and_custom_native_sources() {
        use culprit_core::{SourceOutcome, SourceState, telemetry::MysqlErrorLogSnapshot};
        let options = SnapshotOptions { collect_native_failures: true, ..Default::default() };
        for state in [SourceState::Partial, SourceState::Unavailable, SourceState::NotApplicable, SourceState::Empty] {
            let mut snapshot = recorded(engine_ids::POSTGRES);
            let roster = culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap();
            let owner = roster.require(&engine_ids::POSTGRES).unwrap();
            snapshot.sources.push(SourceOutcome {
                source: culprit_core::coverage::SourceId::parse(culprit_core::source_id::NATIVE_FAILURES)
                    .expect("a valid source identifier"),
                state,
                reason: Some(culprit_core::LocalizedText::raw("provider-owned qualification")),
            });
            let original = snapshot.sources.clone();
            record_unreported_optional_sources_in(&mut snapshot, &options, owner);
            assert_eq!(snapshot.sources, original);
        }
        let mut snapshot = recorded(engine_ids::MYSQL);
        let roster = culprit_portable_roster::builtin_subset(&[engine_ids::MYSQL]).unwrap();
        let owner = roster.require(&engine_ids::MYSQL).unwrap();
        snapshot.sources.clear();
        culprit_core::facts::mysql::set_error_log(
            &mut snapshot,
            Some(MysqlErrorLogSnapshot {
                source: "embedding-native-diagnostics".into(),
                observed_from: "2026-11-13T08:00:00Z".into(),
                observed_until: "2026-11-13T08:00:01Z".into(),
                resource: None,
                observations: vec![],
            }),
        );
        let original = snapshot.sources.clone();
        record_unreported_optional_sources_in(&mut snapshot, &options, owner);
        assert_eq!(snapshot.sources, original, "an embedding provider owns its native source qualification");
    }

    #[test]
    fn an_unrelated_source_spelling_cannot_qualify_a_missing_native_observation() {
        use culprit_core::{SourceOutcome, SourceState, source_id};
        let mut snapshot = recorded(engine_ids::POSTGRES);
        let roster = culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap();
        let owner = roster.require(&engine_ids::POSTGRES).unwrap();
        let unrelated = SourceOutcome {
            source: culprit_core::coverage::SourceId::parse("SESSION_MEMORY").expect("a valid source identifier"),
            state: SourceState::Collected,
            reason: None,
        };
        snapshot.sources.push(unrelated.clone());
        let options = SnapshotOptions { collect_session_memory: true, ..Default::default() };
        record_unreported_optional_sources_in(&mut snapshot, &options, owner);
        assert!(snapshot.sources.contains(&unrelated));
        let native = snapshot.sources.iter().find(|outcome| outcome.source == source_id::SESSION_MEMORY).unwrap();
        assert_eq!(native.state, SourceState::Unavailable);
        assert!(native.reason.as_ref().and_then(culprit_core::LocalizedText::source).is_some());
    }

    #[test]
    fn public_scan_futures_leave_stack_space_for_native_decoding_and_nested_consumers() {
        const MAX_INLINE_SCAN_BYTES: usize = 4096;
        let root = tempfile::tempdir().unwrap();
        let workspace =
            crate::Workspace::open_in(root.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
        let options = SnapshotOptions::default();
        let scan = workspace.scan("unused", &options, culprit_core::ProviderOperationObservation::unobserved());
        let with_log =
            workspace.scan_with_log("unused", &options, None, culprit_core::ProviderOperationObservation::unobserved());
        let populations =
            workspace.scan_populations("unused", &options, culprit_core::ProviderOperationObservation::unobserved());
        let verify = workspace.verify("unused", &[]);
        let verify_at = workspace.verify_at("unused", "report", &[]);
        for bytes in [
            std::mem::size_of_val(&scan),
            std::mem::size_of_val(&with_log),
            std::mem::size_of_val(&populations),
            std::mem::size_of_val(&verify),
            std::mem::size_of_val(&verify_at),
        ] {
            assert!(
                bytes <= MAX_INLINE_SCAN_BYTES,
                "scan retains {bytes} inline bytes; observation state belongs on the heap"
            );
        }
        // A boxed future can still create large poll frames when its completed output moves inline through awaits.
        let batch_bytes = std::mem::size_of::<PopulationReports>();
        assert!(batch_bytes <= MAX_INLINE_SCAN_BYTES, "completed report batch transports {batch_bytes} inline bytes");
        assert!(!root.path().join("source-admission").exists());
    }
}

#[cfg(test)]
mod typed_opt_in_pins;

#[cfg(test)]
#[test]
fn export_types() {
    if let Some(dir) = std::env::var_os("TS_RS_EXPORT_DIR") {
        let config = ts_rs::Config::new().with_out_dir(dir);
        <PopulationReports as ts_rs::TS>::export(&config).unwrap();
    }
}
