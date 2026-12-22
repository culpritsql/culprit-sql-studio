//! One scan's collection, history enrichment and persistence. This service needs a report directory and checks,
//! never connection configuration or secrets. Workspace resolves the provider and handles rejected credentials.

use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Instant,
};

use crate::{Provider, analysis, history, query_log, reports};
use culprit_core::{
    Check, PopulationAcquisition, PopulationSnapshots, Report, SnapshotDraft as Snapshot, SnapshotOptIn,
};
use culprit_model::{
    CollectorNote,
    error::{ErrorCode, Result},
    snapshot_options::SnapshotOptions,
    workload::RuntimePopulationCatalog,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use culprit_checks::history::HISTORY_DAYS;
use culprit_core::analysis::history::{Preparation, PreparedHistory, ScanHistory};

#[cfg(feature = "collector")]
mod completed_capture;
#[cfg(feature = "collector")]
pub use completed_capture::{CompletedCaptureAnalysis, CompletedCaptureScanInput};

#[cfg(feature = "collector")]
pub(crate) mod captured;
#[cfg(feature = "collector")]
pub(crate) use captured::CapturedScanEvidence;
#[cfg(not(feature = "collector"))]
pub(crate) type CapturedScanEvidence = std::convert::Infallible;

pub(crate) struct QueryLog<'a> {
    pub path: &'a Path,
    pub discovered: bool,
}

pub(crate) struct Scan<'a> {
    blocking: &'a crate::BlockingPool,
    dir: PathBuf,
    checks: &'a [Arc<dyn Check>],
    roster: &'a Arc<culprit_model::Roster>,
    engine: culprit_model::Engine,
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
    deadlocks: Option<culprit_model::deadlock::DeadlockReport>,
    notes: Vec<CollectorNote>,
    recorded: Vec<culprit_core::ChangeEvent>,
    collection: culprit_model::analysis_provenance::CollectionProvenance,
}

fn deadlock_minutes(options: &SnapshotOptions) -> u32 {
    const DAY: u32 = 24 * 60;
    options.window_in_minutes().clamp(DAY, 30 * DAY)
}

impl<'a> Scan<'a> {
    /// Start the clock before authentication, as the public scan operation always has.
    pub fn begin(
        blocking: &'a crate::BlockingPool,
        dir: PathBuf,
        checks: &'a [Arc<dyn Check>],
        roster: &'a Arc<culprit_model::Roster>,
        engine: culprit_model::Engine,
    ) -> Self {
        Self { blocking, dir, checks, roster, engine, started: Instant::now(), taken_at: chrono::Utc::now() }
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
        let previous = self
            .blocking
            .run(move || {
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
            .unwrap_or_else(|| (self.taken_at - chrono::Duration::days(HISTORY_DAYS as i64)).to_rfc3339());
        // Deadlocks over the scan's window, a day at least: graphs where the engine keeps them, Postgres's counter.
        // Neither fails the scan.
        let deadlock_hours = f64::from(deadlock_minutes(options)) / 60.0;
        authorize()?;
        let (deadlocks, recorded) = tokio::join!(
            crate::operation::within(
                culprit_model::limits::OBSERVE_TIMEOUT,
                provider
                    .deadlocks_in(deadlock_hours, culprit_model::engine_access::EngineAccess::admitted(self.engine))
            ),
            crate::operation::within(
                culprit_model::limits::OBSERVE_TIMEOUT,
                provider.recorded_changes_in(&since, culprit_model::engine_access::EngineAccess::admitted(self.engine))
            )
        );
        let mut auxiliary_notes = Vec::new();
        let deadlocks = auxiliary_read("deadlocks", deadlocks, &mut auxiliary_notes)?;
        crate::ensure_source_quiet(provider)?;
        let recorded = auxiliary_read("changes", recorded, &mut auxiliary_notes)?.unwrap_or_default();
        let evidence = SharedEvidence {
            deadlocks,
            notes: auxiliary_notes,
            recorded,
            collection: culprit_model::analysis_provenance::CollectionProvenance {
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
                    .ok_or_else(|| culprit_model::error_detail::CollectionStop::InvalidPage.error())?;
                self.prepare(snapshot, name, &selected, &evidence, previous)
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(CollectedPopulationScan { blocking: self.blocking.clone(), requested, populations, catalog })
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
    blocking: crate::BlockingPool,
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
            return Err(culprit_model::error_detail::DeliveryProblem::Integrity.error());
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

    pub(crate) async fn attach_cloud(
        &mut self,
        cloud: &culprit_cloud::CloudServices,
        connection: &culprit_cloud::CloudConnection,
        options: &SnapshotOptions,
    ) -> Result<()> {
        use crate::operation::within;
        use culprit_model::limits::OBSERVE_TIMEOUT;

        let posture = async {
            if !cloud.recognizes_posture(connection) {
                return None;
            }
            Some(within(OBSERVE_TIMEOUT, cloud.posture(connection)).await)
        };
        let snapshot = &self.requested.snapshot;
        let total = cloud.deadlock_total(connection, &snapshot.server, &snapshot.taken_at, deadlock_minutes(options));
        let (posture, total) = tokio::join!(posture, total);
        for scan in std::iter::once(&mut self.requested).chain(&mut self.populations) {
            let snapshot = &mut scan.snapshot;
            if let Some(result) = &posture {
                apply_cloud_posture(snapshot, result)?;
            }
            apply_cloud_deadlocks(snapshot, &total);
        }
        Ok(())
    }

    pub async fn finish(
        self,
        routes: crate::connection::RouteStore,
        route: crate::connection::SavedRoute,
        config: PathBuf,
        secrets: Arc<dyn crate::secrets::SecretStore>,
    ) -> Result<PopulationReports> {
        crate::RequestOperation::expect_reports(1 + self.populations.len());
        self.blocking
            .run(move || {
                let ingress = crate::redaction_ingress::RedactionIngress::for_connection(
                    &config,
                    secrets.as_ref(),
                    &route.stored,
                )?;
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

/// Missing optional readers are silent. Uncertain shutdown always stops the scan.
fn auxiliary_read<T>(source: &str, result: Result<T>, notes: &mut Vec<CollectorNote>) -> Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(error) if crate::source_operation::native_shutdown_uncertain(&error) => Err(error),
        Err(error) if error.code == ErrorCode::Unsupported => Ok(None),
        Err(error) => {
            notes.push(CollectorNote::recorded(source, error.summary_message()));
            Ok(None)
        }
    }
}

/// A provider may omit an optional reader. An explicit request must still explain the missing qualification,
/// without guessing support or replacing native evidence and coverage supplied by an embedding provider.
fn record_unreported_optional_sources_in(
    snapshot: &mut Snapshot,
    options: &SnapshotOptions,
    engine: culprit_model::Engine,
) {
    use culprit_model::coverage::{SourceOutcome, SourceState};
    for opt_in in SnapshotOptIn::requested(options) {
        if opt_in.is_assessed_in(snapshot, engine) {
            continue;
        }
        let source = opt_in.fallback_source();
        let reason = culprit_model::message!("provider.optional_source.unreported");
        snapshot.notes.push(CollectorNote::recorded(source, reason.clone()));
        let source = culprit_model::SourceId::parse(source).expect("optional source ID is registered");
        snapshot.sources.push(SourceOutcome {
            source,
            state: SourceState::Unavailable,
            reason: Some(culprit_model::LocalizedText::new(reason)),
        });
    }
}

fn apply_cloud_deadlocks(
    snapshot: &mut Snapshot,
    result: &Result<Option<culprit_model::deadlock::CloudDeadlockTotal>>,
) {
    use culprit_model::coverage::{SourceOutcome, SourceState, sources::CLOUD_DEADLOCKS};
    let (state, reason) = match result {
        Ok(Some(total)) => {
            snapshot.cloud_deadlock_total = Some(total.clone());
            (SourceState::Collected, None)
        }
        Ok(None) => return,
        Err(error) if error.code == ErrorCode::Unsupported => return,
        Err(error) => (SourceState::Unavailable, Some(crate::cloud::unavailable(error).into())),
    };
    snapshot.sources.push(SourceOutcome {
        source: culprit_model::SourceId::parse(CLOUD_DEADLOCKS).expect("a valid source identifier"),
        state,
        reason,
    });
}

fn apply_cloud_posture(
    snapshot: &mut Snapshot,
    result: &Result<culprit_model::posture::PostureSnapshot>,
) -> Result<()> {
    use culprit_model::{
        coverage::{SourceOutcome, SourceState},
        posture::POSTURE_SOURCE,
    };
    match result {
        Ok(cloud_posture) => {
            if cloud_posture.has_any_observation() {
                snapshot.posture_or_insert_default()?.merge(cloud_posture.clone());
                if let Some(existing) = snapshot.sources.iter_mut().find(|s| s.source == POSTURE_SOURCE) {
                    existing.state = SourceState::Collected;
                    existing.reason = None;
                } else {
                    snapshot.sources.push(SourceOutcome {
                        source: culprit_model::SourceId::parse(POSTURE_SOURCE).expect("a valid source identifier"),
                        state: SourceState::Collected,
                        reason: None,
                    });
                }
            }
        }
        Err(e) if e.code == ErrorCode::Unsupported => {}
        Err(e) => {
            let note = crate::cloud::unavailable(e);
            snapshot.notes.push(CollectorNote::recorded(POSTURE_SOURCE, note.clone()));
            if let Some(existing) = snapshot.posture_mut()
                && existing.has_any_observation()
            {
                existing.record_coverage_note(note.into());
            } else if !snapshot.sources.iter().any(|s| s.source == POSTURE_SOURCE) {
                snapshot.sources.push(SourceOutcome {
                    source: culprit_model::SourceId::parse(POSTURE_SOURCE).expect("a valid source identifier"),
                    state: SourceState::Unavailable,
                    reason: Some(note.into()),
                });
            }
        }
    }
    Ok(())
}

/// All native work has ended. Analysis and persistence cannot reopen a provider.
pub(crate) struct CollectedScan {
    dir: PathBuf,
    checks: Vec<Arc<dyn Check>>,
    roster: Arc<culprit_model::Roster>,
    engine: culprit_model::Engine,
    snapshot: Snapshot,
    recorded: Vec<culprit_core::ChangeEvent>,
    previous: Option<reports::ReportSummary>,
    collection: culprit_model::analysis_provenance::CollectionProvenance,
}
impl CollectedScan {
    fn prepare(self, ingress: &crate::redaction_ingress::RedactionIngress) -> Result<PreparedScan> {
        let Self { dir, checks, roster, engine, mut snapshot, recorded, previous, collection } = self;
        culprit_core::ResolvedSnapshot::open(&snapshot, &roster, engine)?;
        // An admitted provider supplies observations. Only Workspace may supply identity stamps.
        crate::redaction_ingress::detach_snapshot(&mut snapshot);
        let collected = snapshot.clone();
        let checked = culprit_core::Snapshot::try_from(snapshot)?;
        let mut snapshot = checked.into_draft()?;
        let recorded_evidence = recorded.clone();
        let history = reports::SavedHistory::new(&dir, &roster);
        let previous = previous.filter(|p| p.id != snapshot.id).and_then(|p| history.snapshot(&p.id));
        let mode = Preparation::Scan { previous: previous.as_ref(), recorded };
        let PreparedHistory { changes, mut age_inputs } = history.prepare(mode, &mut snapshot, engine)?;
        // History contributions are complete. One scoped issuance covers the entire analysis input.
        crate::redaction_ingress::stamp_input(&mut snapshot, &mut age_inputs, ingress);
        let input = analysis::Input::collected(snapshot, collected, collection, recorded_evidence, age_inputs);
        let mut report = Box::new(analysis::admitted(input, &checks, &roster, engine)?);
        crate::redaction_ingress::stamp_report_ids(&mut report, ingress);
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
    use culprit_model::snapshot_options::SnapshotOptions;
    use culprit_portable_roster::engine_ids;

    use super::*;

    use culprit_core::ResolvedSnapshot;
    use culprit_model::{EngineId, EngineRefusal};

    #[test]
    fn auxiliary_reads_keep_safe_notes_and_stop_on_unconfirmed_shutdown() {
        use culprit_model::{Error, error_detail::CollectionStop};

        let mut notes = Vec::new();
        let private = "private-auxiliary-diagnostic-327";
        assert_eq!(auxiliary_read("changes", Ok(2), &mut notes).unwrap(), Some(2));
        let skipped = Error::new(ErrorCode::Unsupported, private);
        assert_eq!(auxiliary_read::<u8>("changes", Err(skipped), &mut notes).unwrap(), None);
        for failed in [
            Error::new(ErrorCode::Timeout, private),
            Error::new(ErrorCode::Unsupported, private).with_detail(
                culprit_model::error::ErrorDetail::CollectionStopped(CollectionStop::CancellationUnconfirmed),
            ),
        ] {
            let code = failed.code;
            assert_eq!(auxiliary_read::<u8>("changes", Err(failed), &mut notes).unwrap_err().code, code);
        }
        assert!(notes.is_empty());
        let denied = Error::new(ErrorCode::PermissionDenied, private).with_hint(private);
        let timed_out = CollectionStop::TimedOut.error();
        assert_eq!(auxiliary_read::<u8>("deadlocks", Err(denied), &mut notes).unwrap(), None);
        assert_eq!(auxiliary_read::<u8>("changes", Err(timed_out), &mut notes).unwrap(), None);
        assert_eq!(notes.len(), 2);
        assert_eq!(notes[0].collector, "deadlocks");
        assert_eq!(notes[0].message.source(), Some(&culprit_model::message!("common.error.database.permission")));
        assert_eq!(notes[1].collector, "changes");
        assert_eq!(notes[1].message.source(), Some(&CollectionStop::TimedOut.message()));
        assert!(!serde_json::to_string(&notes).unwrap().contains(private));
    }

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
    fn cloud_deadlock_total_and_graph_failure_are_independent_in_saved_digests() {
        use culprit_model::{CloudProvider, Error, ObservationWindow, UtcInstant, deadlock::CloudDeadlockTotal};

        let total = CloudDeadlockTotal {
            provider: CloudProvider::Azure,
            window: ObservationWindow {
                observed_from: UtcInstant::parse("2026-10-09T12:00:00Z").unwrap(),
                observed_until: UtcInstant::parse("2026-10-11T12:00:00Z").unwrap(),
            },
            count: 0,
        };
        let roster = culprit_portable_roster::builtin_roster();
        let denied = Error::new(ErrorCode::PermissionDenied, "private diagnostic");
        for result in [Ok(Some(total.clone())), Ok(None), Err(denied)] {
            let mut report: Report =
                serde_json::from_str(include_str!("../../../fixtures/mssql-demo.report.json")).unwrap();
            let s = &mut report.snapshot;
            s.deadlocks = None;
            s.notes.push(CollectorNote {
                collector: "deadlocks".into(),
                message: culprit_model::LocalizedText::raw("Graph read failed."),
                table: None,
            });
            apply_cloud_deadlocks(s, &result);
            assert!(s.deadlocks.is_none());
            let saved = serde_json::to_vec(&report).unwrap();
            let restored: Report = serde_json::from_slice(&saved).unwrap();
            let source = culprit_core::ResolvedReport::resolve(&restored, &roster).unwrap();
            let d = culprit_core::analysis::digest_in(&source, None, 5, 5).unwrap().deadlocks.unwrap();
            assert_eq!(d.cloud_total, result.as_ref().ok().cloned().flatten());
            let note = d.note.unwrap();
            assert!(note.starts_with("Graph read failed."));
            assert_eq!(note.contains("Cloud metrics unavailable"), result.is_err());
            assert!(!note.contains("private diagnostic"));
        }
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
        use culprit_model::{AuthKind, ComponentVersion, identity::DatabaseIdentity};
        let home = tempfile::tempdir().unwrap();
        let roster = Arc::new(culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap());
        let workspace = crate::Workspace::create_in(
            home.path().join("workspace"),
            roster.clone(),
            Arc::new(crate::secrets::Memory::default()),
        )
        .unwrap();
        workspace
            .connections()
            .add(crate::NewConnection {
                name: "orders".into(),
                input: "postgres://reader@fixture.example.test/orders".into(),
                auth: Some(AuthKind::NONE),
                ..Default::default()
            })
            .unwrap();
        let route = workspace.connections().saved_route("orders").unwrap();
        let dir = workspace.paths().reports_dir(&route.stored.id);
        let prepare = |snapshot: Snapshot| CollectedScan {
            dir: dir.clone(),
            checks: Vec::new(),
            roster: roster.clone(),
            engine: roster.require(&engine_ids::POSTGRES).unwrap(),
            recorded: Vec::new(),
            previous: None,
            collection: culprit_model::analysis_provenance::CollectionProvenance {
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
            blocking: Default::default(),
            requested: prepare(requested),
            populations: vec![prepare(rejected)],
            catalog: None,
        };

        assert!(
            scan.finish(
                workspace.connections().durable_routes(),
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
                    .scan()
                    .opt_in_sources(opt_in)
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
                    .scan()
                    .opt_in_sources(opt_in),
                expected
            );
        }
        assert_empty_collector_backstop(engine);
    }

    fn assert_empty_collector_backstop(engine: culprit_model::EngineId) {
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

        let reason = culprit_model::LocalizedText::new(culprit_model::message!("provider.optional_source.unreported"));
        assert_eq!(snapshot.sources.len(), SnapshotOptIn::ALL.len());
        assert_eq!(snapshot.notes.len(), SnapshotOptIn::ALL.len());
        for &opt_in in SnapshotOptIn::ALL {
            let source = opt_in.fallback_source();
            let outcomes = snapshot.sources.iter().filter(|outcome| outcome.source == source).collect::<Vec<_>>();
            assert_eq!(outcomes.len(), 1);
            assert_eq!(outcomes[0].state, culprit_model::coverage::SourceState::Unavailable);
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
            assert_eq!(source.state, culprit_model::coverage::SourceState::Unavailable);
            let reason = culprit_model::message!("provider.optional_source.unreported");
            assert_eq!(source.reason, Some(culprit_model::LocalizedText::new(reason.clone())));
            let note = &snapshot.notes[original_notes];
            assert_eq!(note.collector, source.source.as_str());
            assert_eq!(note.message, culprit_model::LocalizedText::new(reason));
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
            assert_eq!(outcome.state, culprit_model::coverage::SourceState::Unavailable);
            assert!(outcome.reason.as_ref().and_then(culprit_model::LocalizedText::source).unwrap().is_translatable());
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
        use culprit_model::coverage::{SourceOutcome, SourceState};
        use culprit_postgres_knowledge::timescale::jobs::evidence::{TIMESCALE_JOB_RUNS_SOURCE, TIMESCALE_JOBS_SOURCE};
        let options = SnapshotOptions { collect_native_failures: true, ..Default::default() };
        for state in
            [SourceState::Collected, SourceState::Partial, SourceState::Unavailable, SourceState::NotApplicable]
        {
            let mut snapshot = recorded(engine_ids::POSTGRES);
            let roster = culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap();
            let owner = roster.require(&engine_ids::POSTGRES).unwrap();
            for source in [TIMESCALE_JOBS_SOURCE, TIMESCALE_JOB_RUNS_SOURCE] {
                snapshot.sources.push(SourceOutcome {
                    source: culprit_model::SourceId::parse(source).expect("a valid source identifier"),
                    state,
                    reason: Some(culprit_model::LocalizedText::raw("provider job assessment")),
                });
            }
            let original = snapshot.sources.clone();
            record_unreported_optional_sources_in(&mut snapshot, &options, owner);
            assert_eq!(snapshot.sources, original, "an assessed category cannot gain an unreported log placeholder");
            let explicit = SourceOutcome {
                source: culprit_model::SourceId::parse(culprit_core::source_id::NATIVE_FAILURES)
                    .expect("a valid source identifier"),
                state: SourceState::Unavailable,
                reason: Some(culprit_model::LocalizedText::raw("explicit retained-log source failure")),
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
            SnapshotOptIn,
            source_id::{MEMORY_CLERKS, SCHEDULERS, SHARED_MEMORY_ALLOCATIONS},
        };
        use culprit_model::coverage::{SourceOutcome, SourceState};
        use culprit_mssql::resources::instance::INSTANCE_RESOURCES_SOURCE;
        use culprit_mysql_knowledge::jobs::SOURCE as MYSQL_SCHEDULED_EVENTS_SOURCE;
        use culprit_postgres_knowledge::timescale::jobs::evidence::TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE;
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
                source: culprit_model::SourceId::parse(source).expect("a valid source identifier"),
                state: SourceState::Unavailable,
                reason: Some(culprit_model::LocalizedText::raw("provider-owned qualification")),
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
        use culprit_model::coverage::{SourceOutcome, SourceState};
        use culprit_mysql_knowledge::native_failures::error_log::MysqlErrorLogSnapshot;
        let options = SnapshotOptions { collect_native_failures: true, ..Default::default() };
        for state in [SourceState::Partial, SourceState::Unavailable, SourceState::NotApplicable, SourceState::Empty] {
            let mut snapshot = recorded(engine_ids::POSTGRES);
            let roster = culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap();
            let owner = roster.require(&engine_ids::POSTGRES).unwrap();
            snapshot.sources.push(SourceOutcome {
                source: culprit_model::SourceId::parse(culprit_core::source_id::NATIVE_FAILURES)
                    .expect("a valid source identifier"),
                state,
                reason: Some(culprit_model::LocalizedText::raw("provider-owned qualification")),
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
        )
        .unwrap();
        let original = snapshot.sources.clone();
        record_unreported_optional_sources_in(&mut snapshot, &options, owner);
        assert_eq!(snapshot.sources, original, "an embedding provider owns its native source qualification");
    }

    #[test]
    fn an_unrelated_source_spelling_cannot_qualify_a_missing_native_observation() {
        use culprit_core::source_id;
        use culprit_model::coverage::{SourceOutcome, SourceState};
        let mut snapshot = recorded(engine_ids::POSTGRES);
        let roster = culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap();
        let owner = roster.require(&engine_ids::POSTGRES).unwrap();
        let unrelated = SourceOutcome {
            source: culprit_model::SourceId::parse("SESSION_MEMORY").expect("a valid source identifier"),
            state: SourceState::Collected,
            reason: None,
        };
        snapshot.sources.push(unrelated.clone());
        let options = SnapshotOptions { collect_session_memory: true, ..Default::default() };
        record_unreported_optional_sources_in(&mut snapshot, &options, owner);
        assert!(snapshot.sources.contains(&unrelated));
        let native = snapshot.sources.iter().find(|outcome| outcome.source == source_id::SESSION_MEMORY).unwrap();
        assert_eq!(native.state, SourceState::Unavailable);
        assert!(native.reason.as_ref().and_then(culprit_model::LocalizedText::source).is_some());
    }

    #[test]
    fn public_scan_futures_leave_stack_space_for_native_decoding_and_nested_consumers() {
        const MAX_INLINE_SCAN_BYTES: usize = 4096;
        let root = tempfile::tempdir().unwrap();
        let workspace =
            crate::Workspace::open_in(root.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
        let options = SnapshotOptions::default();
        let scan = workspace.scan("unused", &options, crate::ProviderOperationObservation::unobserved());
        let with_log = workspace.scan(
            "unused",
            crate::ScanRequest { options: &options, query_log: Some(root.path()) },
            crate::ProviderOperationObservation::unobserved(),
        );
        let populations =
            workspace.scan_populations("unused", &options, crate::ProviderOperationObservation::unobserved());
        let verify = workspace.verify("unused", Default::default());
        let verify_at =
            workspace.verify("unused", crate::VerifyOptions { report_id: Some("report"), ..Default::default() });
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
