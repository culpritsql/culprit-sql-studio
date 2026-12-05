//! Compose every available portable diagnosis using the same ordered check slots.

use crate::{CheckEngines, EngineAccess, ResolvedSnapshot};
use culprit_check_kit::{Check, Contributions, Scan};
use culprit_model::{Result, Roster, SnapshotBase, finding::Finding};

use crate::analysis::{checks, plugin_scan};

/// Run a previously opened scan. A caller may supply owner-bound diagnoses and extension checks.
fn analyze_builtins(
    scan: &Scan<'_>,
    roster: &Roster,
    evidence: &checks::pressure::kit::ScanEvidence<&crate::SnapshotDraft>,
    extra: &[&dyn Check],
) -> Result<Vec<Finding>> {
    let parameter = checks::queries::parameter_sensitive::ParameterSensitiveDiagnosis { roster, snapshot: evidence };
    let big_result = checks::signals::big_result::BigResultDiagnosis {
        snapshot: evidence,
        plans: CheckEngines::Admitted(roster).plans(),
    };
    let portable: &[&dyn Check] = &[
        &parameter,
        &big_result,
        &checks::queries::RegressionDiagnosis { snapshot: evidence },
        &checks::queries::TempSpillDiagnosis { snapshot: evidence },
        &checks::deadlocks::DeadlocksDiagnosis,
        &checks::signals::replica_lag::ReplicaLagDiagnosis,
        &checks::signals::untrusted_constraint::UntrustedConstraintDiagnosis,
        &checks::pressure::network_wait::NetworkWaitDiagnosis { snapshot: evidence },
        &checks::postgres::checkpoint_pressure::CheckpointPressureDiagnosis,
        &checks::mssql::actual::PortableLastActualPlans,
    ];
    let ordered =
        checks::ordered_portable(roster, checks::queries::PORTABLE_CHECKS.iter().chain(portable).chain(extra).copied());
    plugin_scan::analyze(scan, roster, &ordered)
}

/// One admitted draft supplies both the portable scan and the owner-specific projections.
pub(crate) struct ScanInputs<'s> {
    source: ResolvedSnapshot<'s>,
    paired: crate::Snapshot,
}

impl<'s> ScanInputs<'s> {
    pub(crate) fn new(source: ResolvedSnapshot<'s>) -> Result<Self> {
        Ok(Self { source, paired: source.wire().checked_pair()? })
    }

    pub(crate) fn base(&self) -> &SnapshotBase {
        self.paired.base()
    }

    pub(crate) fn source(&self) -> ResolvedSnapshot<'s> {
        self.source
    }
}

/// Open an admitted Core snapshot, attaching the configuration contribution from its owning read.
pub fn analyze_portable_snapshot(
    source: ResolvedSnapshot<'_>,
    mut contributions: Contributions,
    extra: &[&dyn Check],
) -> Result<Vec<Finding>> {
    let inputs = ScanInputs::new(source)?;
    let snapshot = source.wire();
    let roster = source.roster();
    let access = EngineAccess::admitted(source.engine());
    if source.engine().id() == crate::engine_ids::MSSQL {
        contributions.config_cases = checks::config::query_store::query_store_contribution(snapshot, access)?;
    }
    if let Some(enabled) = checks::tuning::automatic_plan_correction(snapshot) {
        let fields = inputs.base().fields();
        contributions.automatic_plan_correction = Some(culprit_check_kit::Contributed::new(
            culprit_model::SectionProvenance {
                engine: source.engine().id(),
                scan_id: Some(fields.id.clone()),
                database: fields.identity.clone(),
                taken_at: fields.taken_at.clone(),
            },
            enabled,
        ));
    }
    let scan = plugin_scan::open_scan(roster, inputs.base(), &contributions)?;
    let mut bound_checks = snapshot_checks(&inputs, &scan)?;
    if let Some(check) = checks::config::kit_check(snapshot, access, CheckEngines::Admitted(roster).plans())? {
        bound_checks.push(check);
    }
    let bound = bound_checks.iter().map(|check| check.as_ref()).chain(extra.iter().copied()).collect::<Vec<_>>();
    analyze_with_native_signals(source, &scan, &bound)
}

fn analyze_with_native_signals(
    source: ResolvedSnapshot<'_>,
    scan: &Scan<'_>,
    extra: &[&dyn Check],
) -> Result<Vec<Finding>> {
    use checks::{clickhouse, pressure, signals, yugabyte};
    use pressure::kit::ScanEvidence;

    let snapshot = source.wire();
    let engine = source.engine();
    let access = EngineAccess::admitted(engine);
    let plans = CheckEngines::Admitted(source.roster()).plans();
    let fields = scan.base().fields();
    let origin = culprit_model::SectionProvenance {
        engine: engine.id(),
        scan_id: Some(fields.id.clone()),
        database: fields.identity.clone(),
        taken_at: fields.taken_at.clone(),
    };
    let workload = snapshot.workload.as_ref().map(|work| work.queries.as_slice()).unwrap_or_default();
    let memory = ScanEvidence::new(
        origin.clone(),
        workload
            .iter()
            .enumerate()
            .filter_map(|(position, query)| Some((position, query.costs.as_ref()?.compile_history.as_ref()?.memory?)))
            .collect(),
    );
    let targets = ScanEvidence::new(
        origin.clone(),
        workload
            .iter()
            .enumerate()
            .filter_map(|(position, query)| {
                Some((position, signals::log_volume::log_target(snapshot, access, plans, query)?))
            })
            .collect(),
    );
    let period = signals::connection_churn::connection_period(snapshot, engine)
        .map(|value| ScanEvidence::new(origin.clone(), value));
    let counters = ScanEvidence::new(origin.clone(), snapshot.counters().cloned().collect());
    let retention = snapshot
        .pressure
        .as_ref()
        .and_then(|pressure| pressure.native.retention.clone())
        .map(|value| ScanEvidence::new(origin.clone(), value));
    let threadpool = ScanEvidence::new(origin.clone(), pressure::worker_pressure::worker_queue(snapshot, access));
    let clickhouse = ScanEvidence::new(origin.clone(), snapshot.clickhouse_observations().cloned().collect());
    let retries = ScanEvidence::new(
        origin.clone(),
        workload
            .iter()
            .enumerate()
            .filter_map(|(query_position, query)| {
                let (member, counts) = crate::native_spec(engine).query_retries(query)?;
                Some(yugabyte::internal_retries::RetryReading {
                    query_position,
                    identity: query.native_identity.clone()?,
                    member: member.into(),
                    counts: query_retry_counts(counts),
                })
            })
            .collect(),
    );
    let snapshot_evidence = ScanEvidence::new(origin, snapshot);
    let signals: &[&dyn Check] = &[
        &signals::planning_time::PlanningTimeDiagnosis { snapshot: &snapshot_evidence, memory: Some(&memory) },
        &signals::log_volume::LogVolumeDiagnosis { snapshot: &snapshot_evidence, targets: Some(&targets) },
        &signals::connection_churn::ConnectionChurnDiagnosis { period: period.as_ref() },
        &signals::operational_errors::OperationalErrorsDiagnosis { counters: &counters },
        &pressure::held_cleanup::HeldCleanupDiagnosis { retention: retention.as_ref() },
        &pressure::worker_pressure::WorkerPressureDiagnosis { threadpool: Some(&threadpool) },
        &clickhouse::clickhouse_health::ClickHouseHealthDiagnosis { evidence: &clickhouse },
        &yugabyte::internal_retries::InternalRetriesDiagnosis { evidence: &retries },
    ];
    let checks = signals.iter().chain(extra).copied().collect::<Vec<_>>();
    analyze_builtins(scan, source.roster(), &snapshot_evidence, &checks)
}

fn snapshot_checks<'a>(inputs: &'a ScanInputs<'a>, scan: &Scan<'_>) -> Result<Vec<Box<dyn Check + 'a>>> {
    let source = inputs.source();
    use checks::{index_health, indexes, maintenance, mssql, mysql, postgres, sqlite};
    let index = indexes::IndexEvidence::from_inputs(inputs);
    let snapshot = source.wire();
    let access = EngineAccess::admitted(source.engine());
    let plans = CheckEngines::Admitted(source.roster()).plans();
    let mut result: Vec<Box<dyn Check + 'a>> = vec![
        Box::new(indexes::FilteredScanDiagnosis::bind(index)),
        Box::new(indexes::UnusedIndexDiagnosis::bind(index)),
        Box::new(indexes::DuplicateIndexDiagnosis::bind(index)),
        Box::new(indexes::UnindexedFkDiagnosis::bind(index)),
        Box::new(index_health::OverlappingIndexDiagnosis::bind(index)),
        Box::new(index_health::OverIndexedDiagnosis::bind(index)),
        Box::new(index_health::ScanHeavyDiagnosis::bind(index)),
        Box::new(maintenance::stale_stats::prepare_stale_stats(snapshot, access, plans, inputs.base())),
        Box::new(checks::tuning::query_family::prepare_query_families(snapshot, access, plans, inputs.base())),
    ];
    result.extend(checks::posture::portable(snapshot, access, plans, inputs.base()));
    use crate::engine_ids;
    let owner = source.engine().id();
    if owner == engine_ids::MSSQL {
        let evidence = mssql::kit::MssqlCheckEvidence::open(scan, inputs)?;
        macro_rules! bound {
            ($($marker:path),+ $(,)?) => {
                $(result.push(Box::new(evidence.bind($marker)));)+
            };
        }
        bound!(
            mssql::memory_grant::MemoryGrantCheck,
            mssql::memory_queue::MemoryQueueCheck,
            mssql::compile_pressure::CompilePressureCheck,
            mssql::compile_queue::CompileQueueCheck,
            mssql::compilation_policy::CompilationPolicyCheck,
            mssql::sync_stats_refresh::SyncStatsRefreshCheck,
            mssql::heap_table::HeapTableCheck,
            mssql::tier_limit::TierLimitCheck,
            mssql::storage_capacity::StorageCapacityCheck,
            mssql::log_reuse_blocked::LogReuseBlockedCheck,
            mssql::hot_rows::HotRowsCheck,
            mssql::lock_escalations::LockEscalationsCheck,
            mssql::last_page_insert::LastPageInsertCheck,
            mssql::plan_regression::PlanRegressionCheck,
        );
    } else if owner == engine_ids::POSTGRES {
        result.extend([
            Box::new(postgres::dead_rows::DeadRowsDiagnosis::from_snapshot(snapshot, access)?) as Box<dyn Check + 'a>,
            Box::new(postgres::xid_age::XidAgeDiagnosis::from_snapshot(snapshot, access)?),
            Box::new(postgres::multixact_age::MultixactAgeDiagnosis::from_snapshot(snapshot, access)?),
            Box::new(postgres::jit_overhead::JitOverheadDiagnosis::from_snapshot(snapshot, access)?),
            Box::new(postgres::hot_updates::HotUpdatesDiagnosis::from_snapshot(snapshot, access)?),
            Box::new(postgres::table_bloat::TableBloatDiagnosis::from_snapshot(snapshot, access)?),
            Box::new(postgres::parallel_worker_shortfall::ParallelWorkerShortfallDiagnosis::from_snapshot(
                snapshot, access,
            )?),
        ]);
    } else if owner == engine_ids::MYSQL {
        result.extend([
            Box::new(mysql::cluster_health::ClusterHealthDiagnosis::from_snapshot(snapshot, access)?)
                as Box<dyn Check + 'a>,
            Box::new(mysql::missing_histogram::MissingHistogramDiagnosis::from_snapshot(snapshot, access, plans)?),
            Box::new(mysql::row_lock_waits::RowLockWaitsDiagnosis::from_snapshot(snapshot, access)?),
        ]);
    } else if owner == engine_ids::SQLITE {
        result.extend([
            Box::new(sqlite::logged_errors::LoggedErrorsDiagnosis::from_snapshot(snapshot, access)?)
                as Box<dyn Check + 'a>,
            Box::new(sqlite::sqlite_wal::SqliteWalDiagnosis::from_snapshot(snapshot, access)?),
        ]);
    }
    Ok(result)
}

/// Grade a portable dashboard after the final finding order is known.
pub fn grade_portable_dashboard(
    pressure: &mut culprit_model::resources::Pressure,
    findings: &[Finding],
    checks: &[&culprit_check_kit::CheckDecl],
) {
    use checks::pressure::health;
    let declarations = health::graded_declarations().into_iter().chain(checks.iter().copied()).collect::<Vec<_>>();
    health::grade_portable_findings(pressure, findings, &declarations);
}

pub(super) fn query_retry_counts(
    counts: crate::statement_work_report::StatementRetryCounts,
) -> culprit_yugabyte_knowledge::retries::RetryCounts {
    let count = |value: Option<String>| value.as_deref().and_then(|value| culprit_model::Counter::parse(value).ok());
    culprit_yugabyte_knowledge::retries::RetryCounts {
        total: count(counts.total),
        conflicts: count(counts.conflicts),
        read_restarts: count(counts.read_restarts),
    }
}
