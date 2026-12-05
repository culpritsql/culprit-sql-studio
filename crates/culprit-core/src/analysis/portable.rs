//! Compose every available portable diagnosis using the same ordered check slots.

use crate::{CheckEngines, EngineAccess, ResolvedSnapshot};
use culprit_check_kit::{Check, Contributed, Contributions, Scan};
use culprit_model::{EngineRefusal, Result, Roster, SectionProvenance, SnapshotBase, finding::Finding};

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

    pub(crate) fn scan<'a>(&'a self, contributions: &'a Contributions) -> Result<Scan<'a>> {
        Scan::open(self.base(), self.source.engine(), contributions)
    }

    pub(crate) fn contributions(&self, supplied: &Contributions) -> Result<Contributions> {
        // Check the supplied input before any owner projection can replace it.
        self.scan(supplied)?;
        let mut contributions = supplied.clone();
        let owner = self.source.engine();
        let origin = scan_origin(self.source, self.base());
        let Some(projected) = crate::native_spec(owner).check_contributions(self.source, origin)? else {
            if supplied.config_cases.is_some() || supplied.automatic_plan_correction.is_some() {
                return Err(EngineRefusal::InvalidSource.into());
            }
            return Ok(contributions);
        };
        Contributed::reconcile(&mut contributions.config_cases, projected.config_cases)?;
        Contributed::reconcile(&mut contributions.automatic_plan_correction, projected.automatic_plan_correction)?;
        Ok(contributions)
    }
}

fn scan_origin(source: ResolvedSnapshot<'_>, base: &SnapshotBase) -> SectionProvenance {
    let fields = base.fields();
    SectionProvenance {
        engine: source.engine().id(),
        scan_id: Some(fields.id.clone()),
        database: fields.identity.clone(),
        taken_at: fields.taken_at.clone(),
    }
}

pub(crate) fn snapshot_evidence<'s>(
    source: ResolvedSnapshot<'s>,
    base: &SnapshotBase,
) -> checks::pressure::kit::ScanEvidence<&'s crate::SnapshotDraft> {
    checks::pressure::kit::ScanEvidence::new(scan_origin(source, base), source.wire())
}

/// Open an admitted Core snapshot and attach its owner-qualified contributions.
pub fn analyze_portable_snapshot(
    source: ResolvedSnapshot<'_>,
    contributions: Contributions,
    extra: &[&dyn Check],
) -> Result<Vec<Finding>> {
    let inputs = ScanInputs::new(source)?;
    let mut contributions = inputs.contributions(&contributions)?;
    let jobs = crate::analysis::jobs::explain_snapshot(
        source.wire(),
        EngineAccess::admitted(source.engine()),
        source.roster(),
    )?;
    crate::analysis::jobs::bind_contribution(source, jobs.as_ref(), &mut contributions)?;
    let scan = inputs.scan(&contributions)?;
    let mut bound_checks = snapshot_checks(&inputs, &scan)?;
    if let Some(check) = checks::config::kit_check(source)? {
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
    use checks::{pressure, signals, yugabyte};
    use pressure::kit::ScanEvidence;

    let snapshot = source.wire();
    let engine = source.engine();
    let access = EngineAccess::admitted(engine);
    let plans = CheckEngines::Admitted(source.roster()).plans();
    let origin = scan_origin(source, scan.base());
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
    let native = crate::native_spec(engine).bind_scan_checks(snapshot)?;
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
        &yugabyte::internal_retries::InternalRetriesDiagnosis { evidence: &retries },
    ];
    let checks = signals
        .iter()
        .copied()
        .chain(native.iter().map(|check| check.as_ref()))
        .chain(extra.iter().copied())
        .collect::<Vec<_>>();
    analyze_builtins(scan, source.roster(), &snapshot_evidence, &checks)
}

fn snapshot_checks<'a>(inputs: &'a ScanInputs<'a>, scan: &Scan<'a>) -> Result<Vec<Box<dyn Check + 'a>>> {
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
        );
        if let Some(checks) = mssql::query_store_checks(source, scan.base())? {
            result.extend(checks);
        }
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
