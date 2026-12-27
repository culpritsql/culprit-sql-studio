//! The checks that only SQL Server has, and what each reads. Their host goes through this list and names none of them.

use crate::{
    catalog::{
        index_operations::contention::{IndexContention, history::IndexPopulation, workload::IndexWorkload},
        indexes::MssqlIndexedViewCatalog,
        projection::MssqlIndexExt,
    },
    damaged_pages::{self, DamagedPagesDiagnosis},
    facts::{
        MssqlFact,
        snapshot::{FactIn, OwnRow},
    },
    heap_table::{self, HeapTableDiagnosis},
    hot_rows::{self, ContentionRead, HotRowsDiagnosis},
    last_actual_plans::{self, LastActualPlans},
    lock_escalations::{self, EscalationRead, LockEscalationsDiagnosis},
    memory_grant::{self, MemoryGrantDiagnosis},
    memory_queue::{self, MemoryQueueDiagnosis, QueuePoint},
    optimizer_index_check::{self, OptimizerIndexes, advisor},
    optimizer_requests::{observations::OptimizerInputs, permits_table_advice},
    plan_cache::{PlanCacheCheck, runtime::read::StatementSource},
    plan_warnings,
    pressure_checks::{
        allocation::AllocationReading,
        compilation_policy::{self, CompilationPolicyDiagnosis},
        compilation_queue::{self, CompilationQueueDiagnosis},
        compilations,
        compile_pressure::{self, CompilePressureDiagnosis},
        log_reuse::{self, LogReuseDiagnosis},
        page_latch::{self, PageLatchDiagnosis, PageLatchReading},
        storage_capacity::{self, StorageCapacityDiagnosis},
        sync_stats_refresh::{self, SyncStatsRefreshDiagnosis},
        tier_limit::{self, TierLimitDiagnosis},
    },
    query_spills::{self, QuerySpillsDiagnosis},
    query_store::compilation::CompileHistory,
    read_sources::activity::STATEMENT_GRANTS,
    resources::space::allocations::AllocationEvidence,
    snapshot_facts::MssqlSnapshotFacts,
    workload_advice::{
        plan_regression::{self, PlanRegression},
        tuning::{self, TuningCheck},
    },
};
use culprit_check_kit::{
    Check, Contributed, SharedCheck,
    index_findings::links::CatalogLinks,
    own_checks::{
        BesideShared, CatalogRead, CheckPlace, DigestIndexes, OwnCheck, OwnChecks, OwnEvidence, OwnFacts,
        OwnIndexAdvice, PlanNotes,
    },
    own_dashboard::{DashboardFacts, OwnDashboard, OwnTiles},
};
use culprit_model::{
    DatabaseIdentity, Result, ServerInfo,
    catalog::{ForeignKey, IndexStat},
    catalog_key,
    engine_access::EngineAccess,
    finding::Finding,
    i18n::CatalogKey,
    reports::advice::IndexCandidate,
    workload::Workload,
};
use culprit_mssql_portable::plan::MssqlPlanFacts;
use culprit_protocol::source_observation::CollectionSource;
use std::{cell::OnceCell, sync::Arc};

/// The one read of its kind that the scan has.
macro_rules! only {
    ($evidence:ident, $kind:ident) => {
        $evidence.facts().only(|fact| if let MssqlFact::$kind(read) = fact { Some(&**read) } else { None })
    };
}

/// What the checks of one scan share. Nothing is read before a check asks for it.
#[derive(Default)]
pub struct MssqlPrepared<'s> {
    optimizer: OnceCell<Result<Arc<OptimizerInputs<'s>>>>,
    index_work: OnceCell<Result<(IndexPopulation<'s>, IndexWorkload<'s>)>>,
    compilations: OnceCell<Result<(CompilationQueueDiagnosis<'s>, CompilationPolicyDiagnosis<'s>)>>,
}

impl<Row: OwnRow<Source: StatementSource> + 'static> OwnChecks for FactIn<Row> {
    type Listed = crate::MssqlCheck;
    type Recorded = MssqlSnapshotFacts;
    type Measured = CompileHistory;
    type OnIndex = MssqlIndexExt;
    type Planned = MssqlPlanFacts;
    type Prepared<'s> = MssqlPrepared<'s>;
    const CHECKS: &'static [OwnCheck<Self>] = &[
        OwnCheck {
            declaration: &optimizer_index_check::DECLARATION,
            place: CheckPlace::First,
            observed: None,
            bind: |evidence| {
                Ok(Box::new(OptimizerIndexes::bind(optimizer(evidence)?, evidence.server(), evidence.policies())))
            },
        },
        OwnCheck {
            declaration: &tuning::DECLARATION,
            place: CheckPlace::After(SharedCheck::ScanHeavy),
            observed: Some(|facts| facts.recorded.is_some_and(|recorded| recorded.tuning.is_some())),
            bind: |evidence| Ok(Box::new(TuningCheck::bind(optimizer(evidence)?)) as Box<dyn Check>),
        },
        OwnCheck {
            declaration: &plan_regression::DECLARATION,
            place: CheckPlace::Before(SharedCheck::Regression),
            observed: None,
            bind: |evidence| {
                let correcting = corrects_plans(&evidence.facts());
                Ok(Box::new(PlanRegression::bind(evidence.scan().base(), correcting)))
            },
        },
        OwnCheck {
            declaration: &heap_table::DECLARATION,
            place: CheckPlace::After(SharedCheck::StaleStatistics),
            observed: None,
            bind: |evidence| Ok(Box::new(HeapTableDiagnosis::bind(evidence.origin()))),
        },
        OwnCheck {
            declaration: &damaged_pages::DECLARATION,
            place: CheckPlace::After(SharedCheck::IntegrityCheckOverdue),
            observed: Some(|facts| facts.recorded.is_some_and(|recorded| recorded.suspect_pages.is_some())),
            bind: |evidence| {
                let read = evidence.facts().recorded.and_then(|recorded| recorded.suspect_pages.as_ref());
                Ok(Box::new(DamagedPagesDiagnosis::bind(evidence.origin(), read)))
            },
        },
        OwnCheck {
            declaration: &memory_grant::DECLARATION,
            place: CheckPlace::Before(SharedCheck::WorkerPressure),
            observed: None,
            bind: |evidence| {
                let reads = evidence.facts().observed.into_iter().filter_map(|fact| match fact {
                    MssqlFact::StatementGrants(read) => Some(&**read),
                    _ => None,
                });
                let outcome = evidence.scan().base().source_outcome(STATEMENT_GRANTS.id).map(|outcome| outcome.state);
                Ok(Box::new(MemoryGrantDiagnosis::bind(evidence.origin(), reads, outcome)))
            },
        },
        OwnCheck {
            declaration: &query_spills::DECLARATION,
            place: CheckPlace::Before(SharedCheck::WorkerPressure),
            observed: None,
            bind: |evidence| {
                Ok(Box::new(QuerySpillsDiagnosis::bind(evidence.origin(), only!(evidence, CachedRuntime))))
            },
        },
        OwnCheck {
            declaration: &memory_queue::DECLARATION,
            place: CheckPlace::Before(SharedCheck::WorkerPressure),
            observed: None,
            bind: |evidence| {
                let sources = &evidence.scan().base().fields().sources;
                let access = EngineAccess::admitted(evidence.scan().engine());
                let point =
                    only!(evidence, RequestMemory).and_then(|read| QueuePoint::from_recorded(read, sources, access));
                Ok(Box::new(MemoryQueueDiagnosis::bind(Contributed::new(evidence.origin(), point))))
            },
        },
        OwnCheck {
            declaration: &compile_pressure::DECLARATION,
            place: CheckPlace::Before(SharedCheck::WorkerPressure),
            observed: None,
            bind: |_| Ok(Box::new(CompilePressureDiagnosis)),
        },
        OwnCheck {
            declaration: &compilation_queue::DECLARATION,
            place: CheckPlace::Before(SharedCheck::WorkerPressure),
            observed: None,
            bind: |evidence| Ok(Box::new(compilations(evidence)?.0.clone())),
        },
        OwnCheck {
            declaration: &compilation_policy::DECLARATION,
            place: CheckPlace::Before(SharedCheck::WorkerPressure),
            observed: None,
            bind: |evidence| Ok(Box::new(compilations(evidence)?.1.clone())),
        },
        OwnCheck {
            declaration: &sync_stats_refresh::DECLARATION,
            place: CheckPlace::Before(SharedCheck::WorkerPressure),
            observed: None,
            bind: |evidence| Ok(Box::new(SyncStatsRefreshDiagnosis::bind(evidence.origin()))),
        },
        OwnCheck {
            declaration: &tier_limit::DECLARATION,
            place: CheckPlace::After(SharedCheck::NetworkWait),
            observed: None,
            bind: |_| Ok(Box::new(TierLimitDiagnosis)),
        },
        OwnCheck {
            declaration: &storage_capacity::DECLARATION,
            place: CheckPlace::Before(SharedCheck::SequenceCapacity),
            observed: None,
            bind: |evidence| Ok(Box::new(StorageCapacityDiagnosis::bind(allocations(evidence)))),
        },
        OwnCheck {
            declaration: &log_reuse::DECLARATION,
            place: CheckPlace::Before(SharedCheck::SequenceCapacity),
            observed: None,
            bind: |evidence| Ok(Box::new(LogReuseDiagnosis::bind(allocations(evidence)))),
        },
        OwnCheck {
            declaration: &hot_rows::DECLARATION,
            place: CheckPlace::After(SharedCheck::BigResult),
            observed: None,
            bind: |evidence| {
                let (counters, workload) = index_work(evidence)?;
                let before = evidence.facts().recorded.and_then(|recorded| recorded.contention_before.as_ref());
                let read = ContentionRead::observe(counters, before, window_minutes(evidence), workload);
                Ok(Box::new(HotRowsDiagnosis::bind(Contributed::new(evidence.origin(), read))))
            },
        },
        OwnCheck {
            declaration: &lock_escalations::DECLARATION,
            place: CheckPlace::After(SharedCheck::BigResult),
            observed: None,
            bind: |evidence| {
                let (counters, workload) = index_work(evidence)?;
                let before = evidence.facts().recorded.and_then(|recorded| recorded.escalations_before.as_ref());
                let catalog = evidence.catalog()?;
                let indexed = |key: &ForeignKey| catalog.serves_foreign_key(key);
                let read = EscalationRead::observe(counters, before, window_minutes(evidence), workload, indexed);
                Ok(Box::new(LockEscalationsDiagnosis::bind(Contributed::new(evidence.origin(), read))))
            },
        },
        OwnCheck {
            declaration: &page_latch::DECLARATION,
            place: CheckPlace::After(SharedCheck::BigResult),
            observed: None,
            bind: |evidence| {
                let taken_at = evidence.scan().base().fields().taken_at.as_str();
                let measured = contentions(evidence).enumerate();
                let readings = measured.filter_map(|(position, (_, counters))| {
                    Some((position, PageLatchReading::from_contention(counters?, taken_at)))
                });
                Ok(Box::new(PageLatchDiagnosis::bind(Contributed::new(evidence.origin(), readings.collect()))))
            },
        },
        OwnCheck {
            declaration: &last_actual_plans::DECLARATION,
            place: CheckPlace::After(SharedCheck::ReplicaLag),
            observed: None,
            bind: |_| Ok(Box::new(LastActualPlans)),
        },
    ];
    const BESIDE: &'static [BesideShared<Self>] = &[BesideShared {
        check: SharedCheck::QueryFamily,
        bind: |shared, evidence| {
            let cache = evidence.facts().recorded.and_then(|recorded| recorded.plan_cache.as_ref());
            let bound = cache.map(|cache| PlanCacheCheck::bind(Contributed::new(evidence.origin(), cache), shared));
            Ok(bound.map(|check| Box::new(check) as Box<dyn Check>))
        },
    }];
    const PLAN_NOTES: Option<PlanNotes<Self>> = Some(PlanNotes {
        statistics: |plan| plan.statistics.iter().map(|used| (&used.relation, &used.name)).collect(),
        warnings: plan_warnings::read,
    });

    fn is_about(&self, server: &ServerInfo, scanned: Option<&DatabaseIdentity>) -> bool {
        match self {
            Self::CachedRuntime(read) => read.unknown_database(server, scanned).is_some(),
            Self::StatementGrants(read) => {
                let (target, _) = read.description.target_partition();
                target.compare_with_scan(server, scanned).unknown_unless_refused().is_some()
            }
            Self::RequestMemory(read) => read.context.target.compare_with_scan(server, scanned).allows_comparison(),
            Self::QueryCompilation(read) => read.fits_database(&server.database_read(scanned)),
            // The scan itself reads all the others.
            _ => true,
        }
    }

    fn pinning_note(facts: &OwnFacts<'_, Self>) -> Option<CatalogKey<'static>> {
        corrects_plans(facts).then_some(catalog_key!("check.tuning_advice.hand_forcing_note"))
    }

    fn advice_covers<P, C, V, W>(facts: &OwnFacts<'_, Self>, workload: &Workload<P, C, V, W>) -> bool {
        facts.recorded.and_then(|recorded| recorded.tuning.as_ref()).is_some_and(|tuning| tuning.covers(workload))
    }

    fn settings_check<'s>(_: &dyn OwnEvidence<'s, Self>) -> Result<Option<Box<dyn Check + 's>>> {
        Ok(Some(Box::new(crate::config_check::MssqlConfigDiagnosis)))
    }
}

impl<Row: OwnRow<Source: StatementSource> + 'static> OwnIndexAdvice for FactIn<Row> {
    fn permits_index_on(facts: &OwnFacts<'_, Self>, catalog: CatalogRead<'_>, schema: &str, table: &str) -> bool {
        permits_table_advice(catalog.sources, indexed_views(facts), catalog.tables, schema, table)
    }

    fn requested_indexes(
        evidence: &dyn OwnEvidence<'_, Self>,
        findings: &CatalogLinks<'_>,
    ) -> Result<Vec<IndexCandidate>> {
        let tuning = evidence.facts().recorded.and_then(|recorded| recorded.tuning.as_ref());
        let inputs = optimizer(evidence)?;
        Ok(advisor::candidates(&inputs, evidence.server(), evidence.policies(), tuning, findings))
    }

    fn digest_indexes<'a, Facts: 'a>(
        facts: &OwnFacts<'_, Self>,
        indexes: &[IndexStat],
        findings: impl Iterator<Item = &'a Finding<Facts>> + Clone,
    ) -> DigestIndexes {
        let tuning = facts.recorded.and_then(|recorded| recorded.tuning.as_ref());
        tuning.map(|tuning| tuning.digest_indexes(indexes, findings)).unwrap_or_default()
    }
}

impl<Row: OwnRow<Source: StatementSource> + 'static> OwnDashboard for FactIn<Row> {
    fn tiles(_: &DashboardFacts<'_, Self>) -> OwnTiles {
        OwnTiles::default()
    }
}

/// Whether SQL Server itself goes back to the last good plan of a query. Without a clear answer it doesn't.
fn corrects_plans<Row: OwnRow<Source: StatementSource> + 'static>(facts: &OwnFacts<'_, FactIn<Row>>) -> bool {
    let tuning = facts.recorded.and_then(|recorded| recorded.tuning.as_ref());
    tuning.and_then(|tuning| tuning.automatic_plan_correction()) == Some(true)
}

/// Both optimizer checks and the advisor read the same requests, plans and catalog.
fn optimizer<'s, Row: OwnRow<Source: StatementSource> + 'static>(
    evidence: &dyn OwnEvidence<'s, FactIn<Row>>,
) -> Result<Arc<OptimizerInputs<'s>>> {
    let bind = || {
        let facts = evidence.facts();
        let tuning = facts.recorded.and_then(|recorded| recorded.tuning.as_ref());
        OptimizerInputs::bind(evidence.catalog()?, evidence.origin(), indexed_views(&facts), tuning, || {
            evidence.plans()
        })
    };
    evidence.prepared().optimizer.get_or_init(bind).clone()
}

fn indexed_views<'s, Row: OwnRow<Source: StatementSource> + 'static>(
    facts: &OwnFacts<'s, FactIn<Row>>,
) -> Option<&'s MssqlIndexedViewCatalog> {
    facts.observed.iter().find_map(|fact| if let MssqlFact::IndexedViews(views) = fact { Some(&**views) } else { None })
}

/// How long the scan's statements were watched. Unknown for a scan that didn't record what it was asked for.
fn window_minutes<Row: OwnRow<Source: StatementSource> + 'static>(
    evidence: &dyn OwnEvidence<'_, FactIn<Row>>,
) -> Option<u32> {
    evidence.scan().base().fields().scan_request.as_ref().map(|request| request.window_minutes)
}

/// Every index of the scan with the waits that SQL Server counted on it.
fn contentions<'e, 's: 'e, Row: OwnRow<Source: StatementSource> + 'static>(
    evidence: &'e dyn OwnEvidence<'s, FactIn<Row>>,
) -> impl Iterator<Item = (&'s IndexStat, Option<&'s IndexContention>)> + 'e {
    let indexes = evidence.scan().base().fields().indexes.iter().enumerate();
    indexes.map(|(position, index)| (index, evidence.on_index(position).and_then(|own| own.contention.as_ref())))
}

/// The checks of waits and of escalations read the same counters and the same statements.
fn index_work<'e, 's, Row: OwnRow<Source: StatementSource> + 'static>(
    evidence: &'e dyn OwnEvidence<'s, FactIn<Row>>,
) -> Result<&'e (IndexPopulation<'s>, IndexWorkload<'s>)> {
    let bind = || {
        let base = evidence.scan().base();
        let counters = IndexPopulation::from_scan(base.into(), contentions(evidence));
        Ok((counters, IndexWorkload::new(base, evidence.app_statements()?)))
    };
    evidence.prepared().index_work.get_or_init(bind).as_ref().map_err(Clone::clone)
}

/// Both checks of compilations read the same saved statements.
fn compilations<'e, 's, Row: OwnRow<Source: StatementSource> + 'static>(
    evidence: &'e dyn OwnEvidence<'s, FactIn<Row>>,
) -> Result<&'e (CompilationQueueDiagnosis<'s>, CompilationPolicyDiagnosis<'s>)> {
    let bind = || {
        let (read, statements) = (only!(evidence, QueryCompilation), evidence.app_statements()?);
        Ok(compilations::bind(evidence.origin(), read, evidence.scan(), &statements))
    };
    evidence.prepared().compilations.get_or_init(bind).as_ref().map_err(Clone::clone)
}

/// How full each file is: by its own exact counts where they were read, and otherwise by the shared chart.
fn allocations<Row: OwnRow<Source: StatementSource> + 'static>(
    evidence: &dyn OwnEvidence<'_, FactIn<Row>>,
) -> Contributed<Vec<AllocationReading>> {
    let spaces = AllocationEvidence::from_read(only!(evidence, Storage), evidence.spaces()).unwrap_or_default();
    Contributed::new(evidence.origin(), spaces.into_iter().map(AllocationEvidence::reading).collect())
}
