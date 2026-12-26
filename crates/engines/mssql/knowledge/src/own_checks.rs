//! The checks that only SQL Server has, and what each reads. Their host goes through this list and names none of them.

use crate::{
    catalog::indexes::MssqlIndexedViewCatalog,
    damaged_pages::{self, DamagedPagesDiagnosis},
    facts::MssqlFact,
    heap_table::{self, HeapTableDiagnosis},
    last_actual_plans::{self, LastActualPlans},
    optimizer_index_check::{self, OptimizerIndexes, advisor},
    optimizer_requests::{observations::OptimizerInputs, permits_table_advice},
    pressure_checks::{
        sync_stats_refresh::{self, SyncStatsRefreshDiagnosis},
        tier_limit::{self, TierLimitDiagnosis},
    },
    query_store::compilation::CompileHistory,
    snapshot_facts::MssqlSnapshotFacts,
    workload_advice::{
        plan_regression::{self, PlanRegression},
        tuning::{self, TuningCheck},
    },
};
use culprit_check_kit::{
    Check, CheckDecl, SharedCheck,
    index_findings::links::CatalogLinks,
    own_checks::{CatalogRead, CheckPlace, OwnCheck, OwnChecks, OwnEvidence, OwnFacts, OwnIndexAdvice},
    own_dashboard::{DashboardFacts, OwnDashboard, OwnTiles},
    own_history::{Comparison, OwnHistory},
};
use culprit_model::{BaselineReference, Result, reports::advice::IndexCandidate};
use culprit_protocol::activity::{ActivityLock, RequestPoint, RequestSession};
use std::{cell::OnceCell, sync::Arc};

/// What the checks of one scan share. Nothing is read before a check asks for it.
#[derive(Default)]
pub struct MssqlPrepared<'s> {
    optimizer: OnceCell<Result<Arc<OptimizerInputs<'s>>>>,
}

type Fact<Session, Lock, Source, Row> = MssqlFact<RequestPoint<Session, Lock>, Source, Row>;

impl<Session, Lock, Source, Row> OwnChecks for Fact<Session, Lock, Source, Row>
where
    Session: RequestSession + 'static,
    Lock: ActivityLock + 'static,
    Source: 'static,
    Row: 'static,
{
    type Listed = crate::MssqlCheck;
    type Recorded = MssqlSnapshotFacts;
    type Measured = CompileHistory;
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
            bind: |evidence| Ok(Box::new(PlanRegression::bind(evidence.scan().base()))),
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
            declaration: &last_actual_plans::DECLARATION,
            place: CheckPlace::After(SharedCheck::ReplicaLag),
            observed: None,
            bind: |_| Ok(Box::new(LastActualPlans)),
        },
    ];

    fn settings_check<'s>(_: &dyn OwnEvidence<'s, Self>) -> Result<Option<Box<dyn Check + 's>>> {
        Ok(Some(Box::new(crate::config_check::MssqlConfigDiagnosis)))
    }

    /// The plan cache still stands beside `query-family` in the host's own list.
    fn beside<'s>(
        _: SharedCheck,
        _: &'static CheckDecl,
        _: &dyn OwnEvidence<'s, Self>,
    ) -> Result<Option<Box<dyn Check + 's>>> {
        Ok(None)
    }
}

impl<Session, Lock, Source, Row> OwnIndexAdvice for Fact<Session, Lock, Source, Row>
where
    Session: RequestSession + 'static,
    Lock: ActivityLock + 'static,
    Source: 'static,
    Row: 'static,
{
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
}

/// What SQL Server compares with an earlier scan is in the facts that a scan holds once, and already has its start.
impl<Session, Lock, Source, Row> OwnHistory for Fact<Session, Lock, Source, Row>
where
    Session: RequestSession + 'static,
    Lock: ActivityLock + 'static,
    Source: 'static,
    Row: 'static,
{
    fn comparison(&self) -> Option<Comparison<Self>> {
        None
    }

    fn baselines(facts: &OwnFacts<'_, Self>) -> Vec<BaselineReference> {
        facts.recorded.map(MssqlSnapshotFacts::baseline_references).unwrap_or_default()
    }
}

impl<Session, Lock, Source, Row> OwnDashboard for Fact<Session, Lock, Source, Row>
where
    Session: RequestSession + 'static,
    Lock: ActivityLock + 'static,
    Source: 'static,
    Row: 'static,
{
    fn tiles(_: &DashboardFacts<'_, Self>) -> OwnTiles {
        OwnTiles::default()
    }
}

/// Both optimizer checks and the advisor read the same requests, plans and catalog.
fn optimizer<'s, Session, Lock, Source, Row>(
    evidence: &dyn OwnEvidence<'s, Fact<Session, Lock, Source, Row>>,
) -> Result<Arc<OptimizerInputs<'s>>>
where
    Session: RequestSession + 'static,
    Lock: ActivityLock + 'static,
    Source: 'static,
    Row: 'static,
{
    let bind = || {
        let facts = evidence.facts();
        let tuning = facts.recorded.and_then(|recorded| recorded.tuning.as_ref());
        OptimizerInputs::bind(evidence.catalog()?, evidence.origin(), indexed_views(&facts), tuning, || {
            evidence.plans()
        })
    };
    evidence.prepared().optimizer.get_or_init(bind).clone()
}

fn indexed_views<'s, Session, Lock, Source, Row>(
    facts: &OwnFacts<'s, Fact<Session, Lock, Source, Row>>,
) -> Option<&'s MssqlIndexedViewCatalog>
where
    Session: RequestSession + 'static,
    Lock: ActivityLock + 'static,
    Source: 'static,
    Row: 'static,
{
    facts.observed.iter().find_map(|fact| if let MssqlFact::IndexedViews(views) = fact { Some(&**views) } else { None })
}
