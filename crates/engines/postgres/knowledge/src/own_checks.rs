//! The checks that only PostgreSQL has, and what each reads. Their host goes through this list and names none of them.

use crate::{
    checks::config::PostgresConfigDiagnosis,
    facts::PostgresFact,
    hot_updates::{self, HotUpdatesDiagnosis},
    jit_overhead::{self, JitOverheadDiagnosis},
    maintenance::FreezeAge,
    multixact::{self, AgeReading, MultixactAgeDiagnosis},
    settings::cohort::PostgresSettingsRead,
    worker_shortfall::{self, ParallelWorkerShortfallDiagnosis},
};
use culprit_check_kit::{
    Check, Contributed, SharedCheck,
    index_findings::links::CatalogLinks,
    own_checks::{CatalogRead, CheckPlace, NothingShared, OwnCheck, OwnChecks, OwnEvidence, OwnFacts, OwnIndexAdvice},
    own_dashboard::{DashboardFacts, OwnDashboard, OwnTiles},
    own_history::{Comparison, OwnHistory},
};
use culprit_model::{BaselineReference, Result, reports::advice::IndexCandidate};
use std::convert::Infallible;

pub type PostgresPrepared<'s> = NothingShared<'s>;

impl<Row, Focus, Actor, Original, Conflicts, Replay> OwnChecks
    for PostgresFact<Row, Focus, Actor, Original, Conflicts, Replay>
where
    Self: 'static,
{
    type Listed = crate::PostgresCheck;
    type Recorded = Infallible;
    type Measured = Infallible;
    type Prepared<'s> = PostgresPrepared<'s>;
    const CHECKS: &'static [OwnCheck<Self>] = &[
        OwnCheck {
            declaration: &worker_shortfall::DECLARATION,
            place: CheckPlace::After(SharedCheck::ParameterSensitive),
            observed: None,
            bind: |_| Ok(Box::new(ParallelWorkerShortfallDiagnosis)),
        },
        OwnCheck {
            declaration: &multixact::DECLARATION,
            place: CheckPlace::Before(SharedCheck::Config),
            observed: Some(|facts| multixact::every_limit_is_known(freeze_ages(facts))),
            bind: |evidence| {
                let ages = freeze_ages(&evidence.facts()).map(AgeReading::from).collect();
                Ok(Box::new(MultixactAgeDiagnosis::bind(Contributed::new(evidence.origin(), ages))))
            },
        },
        OwnCheck {
            declaration: &jit_overhead::DECLARATION,
            place: CheckPlace::After(SharedCheck::PlanningTime),
            observed: None,
            bind: |_| Ok(Box::new(JitOverheadDiagnosis)),
        },
        OwnCheck {
            declaration: &hot_updates::DECLARATION,
            place: CheckPlace::Before(SharedCheck::TableBloat),
            observed: None,
            bind: |_| Ok(Box::new(HotUpdatesDiagnosis)),
        },
    ];

    fn settings_check<'s>(evidence: &dyn OwnEvidence<'s, Self>) -> Result<Option<Box<dyn Check + 's>>> {
        let database = evidence.scan().base().fields().identity.as_ref();
        let advice = PostgresSettingsRead::advice(evidence.facts().only(Self::settings_read), database);
        Ok(Some(Box::new(PostgresConfigDiagnosis::bind(Contributed::new(evidence.origin(), Some(advice))))))
    }
}

/// A scan records neither that the optimizer asks for an index nor that a table can't have one.
impl<Row, Focus, Actor, Original, Conflicts, Replay> OwnIndexAdvice
    for PostgresFact<Row, Focus, Actor, Original, Conflicts, Replay>
where
    Self: 'static,
{
    fn permits_index_on(_: &OwnFacts<'_, Self>, _: CatalogRead<'_>, _: &str, _: &str) -> bool {
        true
    }

    fn requested_indexes(_: &dyn OwnEvidence<'_, Self>, _: &CatalogLinks<'_>) -> Result<Vec<IndexCandidate>> {
        Ok(Vec::new())
    }
}

/// None of PostgreSQL's own facts takes its start from an earlier scan.
impl<Row, Focus, Actor, Original, Conflicts, Replay> OwnHistory
    for PostgresFact<Row, Focus, Actor, Original, Conflicts, Replay>
where
    Self: 'static,
{
    fn comparison(&self) -> Option<Comparison<Self>> {
        None
    }

    fn baselines(_: &OwnFacts<'_, Self>) -> Vec<BaselineReference> {
        Vec::new()
    }
}

impl<Row, Focus, Actor, Original, Conflicts, Replay> OwnDashboard
    for PostgresFact<Row, Focus, Actor, Original, Conflicts, Replay>
where
    Self: 'static,
{
    fn tiles(_: &DashboardFacts<'_, Self>) -> OwnTiles {
        OwnTiles::default()
    }
}

fn freeze_ages<'s, Row, Focus, Actor, Original, Conflicts, Replay>(
    facts: &OwnFacts<'s, PostgresFact<Row, Focus, Actor, Original, Conflicts, Replay>>,
) -> impl Iterator<Item = &'s FreezeAge>
where
    PostgresFact<Row, Focus, Actor, Original, Conflicts, Replay>: 'static,
{
    facts.observed.iter().filter_map(|fact| fact.multixact_age())
}
