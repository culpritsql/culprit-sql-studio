//! The checks that only PostgreSQL has, and what each reads. Their host goes through this list and names none of them.

use crate::{
    checkpoint_pressure::{self, CheckpointPressureDiagnosis},
    checks::config::PostgresConfigDiagnosis,
    dead_rows::{self, DeadRowsDiagnosis},
    facts::PostgresFact,
    family::{self, invalid_index::beside_unused},
    hot_updates::{self, HotUpdatesDiagnosis},
    jit_overhead::{self, JitOverheadDiagnosis},
    maintenance::FreezeAge,
    multixact::{self, AgeReading, MultixactAgeDiagnosis},
    retention::RetentionSnapshot,
    settings::cohort::{PostgresConfigurationAdvice, PostgresSettingsRead},
    table_bloat::{self, TableBloatDiagnosis},
    worker_shortfall::{self, ParallelWorkerShortfallDiagnosis},
    xid_age::{self, XidAgeDiagnosis},
};
use culprit_check_kit::{
    Check, Contributed, SharedCheck,
    index_findings::links::CatalogLinks,
    own_checks::{
        BesideShared, CatalogRead, CheckPlace, DigestIndexes, NothingShared, OwnCheck, OwnChecks, OwnEvidence,
        OwnFacts, OwnIndexAdvice, PlanNotes,
    },
    own_dashboard::{DashboardFacts, OwnDashboard, OwnTiles},
    own_history::{ComparedScan, Comparison, CountedFinding, CounterStart, NewestStart, OwnHistory, PlanRecovery},
};
use culprit_model::{
    BaselineReference, DatabaseIdentity, Result, ScanReference, ServerInfo, SourceOutcome,
    catalog::IndexStat,
    finding::Finding,
    i18n::CatalogKey,
    reports::{advice::IndexCandidate, digest::PlanBaseline},
    resources::OpenTransaction,
    workload::{PlanVariant, Workload},
};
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
    type OnIndex = Infallible;
    type Planned = Infallible;
    type Prepared<'s> = PostgresPrepared<'s>;
    const CHECKS: &'static [OwnCheck<Self>] = &[
        OwnCheck {
            declaration: &worker_shortfall::DECLARATION,
            place: CheckPlace::After(SharedCheck::ParameterSensitive),
            observed: None,
            bind: |_| Ok(Box::new(ParallelWorkerShortfallDiagnosis)),
        },
        OwnCheck {
            declaration: &dead_rows::DECLARATION,
            place: CheckPlace::Before(SharedCheck::Config),
            observed: None,
            bind: |evidence| {
                let settings = Contributed::new(evidence.origin(), settings_advice(evidence));
                Ok(Box::new(DeadRowsDiagnosis::bind(cleanup_holders(evidence)).with_configuration(Some(settings))))
            },
        },
        OwnCheck {
            declaration: &xid_age::DECLARATION,
            place: CheckPlace::Before(SharedCheck::Config),
            observed: None,
            bind: |evidence| Ok(Box::new(XidAgeDiagnosis::bind(cleanup_holders(evidence)))),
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
            declaration: &checkpoint_pressure::DECLARATION,
            place: CheckPlace::After(SharedCheck::NetworkWait),
            observed: None,
            bind: |_| Ok(Box::new(CheckpointPressureDiagnosis)),
        },
        OwnCheck {
            declaration: &jit_overhead::DECLARATION,
            place: CheckPlace::After(SharedCheck::PlanningTime),
            observed: None,
            bind: |_| Ok(Box::new(JitOverheadDiagnosis)),
        },
        OwnCheck {
            declaration: &hot_updates::DECLARATION,
            place: CheckPlace::Before(SharedCheck::LargeRows),
            observed: None,
            bind: |_| Ok(Box::new(HotUpdatesDiagnosis)),
        },
        OwnCheck {
            declaration: &table_bloat::DECLARATION,
            place: CheckPlace::Before(SharedCheck::LargeRows),
            observed: None,
            bind: |evidence| {
                let ending = family::partition_bound::BOUNDS.expiring(evidence.scan().base());
                Ok(Box::new(TableBloatDiagnosis::bind(Contributed::new(evidence.origin(), ending))))
            },
        },
    ];
    const BESIDE: &'static [BesideShared<Self>] =
        &[BesideShared { check: SharedCheck::UnusedIndex, bind: beside_unused }];
    const PLAN_NOTES: Option<PlanNotes<Self>> = None;

    /// The scan itself reads all of them. The read of the settings also names its target, and the advice says so when
    /// that is another database.
    fn is_about(&self, _: &ServerInfo, _: Option<&DatabaseIdentity>) -> bool {
        true
    }

    fn pinning_note(_: &OwnFacts<'_, Self>) -> Option<CatalogKey<'static>> {
        None
    }

    fn advice_covers<P, C, V, W>(_: &OwnFacts<'_, Self>, _: &Workload<P, C, V, W>) -> bool {
        false
    }

    fn settings_check<'s>(evidence: &dyn OwnEvidence<'s, Self>) -> Result<Option<Box<dyn Check + 's>>> {
        let advice = settings_advice(evidence);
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

    fn digest_indexes<'a, Facts: 'a>(
        _: &OwnFacts<'_, Self>,
        _: &[IndexStat],
        _: impl Iterator<Item = &'a Finding<Facts>> + Clone,
    ) -> DigestIndexes {
        DigestIndexes::default()
    }
}

/// None of PostgreSQL's own facts takes its start from an earlier scan.
impl<Row, Focus, Actor, Original, Conflicts, Replay> OwnHistory
    for PostgresFact<Row, Focus, Actor, Original, Conflicts, Replay>
where
    Self: 'static,
{
    type Compared<'s> = NothingShared<'s>;
    const COUNTERS: &'static [CounterStart<Self>] = &[];
    const NEWEST: &'static [NewestStart<Self>] = &[];

    fn comparison(&self) -> Option<Comparison<Self>> {
        None
    }

    fn baselines(_: &OwnFacts<'_, Self>) -> Vec<BaselineReference> {
        Vec::new()
    }

    fn event_count(_: CountedFinding<'_>) -> Option<f64> {
        None
    }

    fn events_since(
        _: &Self::Recorded,
        _: &ComparedScan<'_, Self>,
        _: CountedFinding<'_>,
        _: CountedFinding<'_>,
        _: &ScanReference,
    ) -> Option<f64> {
        None
    }

    fn plan_recovery<P, C, R, W>(
        _: &PlanBaseline,
        _: Option<&Workload<P, C, PlanVariant<R>, W>>,
        _: &[SourceOutcome],
    ) -> PlanRecovery {
        PlanRecovery::Unsupported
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

fn settings_advice<'s, Row, Focus, Actor, Original, Conflicts, Replay>(
    evidence: &dyn OwnEvidence<'s, PostgresFact<Row, Focus, Actor, Original, Conflicts, Replay>>,
) -> PostgresConfigurationAdvice
where
    PostgresFact<Row, Focus, Actor, Original, Conflicts, Replay>: 'static,
{
    let database = evidence.scan().base().fields().identity.as_ref();
    PostgresSettingsRead::advice(evidence.facts().only(PostgresFact::settings_read), database)
}

/// The transactions and slots that keep this database's dead rows from being cleaned up.
fn cleanup_holders<'s, Row, Focus, Actor, Original, Conflicts, Replay>(
    evidence: &dyn OwnEvidence<'s, PostgresFact<Row, Focus, Actor, Original, Conflicts, Replay>>,
) -> Contributed<Vec<OpenTransaction>>
where
    PostgresFact<Row, Focus, Actor, Original, Conflicts, Replay>: 'static,
{
    let retention = evidence.facts().only(PostgresFact::retention);
    Contributed::new(evidence.origin(), retention.map(RetentionSnapshot::data_cleanup_holders).unwrap_or_default())
}

fn freeze_ages<'s, Row, Focus, Actor, Original, Conflicts, Replay>(
    facts: &OwnFacts<'s, PostgresFact<Row, Focus, Actor, Original, Conflicts, Replay>>,
) -> impl Iterator<Item = &'s FreezeAge>
where
    PostgresFact<Row, Focus, Actor, Original, Conflicts, Replay>: 'static,
{
    facts.observed.iter().filter_map(|fact| fact.multixact_age())
}
