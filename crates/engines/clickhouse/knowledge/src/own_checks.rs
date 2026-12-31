//! The checks that only ClickHouse has, and what each reads. Their host goes through this list and names none of them.

use crate::{
    disk_space,
    evidence::{ClickHouseObservation, ClickHouseQueryResources, ClickhouseFact},
    health::{check, operational_dashboard},
    part_limit::{self, LoggedStatement},
};
use culprit_check_kit::{
    Check, SharedCheck,
    index_findings::links::CatalogLinks,
    own_checks::{
        BesideShared, CatalogRead, CheckPlace, DigestIndexes, NothingShared, OwnCheck, OwnChecks, OwnEvidence,
        OwnFacts, OwnIndexAdvice, PlanNotes,
    },
    own_dashboard::{DashboardFacts, OwnDashboard, OwnTiles},
    own_history::{ComparedScan, Comparison, CountedFinding, CounterStart, NewestStart, OwnHistory, PlanRecovery},
};
use culprit_clickhouse_portable::plan::ClickHousePlanFacts;
use culprit_model::{
    BaselineReference, DatabaseIdentity, Result, ScanReference, ServerInfo, SourceOutcome,
    catalog::IndexStat,
    finding::{DashboardSignalSlot, Finding},
    i18n::CatalogKey,
    reports::{advice::IndexCandidate, digest::PlanBaseline},
    workload::{PlanVariant, Workload},
};
use std::convert::Infallible;

pub type ClickhousePrepared<'s> = NothingShared<'s>;

/// The application's statements that the query log knows more about than how often they ran.
fn logged<'a, 's: 'a>(
    evidence: &'a dyn OwnEvidence<'s, ClickhouseFact>,
) -> impl Iterator<Item = LoggedStatement<'s>> + 'a {
    evidence.scan().application_queries().filter_map(|(position, query)| {
        let resources = evidence.measured(position)?;
        Some(LoggedStatement { id: &query.id, executions: query.executions, resources })
    })
}

impl OwnChecks for ClickhouseFact {
    type Listed = crate::ClickhouseCheck;
    type Recorded = Infallible;
    type Measured = ClickHouseQueryResources;
    type OnIndex = Infallible;
    type Planned = ClickHousePlanFacts;
    type Prepared<'s> = ClickhousePrepared<'s>;
    const CHECKS: &'static [OwnCheck<Self>] = &[
        OwnCheck {
            declaration: &check::DECLARATION,
            place: CheckPlace::After(SharedCheck::TempSpill),
            observed: Some(has_observations),
            bind: |evidence| Ok(Box::new(check::bind(evidence.origin(), observations(&evidence.facts()).collect()))),
        },
        OwnCheck {
            declaration: &disk_space::DECLARATION,
            place: CheckPlace::After(SharedCheck::TempSpill),
            observed: Some(has_observations),
            bind: |evidence| {
                let (facts, logged) = (evidence.facts(), logged(evidence));
                Ok(Box::new(disk_space::bind(evidence.origin(), observations(&facts), logged)))
            },
        },
        OwnCheck {
            declaration: &part_limit::DECLARATION,
            place: CheckPlace::After(SharedCheck::TempSpill),
            observed: Some(has_observations),
            bind: |evidence| {
                let (facts, logged) = (evidence.facts(), logged(evidence));
                Ok(Box::new(part_limit::bind(evidence.origin(), observations(&facts), logged)))
            },
        },
    ];
    const BESIDE: &'static [BesideShared<Self>] = &[];
    const PLAN_NOTES: Option<PlanNotes<Self>> = None;

    /// The scan itself reads all of them.
    fn is_about(&self, _: &ServerInfo, _: Option<&DatabaseIdentity>) -> bool {
        true
    }

    fn pinning_note(_: &OwnFacts<'_, Self>) -> Option<CatalogKey<'static>> {
        None
    }

    fn advice_covers<P, C, V, W>(_: &OwnFacts<'_, Self>, _: &Workload<P, C, V, W>) -> bool {
        false
    }

    fn settings_check<'s>(_: &dyn OwnEvidence<'s, Self>) -> Result<Option<Box<dyn Check + 's>>> {
        Ok(None)
    }
}

/// A MergeTree table has no index of the kind that Culprit advises, so there's nothing to refuse or to ask for.
impl OwnIndexAdvice for ClickhouseFact {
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

/// Each row says for which minutes it counted, so none needs a start from an earlier scan.
impl OwnHistory for ClickhouseFact {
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

impl OwnDashboard for ClickhouseFact {
    fn tiles(dashboard: &DashboardFacts<'_, Self>) -> OwnTiles {
        let worst = (dashboard.headline)(DashboardSignalSlot::ColumnarHealth);
        let points = observations(&dashboard.facts);
        let (health, replication) = operational_dashboard(points, dashboard.sources, worst, dashboard.product);
        OwnTiles { health: Some(health), replication: Some(replication), failures: None }
    }
}

fn observations<'s>(facts: &OwnFacts<'s, ClickhouseFact>) -> impl Iterator<Item = &'s ClickHouseObservation> {
    facts.observed.iter().filter_map(|fact| fact.observation())
}

fn has_observations(facts: &OwnFacts<'_, ClickhouseFact>) -> bool {
    observations(facts).next().is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_capture::failed_insert;

    #[test]
    fn native_checks_need_a_point_from_the_system_tables() {
        let captured = ClickhouseFact::Observation(Box::new(failed_insert()));
        let request = ClickhouseFact::CurrentRequestWork(Box::new(crate::evidence::request_work()));
        let observed = |facts| OwnFacts { observed: facts, recorded: None, failures: vec![] };
        for check in ClickhouseFact::CHECKS {
            let can_judge = check.observed.unwrap();
            assert!(!can_judge(&observed(vec![])));
            assert!(!can_judge(&observed(vec![&request])));
            assert!(can_judge(&observed(vec![&request, &captured])));
        }
    }
}
