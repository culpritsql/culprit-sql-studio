//! The checks that only SQLite has, and what each reads. Their host goes through this list and names none of them.

use crate::{
    checks::{bind_config, diagnoses},
    evidence::SqliteFact,
    file::SqliteFileHealth,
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
use culprit_model::{
    BaselinePurpose, BaselineReference, DatabaseIdentity, Result, ScanReference, ServerInfo, SourceOutcome,
    catalog::IndexStat,
    finding::Finding,
    i18n::CatalogKey,
    reports::{advice::IndexCandidate, digest::PlanBaseline},
    workload::{PlanVariant, Workload},
};
use std::convert::Infallible;

pub type SqlitePrepared<'s> = NothingShared<'s>;

impl OwnChecks for SqliteFact {
    type Listed = crate::SqliteCheck;
    type Recorded = Infallible;
    type Measured = Infallible;
    type OnIndex = Infallible;
    type Planned = Infallible;
    type Prepared<'s> = SqlitePrepared<'s>;
    const CHECKS: &'static [OwnCheck<Self>] = &[
        OwnCheck {
            declaration: &diagnoses::LOG_ERRORS,
            place: CheckPlace::After(SharedCheck::QueryFamily),
            observed: Some(|facts| !facts.failures.is_empty()),
            bind: |evidence| Ok(Box::new(diagnoses::bind_logged_errors(evidence.origin(), evidence.facts().failures))),
        },
        OwnCheck {
            declaration: &diagnoses::WAL,
            place: CheckPlace::After(SharedCheck::OperationalErrors),
            observed: Some(|facts| file_health(facts).is_some_and(|health| health.wal_bytes.is_some())),
            bind: |evidence| Ok(Box::new(diagnoses::bind_wal(evidence.origin(), file_health(&evidence.facts())))),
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

    fn settings_check<'s>(evidence: &dyn OwnEvidence<'s, Self>) -> Result<Option<Box<dyn Check + 's>>> {
        let broken = evidence.facts().only(SqliteFact::broken_foreign_keys);
        Ok(Some(Box::new(bind_config(evidence.origin(), broken))))
    }
}

/// No optimizer of SQLite asks for an index, and none of its tables refuses one.
impl OwnIndexAdvice for SqliteFact {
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

impl OwnHistory for SqliteFact {
    type Compared<'s> = NothingShared<'s>;
    const COUNTERS: &'static [CounterStart<Self>] = &[];
    const NEWEST: &'static [NewestStart<Self>] = &[];

    fn comparison(&self) -> Option<Comparison<Self>> {
        match self {
            Self::FileHealth(_) => Some(|fact, earlier, scan| {
                let mut fact = fact.clone();
                if let Self::FileHealth(health) = &mut fact {
                    health.record_baseline(file_health(earlier), scan.clone());
                }
                fact
            }),
            Self::BrokenForeignKeys(_) => None,
        }
    }

    fn baselines(facts: &OwnFacts<'_, Self>) -> Vec<BaselineReference> {
        let before = file_health(facts).and_then(|health| health.before.as_ref());
        let reference = before
            .map(|before| BaselineReference::new(BaselinePurpose::Operations, &before.at, before.reference.as_ref()));
        reference.into_iter().collect()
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

impl OwnDashboard for SqliteFact {
    fn tiles(_: &DashboardFacts<'_, Self>) -> OwnTiles {
        OwnTiles::default()
    }
}

fn file_health<'s>(facts: &OwnFacts<'s, SqliteFact>) -> Option<&'s SqliteFileHealth> {
    facts.only(SqliteFact::file_health)
}
