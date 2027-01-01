//! The checks that only MySQL and MariaDB have, and what each reads. Their host goes through this list and names none of
//! them.

use crate::{
    checks::{
        self, ClusterHealthDiagnosis, ConfigDiagnosis, RowLockWaitsDiagnosis,
        metadata_lock_waits::{self, MetadataLockWaitsDiagnosis},
    },
    facts::MysqlFact,
    galera::ClusterHealth,
    histograms::{self, HistogramDiagnosis, histogram_queries},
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
    workload::{PlanVariant, Workload},
};
use std::convert::Infallible;

pub type MysqlPrepared<'s> = NothingShared<'s>;

impl<Row: 'static, Read: 'static, Focus: 'static> OwnChecks for MysqlFact<Row, Read, Focus> {
    type Listed = crate::MysqlCheck;
    type Recorded = Infallible;
    type Measured = Infallible;
    type OnIndex = Infallible;
    type Planned = Infallible;
    type Prepared<'s> = MysqlPrepared<'s>;
    const CHECKS: &'static [OwnCheck<Self>] = &[
        OwnCheck {
            declaration: &checks::ROW_LOCK_WAITS,
            place: CheckPlace::After(SharedCheck::NetworkWait),
            observed: None,
            bind: |_| Ok(Box::new(RowLockWaitsDiagnosis)),
        },
        OwnCheck {
            declaration: &metadata_lock_waits::DECLARATION,
            place: CheckPlace::After(SharedCheck::NetworkWait),
            observed: None,
            bind: |_| Ok(Box::new(MetadataLockWaitsDiagnosis)),
        },
        OwnCheck {
            declaration: &checks::CLUSTER_HEALTH,
            place: CheckPlace::After(SharedCheck::OperationalErrors),
            observed: Some(|facts| facts.only(Self::cluster_health).is_some_and(ClusterHealth::is_known)),
            bind: |evidence| {
                let health = evidence.facts().only(Self::cluster_health).cloned();
                Ok(Box::new(ClusterHealthDiagnosis::bind(Contributed::new(evidence.origin(), health))))
            },
        },
        OwnCheck {
            declaration: &histograms::DECLARATION,
            place: CheckPlace::After(SharedCheck::UntrustedConstraint),
            observed: None,
            bind: |evidence| {
                let queries = histogram_queries(evidence.scan(), &evidence.plans()?);
                Ok(Box::new(HistogramDiagnosis::bind(Contributed::new(evidence.origin(), queries))))
            },
        },
    ];
    const BESIDE: &'static [BesideShared<Self>] = &[];
    const PLAN_NOTES: Option<PlanNotes<Self>> = None;

    /// A scan reads the health of its cluster itself, and each row that a check looks at as it is. A capture that was attached
    /// to the scan can be about another server. It's one fact that holds the whole capture, so its rows never get here.
    fn is_about(&self, _: &ServerInfo, _: Option<&DatabaseIdentity>) -> bool {
        matches!(self, Self::ClusterHealth(_)) || self.is_checked()
    }

    fn pinning_note(_: &OwnFacts<'_, Self>) -> Option<CatalogKey<'static>> {
        None
    }

    fn advice_covers<P, C, V, W>(_: &OwnFacts<'_, Self>, _: &Workload<P, C, V, W>) -> bool {
        false
    }

    fn settings_check<'s>(_: &dyn OwnEvidence<'s, Self>) -> Result<Option<Box<dyn Check + 's>>> {
        Ok(Some(Box::new(ConfigDiagnosis)))
    }
}

/// A scan records neither that the optimizer asks for an index nor that a table can't have one.
impl<Row: 'static, Read: 'static, Focus: 'static> OwnIndexAdvice for MysqlFact<Row, Read, Focus> {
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

/// Nothing in a scan takes its start from an earlier one. Only saved captures show a recent pause of a cluster, and they are
/// compared before they become a fact.
impl<Row: 'static, Read: 'static, Focus: 'static> OwnHistory for MysqlFact<Row, Read, Focus> {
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

impl<Row: 'static, Read: 'static, Focus: 'static> OwnDashboard for MysqlFact<Row, Read, Focus> {
    fn tiles(_: &DashboardFacts<'_, Self>) -> OwnTiles {
        OwnTiles::default()
    }
}
