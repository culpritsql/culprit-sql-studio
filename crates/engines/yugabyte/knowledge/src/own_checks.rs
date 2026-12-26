//! The checks that only YugabyteDB has, and what each reads. Their host goes through this list and names none of them.

use crate::{
    catalog_scan::DocdbIndex,
    dashboard::{nodes, terminations},
    evidence::YugabyteFact,
    family::invalid_index::beside_unused,
    retry_check::{self, InternalRetriesDiagnosis},
    statement_metrics::DocdbStatementMetrics,
    terminated_queries::{self, TerminatedQueriesDiagnosis},
};
use culprit_check_kit::{
    Check, CheckDecl, SharedCheck,
    index_findings::links::CatalogLinks,
    own_checks::{CatalogRead, CheckPlace, NothingShared, OwnCheck, OwnChecks, OwnEvidence, OwnFacts, OwnIndexAdvice},
    own_dashboard::{DashboardFacts, OwnDashboard, OwnTiles},
    own_history::{Comparison, OwnHistory},
};
use culprit_model::{BaselineReference, DatabaseIdentity, Result, ServerInfo, reports::advice::IndexCandidate};
use culprit_yugabyte_portable::plan::YugabytePlanFacts;
use std::convert::Infallible;

pub type YugabytePrepared<'s> = NothingShared<'s>;

impl<Read: 'static> OwnChecks for YugabyteFact<Read> {
    type Listed = crate::YugabyteCheck;
    type Recorded = Infallible;
    type Measured = DocdbStatementMetrics;
    type OnIndex = DocdbIndex;
    type Planned = YugabytePlanFacts;
    type Prepared<'s> = YugabytePrepared<'s>;
    const CHECKS: &'static [OwnCheck<Self>] = &[
        OwnCheck {
            declaration: &retry_check::DECLARATION,
            place: CheckPlace::After(SharedCheck::HeavyQuery),
            observed: None,
            bind: |evidence| {
                let measured = |statement| evidence.measured(statement);
                Ok(Box::new(InternalRetriesDiagnosis::of_scan(evidence.origin(), evidence.scan(), measured)))
            },
        },
        OwnCheck {
            declaration: &terminated_queries::DECLARATION,
            place: CheckPlace::After(SharedCheck::HeavyQuery),
            observed: None,
            bind: |evidence| {
                let facts = evidence.facts();
                let (history, nodes) = (facts.only(Self::termination_history), facts.only(Self::node_resources));
                Ok(Box::new(TerminatedQueriesDiagnosis::bind(evidence.origin(), history, nodes)))
            },
        },
    ];

    /// The scan itself reads all of them.
    fn is_about(&self, _: &ServerInfo, _: Option<&DatabaseIdentity>) -> bool {
        true
    }

    /// No check judges YugabyteDB's settings yet.
    fn settings_check<'s>(_: &dyn OwnEvidence<'s, Self>) -> Result<Option<Box<dyn Check + 's>>> {
        Ok(None)
    }

    fn beside<'s>(
        check: SharedCheck,
        shared: &'static CheckDecl,
        evidence: &dyn OwnEvidence<'s, Self>,
    ) -> Result<Option<Box<dyn Check + 's>>> {
        match check {
            SharedCheck::UnusedIndex => beside_unused(shared, evidence),
            _ => Ok(None),
        }
    }
}

/// A scan records neither that the optimizer asks for an index nor that a table can't have one.
impl<Read: 'static> OwnIndexAdvice for YugabyteFact<Read> {
    fn permits_index_on(_: &OwnFacts<'_, Self>, _: CatalogRead<'_>, _: &str, _: &str) -> bool {
        true
    }

    fn requested_indexes(_: &dyn OwnEvidence<'_, Self>, _: &CatalogLinks<'_>) -> Result<Vec<IndexCandidate>> {
        Ok(Vec::new())
    }
}

/// Each of YugabyteDB's own facts says itself which time it covers.
impl<Read: 'static> OwnHistory for YugabyteFact<Read> {
    fn comparison(&self) -> Option<Comparison<Self>> {
        None
    }

    fn baselines(_: &OwnFacts<'_, Self>) -> Vec<BaselineReference> {
        Vec::new()
    }
}

impl<Read: 'static> OwnDashboard for YugabyteFact<Read> {
    fn tiles(dashboard: &DashboardFacts<'_, Self>) -> OwnTiles {
        let DashboardFacts { facts, sources, has_signals, .. } = dashboard;
        let health = if *has_signals { None } else { nodes(facts.only(Self::node_resources), sources) };
        let failures = terminations(facts.only(Self::termination_history), sources);
        OwnTiles { health, replication: None, failures }
    }
}
