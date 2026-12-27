//! A made-up engine. It keeps the same figures as YugabyteDB about a statement, an index and a plan, and every fact of
//! PostgreSQL's or SQLite's in a scan stands for one of its own about the database "shop".
use super::super::Place;
use crate::{NativeIndexFacts, NativeQueryCosts, facts::EngineFact};
use culprit_check_kit::{
    Check, CheckDecl, Findings, Scan, SharedCheck,
    index_findings::links::CatalogLinks,
    own_checks::{
        BesideShared, CatalogRead, DigestIndexes, NothingShared, OwnCheck, OwnChecks, OwnEvidence, OwnFacts,
        OwnIndexAdvice, PlanNotes,
    },
    workload_family,
};
use culprit_model::{
    DatabaseIdentity, EngineId, Result, ServerInfo, catalog::IndexStat, finding::Finding, i18n::CatalogKey,
    reports::advice::IndexCandidate, workload::Workload,
};
use culprit_portable_roster::AnyNativePlan;
use culprit_yugabyte_knowledge::{catalog_scan::DocdbIndex, statement_metrics::DocdbStatementMetrics};
use culprit_yugabyte_portable::plan::YugabytePlanFacts;
use std::convert::Infallible;

pub(crate) struct Shop {
    database: &'static str,
}

culprit_check_kit::check_list! {
    pub(crate) enum ShopCheck {
        Queue = "shop-queue",
    }
}

impl OwnChecks for Shop {
    type Listed = ShopCheck;
    type Recorded = Infallible;
    type Measured = DocdbStatementMetrics;
    type OnIndex = DocdbIndex;
    type Planned = YugabytePlanFacts;
    type Prepared<'s> = NothingShared<'s>;
    const CHECKS: &'static [OwnCheck<Self>] = &[];
    const BESIDE: &'static [BesideShared<Self>] = &[
        BesideShared { check: SharedCheck::Config, bind: |shared, _| Ok(Some(Box::new(Prices(shared)))) },
        BesideShared { check: SharedCheck::Config, bind: |_, _| Ok(None) },
        BesideShared {
            check: SharedCheck::Deadlocks,
            bind: |_, _| Ok(Some(Box::new(Prices(&workload_family::DECLARATION)))),
        },
    ];
    const PLAN_NOTES: Option<PlanNotes<Self>> = None;

    fn is_about(&self, server: &ServerInfo, _: Option<&DatabaseIdentity>) -> bool {
        server.database == self.database
    }

    fn pinning_note(facts: &OwnFacts<'_, Self>) -> Option<CatalogKey<'static>> {
        (!facts.observed.is_empty()).then_some(culprit_model::catalog_key!("check.regression.info.title"))
    }

    fn advice_covers<P, C, V, W>(facts: &OwnFacts<'_, Self>, _: &Workload<P, C, V, W>) -> bool {
        !facts.observed.is_empty()
    }

    fn settings_check<'s>(_: &dyn OwnEvidence<'s, Self>) -> Result<Option<Box<dyn Check + 's>>> {
        Ok(None)
    }
}

/// What the shop finds about its prices, under the name that it's given.
struct Prices(&'static CheckDecl);

impl Check for Prices {
    fn declaration(&self) -> &CheckDecl {
        self.0
    }

    fn run(&self, _: &Scan<'_>) -> Result<Findings> {
        Ok(Findings::default())
    }
}

impl OwnIndexAdvice for Shop {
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

pub(crate) fn place() -> Place<Shop> {
    Place {
        engine: EngineId::from_static("shop"),
        fact: |fact| {
            let is_own = matches!(fact, EngineFact::Postgres(_) | EngineFact::Sqlite(_));
            is_own.then_some(&Shop { database: "shop" })
        },
        recorded: |_| None,
        recorded_mut: |_| None,
        measured: |costs| if let NativeQueryCosts::Yugabyte(own) = costs { Some(own) } else { None },
        on_index: |index| if let NativeIndexFacts::Yugabyte(own) = index { Some(own) } else { None },
        planned: |plan| if let AnyNativePlan::Yugabyte(own) = plan { Some(own) } else { None },
        prepared: |_| &std::marker::PhantomData,
    }
}
