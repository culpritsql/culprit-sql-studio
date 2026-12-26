//! A made-up engine. It keeps the same figures as YugabyteDB about a statement, an index and a plan, and every fact of
//! PostgreSQL's in a scan stands for one of its own about the database "shop".
use super::super::Place;
use crate::{NativeIndexFacts, NativeQueryCosts, facts::EngineFact};
use culprit_check_kit::{
    Check, CheckDecl, SharedCheck,
    index_findings::links::CatalogLinks,
    own_checks::{CatalogRead, NothingShared, OwnCheck, OwnChecks, OwnEvidence, OwnFacts, OwnIndexAdvice},
};
use culprit_model::{DatabaseIdentity, EngineId, Result, ServerInfo, reports::advice::IndexCandidate};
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

    fn is_about(&self, server: &ServerInfo, _: Option<&DatabaseIdentity>) -> bool {
        server.database == self.database
    }

    fn settings_check<'s>(_: &dyn OwnEvidence<'s, Self>) -> Result<Option<Box<dyn Check + 's>>> {
        Ok(None)
    }

    fn beside<'s>(
        _: SharedCheck,
        _: &'static CheckDecl,
        _: &dyn OwnEvidence<'s, Self>,
    ) -> Result<Option<Box<dyn Check + 's>>> {
        Ok(None)
    }
}

impl OwnIndexAdvice for Shop {
    fn permits_index_on(_: &OwnFacts<'_, Self>, _: CatalogRead<'_>, _: &str, _: &str) -> bool {
        true
    }

    fn requested_indexes(_: &dyn OwnEvidence<'_, Self>, _: &CatalogLinks<'_>) -> Result<Vec<IndexCandidate>> {
        Ok(Vec::new())
    }
}

pub(crate) fn place() -> Place<Shop> {
    Place {
        engine: EngineId::from_static("shop"),
        fact: |fact| if let EngineFact::Postgres(_) = fact { Some(&Shop { database: "shop" }) } else { None },
        recorded: |_| None,
        measured: |costs| if let NativeQueryCosts::Yugabyte(own) = costs { Some(own) } else { None },
        on_index: |index| if let NativeIndexFacts::Yugabyte(own) = index { Some(own) } else { None },
        planned: |plan| if let AnyNativePlan::Yugabyte(own) = plan { Some(own) } else { None },
        prepared: |_| &std::marker::PhantomData,
    }
}
