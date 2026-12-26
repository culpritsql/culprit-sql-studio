use super::Place;
use crate::{NativeQueryCosts, QueryCosts, analysis::waits::snapshot_with};
use culprit_check_kit::{
    Check, CheckDecl, SharedCheck,
    index_findings::links::CatalogLinks,
    own_checks::{CatalogRead, NothingShared, OwnCheck, OwnChecks, OwnEvidence, OwnFacts, OwnIndexAdvice},
};
use culprit_model::{EngineId, Result, reports::advice::IndexCandidate};
use culprit_portable_roster::engine_ids::YUGABYTE;
use culprit_yugabyte_knowledge::statement_metrics::DocdbStatementMetrics;
use std::convert::Infallible;

/// A made-up engine that measures the same figures about a statement as YugabyteDB.
struct Shop;

culprit_check_kit::check_list! {
    enum ShopCheck {
        Queue = "shop-queue",
    }
}

impl OwnChecks for Shop {
    type Listed = ShopCheck;
    type Recorded = Infallible;
    type Measured = DocdbStatementMetrics;
    type Prepared<'s> = NothingShared<'s>;
    const CHECKS: &'static [OwnCheck<Self>] = &[];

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

#[test]
fn a_check_reads_what_its_engine_measured_about_this_one_statement() {
    let shop = Place::<Shop> {
        engine: EngineId::from_static("shop"),
        fact: |_| None,
        recorded: |_| None,
        measured: |costs| if let NativeQueryCosts::Yugabyte(own) = costs { Some(own) } else { None },
        prepared: |_| &std::marker::PhantomData,
    };
    let mut snapshot = snapshot_with(YUGABYTE);
    let measured = DocdbStatementMetrics { retries: Some(culprit_model::Counter::new(7)), ..Default::default() };
    let queries = &mut snapshot.workload.as_mut().unwrap().queries;
    queries.truncate(2);
    assert_eq!(queries.len(), 2);
    queries[0].costs = Some(QueryCosts::default());
    queries[1].costs = Some(QueryCosts { native: Some(measured.clone().into()), ..Default::default() });
    assert_eq!(shop.measured(&snapshot, 0), None, "This statement has only figures that every engine has");
    assert_eq!(shop.measured(&snapshot, 1), Some(&measured));
    assert_eq!(shop.measured(&snapshot, 2), None, "The scan has no third statement");
    let stranger = Place::<Shop> { measured: |_| None, ..shop };
    assert_eq!(stranger.measured(&snapshot, 1), None, "Another engine's figures aren't its own");
}
