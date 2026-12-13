//! The `missing-index` check: Index suggestions recorded by SQL Server's optimizer, merged with each other and checked against existing indexes.

use culprit_model::{
    Capability,
    catalog::MissingIndex,
    finding::{Category, CheckInfo},
};

use crate::analysis::checks::indexes::*;
use crate::analysis::evidence::Requirement as Evidence;
use crate::analysis::support::counters_measure_a_day_in;
use culprit_check_kit::{CheckDecl, Scan};
use culprit_model::catalog::IndexStat as PortableIndex;
use culprit_model::t;
use culprit_model::workload::QueryStat as PortableQuery;
use culprit_mssql::optimizer_index_check as optimizer;
use culprit_mssql::optimizer_requests::Candidate;
use std::sync::LazyLock;

const ID: &str = "missing-index";

fn declared_id() -> culprit_model::CheckId {
    culprit_model::CheckId::parse(ID).expect("declared check ID")
}

static MISSING_INDEX_DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| optimizer::declaration(declared_id()));

pub(crate) mod advisor;
pub(crate) mod candidates;
mod parameterized;

pub fn missing_index_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    let crate::CheckEngines::Admitted(roster) = engines;
    CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.missing_index.info.title"),
        category: Category::Indexes,
        engines: roster
            .engines()
            .filter(|owner| MISSING_INDEX_DECLARATION.applies(*owner))
            .map(|owner| owner.id())
            .collect(),
        requires: vec![Capability::MissingIndexes],
        description: t!("check.missing_index.info.description"),
    }
}

check!(
    MissingIndexCheck: missing_index_info,
    kit = run,
    evidence = &[Evidence::IndexCatalog, Evidence::Source(crate::source_id::MISSING_INDEXES)],
);

fn run(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    let check = bind(source, scan.base());
    Ok(culprit_checks::analyze(scan, source.roster(), &[&check])?.into_iter().map(Finding::from).collect())
}

pub(crate) fn bind<'a>(
    source: crate::ResolvedSnapshot<'a>,
    base: &'a culprit_model::SnapshotBase,
) -> optimizer::OptimizerIndexes<'a, impl optimizer::Measurements<'a>> {
    let snapshot = source.wire();
    optimizer::OptimizerIndexes::bind(
        base,
        Measurements { source, base, requests: candidates::admitted_requests(snapshot).collect() },
        declared_id(),
    )
}

struct Measurements<'a> {
    source: crate::ResolvedSnapshot<'a>,
    base: &'a culprit_model::SnapshotBase,
    requests: Vec<&'a MissingIndex>,
}

impl<'a> optimizer::Measurements<'a> for Measurements<'a> {
    fn requests(&self) -> &[&'a MissingIndex] {
        &self.requests
    }

    fn linked(&self, candidate: &Candidate) -> Vec<&'a PortableQuery> {
        candidates::asking_queries(self.base.queries(), self.source.wire(), candidate, self.source.plans())
    }

    fn parameterized(&self, candidate: &Candidate, linked: &[&PortableQuery]) -> Option<optimizer::FilteredIndex<'a>> {
        parameterized::parameterized_filter(self.source.wire(), candidate, linked)
    }

    fn all_stopped(&self, linked: &[&PortableQuery]) -> bool {
        self.base.fields().workload.as_ref().is_some_and(|workload| {
            let complete = culprit_check_kit::evidence::complete_workload(workload, &self.source.wire().sources);
            culprit_check_kit::evidence::all_stopped(workload, linked, complete)
        })
    }

    fn tuning(&self) -> Option<&culprit_mssql::workload_advice::TuningAdvice> {
        self.source.wire().tuning.as_ref()
    }

    fn writes(&self, candidate: &Candidate) -> Option<(f64, f64)> {
        measured_writes(self.source.wire(), &candidate.schema, &candidate.table).filter(|(writes, _)| *writes > 0.0)
    }

    fn serving(&self, candidate: &Candidate) -> Option<(&'a PortableIndex, Vec<String>)> {
        let (position, keys) = catalog::serving_index(self.source.wire(), candidate.shape(), self.source.access())?;
        Some((self.base.fields().indexes.get(position)?, keys))
    }

    fn candidate_fix(
        &self,
        candidate: &Candidate,
        linked: &[&PortableQuery],
    ) -> culprit_check_kit::index_remedy::IndexFix {
        catalog::fix(
            self.source.wire(),
            candidate.shape(),
            self.base.fields().workload.as_ref(),
            linked,
            self.source.access(),
            self.source.policies(),
        )
    }

    fn remainder_sql(
        &self,
        index: &optimizer::FilteredIndex<'_>,
        remainder: &optimizer::Remainder,
    ) -> Option<culprit_model::SuggestedSql> {
        parameterized::remainder_sql(self.source, index, remainder)
    }

    fn new_index_cost(&self, candidate: &Candidate) -> Option<String> {
        index_write_cost(self.source.wire(), self.source.access(), &candidate.schema, &candidate.table)
            .map(|cost| cost.word(&t!("common.write_cost.this_index")))
    }

    fn since(&self) -> String {
        crate::analysis::support::counter_period_in(self.source.wire(), self.source.access()).say()
    }

    fn describe_writes(&self, total: f64, days: f64) -> String {
        let per_day = counters_measure_a_day_in(self.source.wire(), days, self.source.access().profile());
        crate::analysis::support::counter_period_in(self.source.wire(), self.source.access()).how_many(
            total,
            days,
            culprit_model::key!("common.noun.write"),
            per_day,
        )
    }
}
