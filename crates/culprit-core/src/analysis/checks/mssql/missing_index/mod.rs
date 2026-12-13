//! The `missing-index` check: Index suggestions recorded by SQL Server's optimizer, merged with each other and checked against existing indexes.

use culprit_model::{
    Capability, Severity,
    catalog::MissingIndex,
    finding::{Category, CheckInfo},
};

use crate::analysis::checks::indexes::*;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::{CheckDecl, Scan};
use culprit_model::catalog::IndexStat as PortableIndex;
use culprit_model::engine_access::EngineAccess;
use culprit_model::t;
use culprit_model::workload::QueryStat as PortableQuery;
use culprit_mssql::included_columns::LargeIncludes;
pub(crate) use culprit_mssql::index_filter::{compared_to, is_literal};
#[cfg(test)]
pub(crate) use culprit_mssql::index_filter::{filter_equalities, same_literal};
use culprit_mssql::optimizer_index_check as optimizer;
use std::sync::LazyLock;

const ID: &str = "missing-index";

fn declared_id() -> culprit_model::CheckId {
    culprit_model::CheckId::parse(ID).expect("declared check ID")
}

pub(crate) static MISSING_INDEX_DECLARATION: LazyLock<CheckDecl> =
    LazyLock::new(|| optimizer::declaration(declared_id()));

mod candidates;
mod parameterized;

#[cfg(test)]
pub(crate) use candidates::merge_candidates;
pub(crate) use candidates::{asking_queries, merge_candidates_in};
pub(crate) use culprit_mssql::optimizer_requests::Candidate;
#[cfg(test)]
pub(crate) use parameterized::compares_to_parameter;
pub(crate) use parameterized::{ParameterizedFilter, Remainder};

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
    let access = EngineAccess::admitted(source.engine());
    optimizer::OptimizerIndexes::bind(
        base,
        Measurements {
            snapshot,
            access,
            plans: crate::CheckEngines::Admitted(source.roster()).plans(),
            base,
            requests: candidates::admitted_requests(snapshot, access.id()).collect(),
        },
        declared_id(),
    )
}

struct Measurements<'a> {
    snapshot: &'a Snapshot,
    access: EngineAccess,
    plans: culprit_model::engine_access::CheckPlans<'a>,
    base: &'a culprit_model::SnapshotBase,
    requests: Vec<&'a MissingIndex>,
}

impl<'a> Measurements<'a> {
    fn portable_index(&self, index: &IndexStat) -> Option<&'a PortableIndex> {
        let n = self.snapshot.indexes.iter().position(|row| std::ptr::eq(row, index))?;
        self.base.fields().indexes.get(n)
    }

    fn native_index(&self, index: &PortableIndex) -> Option<&'a IndexStat> {
        let n = self.base.fields().indexes.iter().position(|row| std::ptr::eq(row, index))?;
        self.snapshot.indexes.get(n)
    }

    fn native_queries(&self, queries: &[&PortableQuery]) -> Vec<&'a QueryStat> {
        queries
            .iter()
            .filter_map(|query| {
                let n = self.base.queries().iter().position(|row| std::ptr::eq(row, *query))?;
                self.snapshot.queries().get(n)
            })
            .collect()
    }
}

impl<'a> optimizer::Measurements<'a> for Measurements<'a> {
    fn requests(&self) -> &[&'a MissingIndex] {
        &self.requests
    }

    fn linked(&self, candidate: &Candidate) -> Vec<&'a PortableQuery> {
        asking_queries(self.snapshot.queries(), candidate, Some(self.plans))
            .into_iter()
            .filter_map(|query| {
                let n = self.snapshot.queries().iter().position(|row| std::ptr::eq(row, query))?;
                self.base.queries().get(n)
            })
            .collect()
    }

    fn parameterized(&self, candidate: &Candidate, linked: &[&PortableQuery]) -> Option<optimizer::FilteredIndex<'a>> {
        let proof = ParameterizedFilter::select(self.snapshot, candidate, &self.native_queries(linked))?;
        Some(optimizer::FilteredIndex {
            index: self.portable_index(proof.index)?,
            conditions: proof.conditions,
            keys: proof.keys,
            missing_range: proof.missing_range,
        })
    }

    fn all_stopped(&self, linked: &[&PortableQuery]) -> bool {
        crate::analysis::all_stopped(self.snapshot, &self.native_queries(linked))
    }

    fn impact(&self, linked: &[&PortableQuery]) -> Option<optimizer::Impact> {
        let impact = query_impact(self.snapshot, &self.native_queries(linked))?;
        Some(optimizer::Impact { share: impact.share, per_day_ms: impact.per_day_ms })
    }

    fn severity_for_share(&self, linked: &[&PortableQuery], share: f64) -> Severity {
        severity_for_statement_share(self.snapshot, &self.native_queries(linked), share)
    }

    fn lookups_per_day(&self, lookups: f64) -> Option<f64> {
        counter_rate_per_day(self.snapshot, lookups)
    }

    fn recommendation(&self, candidate: &Candidate) -> Option<Option<f64>> {
        culprit_mssql::workload_advice::tuning::recommended_create(
            self.snapshot.tuning.as_ref()?,
            &candidate.schema,
            &candidate.table,
            &candidate.keys(),
        )
        .map(|r| r.score)
    }

    fn writes(&self, candidate: &Candidate) -> Option<(f64, f64)> {
        measured_writes(self.snapshot, &candidate.schema, &candidate.table).filter(|(writes, _)| *writes > 0.0)
    }

    fn serving(&self, candidate: &Candidate) -> Option<(&'a PortableIndex, Vec<String>)> {
        let (index, keys) = catalog::serving_index(self.snapshot, candidate.shape())?;
        Some((self.portable_index(index)?, keys))
    }

    fn large_includes(&self, schema: &str, table: &str, include: &mut Vec<String>) -> Option<LargeIncludes> {
        large_includes_in(self.snapshot, self.access.id(), schema, table, include)
    }

    fn candidate_fix(
        &self,
        candidate: &Candidate,
        linked: &[&PortableQuery],
    ) -> culprit_check_kit::index_remedy::IndexFix {
        catalog::fix(self.snapshot, candidate.shape(), &self.native_queries(linked), self.access)
    }

    fn remainder_sql(
        &self,
        index: &optimizer::FilteredIndex<'_>,
        remainder: &Remainder,
    ) -> Option<culprit_model::SuggestedSql> {
        ParameterizedFilter {
            index: self.native_index(index.index)?,
            conditions: index.conditions.clone(),
            keys: index.keys.clone(),
            missing_range: index.missing_range.clone(),
        }
        .remainder_sql_in(self.snapshot, remainder, self.access)
        .map(|(sql, _)| sql)
    }

    fn new_index_cost(&self, candidate: &Candidate) -> Option<String> {
        index_write_cost(self.snapshot, self.access, &candidate.schema, &candidate.table)
            .map(|cost| cost.word(&t!("common.write_cost.this_index")))
    }

    fn since(&self) -> String {
        crate::analysis::support::counter_period_in(self.snapshot, self.access).say()
    }

    fn describe_writes(&self, total: f64, days: f64) -> String {
        let per_day = counters_measure_a_day_in(self.snapshot, days, self.access.profile());
        crate::analysis::support::counter_period_in(self.snapshot, self.access).how_many(
            total,
            days,
            culprit_model::key!("common.noun.write"),
            per_day,
        )
    }

    fn readable_filter(&self, filter: &str) -> String {
        culprit_mssql::index_filter::readable_filter(filter)
    }
}
